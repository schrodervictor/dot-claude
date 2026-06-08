#!/usr/bin/env python3
"""PreToolUse hook for Bash: reject commands that change working directory
or run arbitrary code via opaque indirection.

To add or remove blocked commands, edit BLOCKED_KEYWORDS below.

Exit 0 = allow. Exit 2 = block (stderr is fed back to the model).
"""
import json
import re
import shlex
import sys


# === EDIT ME: commands that are blocked when used in command position ===
# Add or remove freely; the matching logic adapts.
BLOCKED_KEYWORDS: set[str] = {
    "cd",
    "source",
    ".",
    "eval",
    "pushd",
    "popd",
    "chdir",
    "builtin",
    "command",
}
# ========================================================================

# Shell separator tokens (output by shlex with punctuation_chars=True).
# Note: shlex coalesces runs of punctuation chars, so `&&` arrives as one token.
_SEGMENT_SEPS: set[str] = {";", ";;", "|", "||", "&", "&&", "(", ")"}

_ASSIGN_RE = re.compile(r"^([A-Za-z_]\w*)=(.*)$", re.DOTALL)
_VAR_EXPAND_RE = re.compile(r"^\$\{?([A-Za-z_]\w*)\}?$")

# ANSI-C quoting:
#   $'foo'           — safe: rewrite to 'foo' so shlex strips the quotes.
#   $'\x63\x64'      — dangerous: refuse outright (intent is almost always evasion).
_ANSI_C_SAFE_RE = re.compile(r"\$'([^'\\]*)'")
_ANSI_C_ESCAPED_RE = re.compile(r"\$'[^']*\\[^']*'")


def _rewrite_backticks(s: str) -> str:
    """Rewrite `cmd` -> $(cmd). Bash semantics are equivalent for our purposes,
    and the rewritten form tokenizes cleanly under shlex (which treats `(` and
    `)` as punctuation but does not recognize backticks).

    Quote-aware: leaves backticks inside single- or double-quoted strings alone
    (though inside double-quotes bash WOULD still execute them — we under-block
    here, deliberately; the inner content is opaque to a static checker).
    """
    out: list[str] = []
    i, n = 0, len(s)
    quote: str | None = None
    while i < n:
        c = s[i]
        if c == "\\" and i + 1 < n:
            out.append(c)
            out.append(s[i + 1])
            i += 2
            continue
        if quote:
            out.append(c)
            if c == quote:
                quote = None
            i += 1
            continue
        if c in ("'", '"'):
            quote = c
            out.append(c)
            i += 1
            continue
        if c == "`":
            j = i + 1
            depth = 1
            while j < n and depth:
                if s[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if s[j] == "`":
                    depth -= 1
                else:
                    j += 1
            if j > n:
                # unmatched — leave as is
                out.append(c)
                i += 1
                continue
            out.append("$(")
            out.append(s[i + 1 : j])
            out.append(")")
            i = j + 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _normalize_newlines(s: str) -> str:
    """Replace unquoted newlines with `;` so segment-splitting works."""
    out: list[str] = []
    quote: str | None = None
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c == "\\" and i + 1 < n:
            out.append(c)
            out.append(s[i + 1])
            i += 2
            continue
        if quote:
            out.append(c)
            if c == quote:
                quote = None
            i += 1
            continue
        if c in ("'", '"', "`"):
            quote = c
            out.append(c)
        elif c == "\n":
            out.append(";")
        else:
            out.append(c)
        i += 1
    return "".join(out)


def _preprocess(command: str) -> tuple[str, str | None]:
    """Return (normalized_command, block_reason_or_None).

    - Refuses ANSI-C strings with backslash escapes (almost always evasion).
    - Strips safe ANSI-C: $'cd' -> 'cd'.
    - Rewrites backtick command substitution to $(...) form.
    - Replaces unquoted newlines with `;` so segments split cleanly.
    """
    if _ANSI_C_ESCAPED_RE.search(command):
        return command, "ANSI-C quoting with backslash escapes is forbidden"
    s = _ANSI_C_SAFE_RE.sub(lambda m: f"'{m.group(1)}'", command)
    s = _rewrite_backticks(s)
    s = _normalize_newlines(s)
    return s, None


def _tokenize(command: str) -> list[str] | None:
    """Tokenize using bash-ish rules. Returns None on unbalanced quotes."""
    lex = shlex.shlex(command, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    try:
        return list(lex)
    except ValueError:
        return None


def _split_segments(tokens: list[str]) -> list[list[str]]:
    """Split flat tokens into command segments on shell separators."""
    segments: list[list[str]] = []
    current: list[str] = []
    for tok in tokens:
        if tok in _SEGMENT_SEPS:
            if current:
                segments.append(current)
                current = []
        else:
            current.append(tok)
    if current:
        segments.append(current)
    return segments


def _classify_command_word(word: str, var_table: dict[str, str]) -> str:
    """Resolve $VAR / ${VAR} indirection and strip leading escape, if any."""
    if word.startswith("\\"):
        word = word[1:]
    m = _VAR_EXPAND_RE.match(word)
    if m and m.group(1) in var_table:
        return var_table[m.group(1)]
    return word


def is_blocked(command: str) -> tuple[bool, str]:
    """Return (should_block, human_reason)."""
    if not isinstance(command, str) or not command.strip():
        return False, ""

    normalized, ansi_c_reason = _preprocess(command)
    if ansi_c_reason:
        return True, ansi_c_reason

    tokens = _tokenize(normalized)
    if tokens is None:
        # Unbalanced quotes / malformed — let bash report it.
        return False, ""

    segments = _split_segments(tokens)
    var_table: dict[str, str] = {}

    for seg in segments:
        idx = 0
        # Consume leading env-var assignments: FOO=bar BAZ=qux cmd ...
        while idx < len(seg):
            m = _ASSIGN_RE.match(seg[idx])
            if not m:
                break
            var_table[m.group(1)] = m.group(2)
            idx += 1

        if idx >= len(seg):
            continue  # segment was assignments only

        command_word = _classify_command_word(seg[idx], var_table)
        if command_word in BLOCKED_KEYWORDS:
            return True, f"blocked keyword: `{command_word}`"

    return False, ""


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except Exception as e:
        print(f"block-cd hook: failed to parse stdin JSON: {e}", file=sys.stderr)
        return 0

    command = (payload.get("tool_input") or {}).get("command", "")
    if not isinstance(command, str):
        return 0

    blocked, reason = is_blocked(command)
    if not blocked:
        return 0

    print(
        f"BLOCKED: {reason}.\n"
        f"Forbidden keywords: {', '.join(sorted(BLOCKED_KEYWORDS))}.\n"
        "Stay in the session's starting working directory at all times,\n"
        "and do not run arbitrary code via indirection.\n"
        "Use absolute paths, or per-tool working-directory flags:\n"
        "  git -C <path> ...\n"
        "  npm --prefix <path> ...\n"
        "  make -C <path> ...\n"
        "  pytest --rootdir <path> ...\n"
        f"Rejected command: {command}",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    sys.exit(main())
