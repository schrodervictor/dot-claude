#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["bashlex>=0.18"]
# ///
"""PreToolUse hook for Bash: reject commands that change working directory
or run arbitrary code via opaque indirection.

To add or remove blocked commands, edit BLOCKED_KEYWORDS below.

Exit 0 = allow. Exit 2 = block (stderr is fed back to the model).
"""
import json
import re
import sys

import bashlex


# === EDIT ME: commands that are blocked when used in command position ===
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

# Builtins that act like assignments (when used with the simple VAR=value form).
# We harvest those args into the var-table so $VAR resolves later.
_ASSIGNMENT_BUILTINS: set[str] = {"declare", "export", "readonly", "typeset", "local"}

# Bash parameter-expansion operators inside `${...}` — their presence means
# the expansion is non-trivial (substring, strip, replace, case-mod, indirect),
# so we refuse it at command position rather than try to evaluate it.
_PARAM_TRANSFORM_RE = re.compile(r"[:#%/^,@!*]")

_ASSIGN_TOKEN_RE = re.compile(r"^([A-Za-z_]\w*)=(.*)$", re.DOTALL)

# ANSI-C quoting ($'...') is a bash extension that bashlex doesn't recognize
# (it parses `$'cd'` as `$` + `''`). Pre-process:
#   safe form     $'literal'  -> 'literal'   (bashlex sees the literal)
#   dangerous     $'\xNN...'  -> refuse outright (almost always evasion)
_ANSI_C_SAFE_RE = re.compile(r"\$'([^'\\]*)'")
_ANSI_C_ESCAPED_RE = re.compile(r"\$'[^']*\\[^']*'")


def _strip_command_prefixes(s: str) -> str:
    """Strip `time` and `!` command prefixes at command positions. They are
    pipeline modifiers, not the actual command — bashlex chokes on `time`
    entirely and `!` changes the AST shape. Quote-aware: only strips outside
    quoted regions, and only after a separator or at start."""
    out: list[str] = []
    i, n = 0, len(s)
    quote: str | None = None
    at_cmd_pos = True
    while i < n:
        c = s[i]
        if c == "\\" and i + 1 < n:
            out.append(c); out.append(s[i + 1])
            i += 2
            at_cmd_pos = False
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
            i += 1
            at_cmd_pos = False
            continue
        if c in (";", "|", "&", "(", "\n"):
            out.append(c)
            i += 1
            at_cmd_pos = True
            continue
        if c in (" ", "\t"):
            out.append(c)
            i += 1
            continue
        if at_cmd_pos:
            if s[i:i + 5] in ("time ", "time\t"):
                i += 5
                continue
            if c == "!" and i + 1 < n and s[i + 1] in " \t":
                i += 2
                continue
        out.append(c)
        i += 1
        at_cmd_pos = False
    return "".join(out)


def _brace_expand(s: str) -> list[str]:
    """Recursively expand simple `{a,b,c}` brace patterns (no nesting, no
    ranges). Returns the list of resulting strings. Falls back to [s] if no
    expansion applies."""
    depth = 0
    start = -1
    for i, c in enumerate(s):
        if c == "{" and (i == 0 or s[i - 1] != "\\"):
            if depth == 0:
                start = i
            depth += 1
        elif c == "}" and (i == 0 or s[i - 1] != "\\"):
            depth -= 1
            if depth == 0 and start >= 0:
                body = s[start + 1 : i]
                if "," in body and "{" not in body and "}" not in body:
                    alts = body.split(",")
                    prefix, suffix = s[:start], s[i + 1:]
                    out: list[str] = []
                    for alt in alts:
                        out.extend(_brace_expand(prefix + alt + suffix))
                    return out
                start = -1
    return [s]


def _build_fallback_re() -> "re.Pattern[str]":
    """Regex fallback used when bashlex fails to parse (e.g., `case`, some
    `time`-prefixed forms). Mirrors the original shlex-based command-position
    detector."""
    def kw_alt(k: str) -> str:
        esc = re.escape(k)
        return f"'{esc}'|\"{esc}\"|`{esc}`|{esc}"

    pattern = (
        r"(?:^|[;&|()`\n])"
        r"\s*"
        r"(?:[A-Za-z_]\w*=\S*\s+)*"
        r"\\?"
        r"(?:" + "|".join(kw_alt(k) for k in sorted(BLOCKED_KEYWORDS)) + r")"
        r"(?=\s|$|[;&|)`])"
    )
    return re.compile(pattern)


_FALLBACK_RE = _build_fallback_re()


def _rewrite_compound_ops(s: str) -> str:
    """Rewrite unquoted `&&` and `||` to `;`. Works around bashlex issue #54
    (https://github.com/idank/bashlex/issues/54) — bashlex's parser fails on
    `&&`/`||` inside `$(...)` because its grammar-correction hack only patches
    `;`-terminated lists. We only need keyword-in-command-position structure
    for our check; short-circuit semantics don't matter."""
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
        if c in ("'", '"', "`"):
            quote = c
            out.append(c)
            i += 1
            continue
        if c in ("&", "|") and i + 1 < n and s[i + 1] == c:
            out.append(";")
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _parse(command: str):
    """Parse via bashlex. Retry with `: ` prepended on failure — bashlex
    rejects a bare `$(...)` as a top-level command but accepts it as an
    argument to the null command. The synthetic `:` is harmless: it's not
    a blocked keyword, and we still recurse into its argument list."""
    try:
        return bashlex.parse(command)
    except Exception:
        pass
    try:
        return bashlex.parse(": " + command)
    except Exception:
        return None


def _preprocess(command: str) -> tuple[str, str | None]:
    if _ANSI_C_ESCAPED_RE.search(command):
        return command, "ANSI-C quoting with backslash escapes is forbidden"
    return _ANSI_C_SAFE_RE.sub(lambda m: f"'{m.group(1)}'", command), None


_RESIDUAL_QUOTES_RE = re.compile(r"['\"]")


def _is_complex_param_expansion(word_node) -> bool:
    """True if the command word is a non-trivial parameter expansion (concat,
    transform, indirect, partial). Bare `$VAR` or `${VAR}` returns False."""
    parts = getattr(word_node, "parts", None) or []
    if not parts:
        return False
    if len(parts) > 1:
        return True  # concat: ${a}${b}, multiple substitutions
    p = parts[0]
    if p.kind != "parameter":
        return False
    if p.pos != word_node.pos:
        return True  # parameter + adjacent literal: ${x}d, c${x}
    if _PARAM_TRANSFORM_RE.search(p.value or ""):
        return True  # ${x:1:2}, ${x#z}, ${x,,}, ${x/a/b}, ${!x}, ...
    return False


def _resolve_command_word(word_node, var_table: dict[str, str]) -> str:
    """If the word is exactly $VAR or ${VAR} and VAR is known, return its
    value; otherwise return bashlex's resolved text, basename-stripped.

    bashlex's quote-stripping is single-pass, so `'c''d'` arrives as `c''d`.
    Apply a second quote-removal pass to mirror bash's quote-removal phase.
    """
    parts = getattr(word_node, "parts", None) or []
    if len(parts) == 1 and parts[0].kind == "parameter":
        name = getattr(parts[0], "value", None)
        if name and parts[0].pos == word_node.pos and name in var_table:
            return var_table[name]
    raw = _RESIDUAL_QUOTES_RE.sub("", word_node.word)
    # Strip any path: ./cd -> cd, /usr/bin/cd -> cd
    return raw.rsplit("/", 1)[-1]


def _children(node):
    for attr in ("parts", "list"):
        children = getattr(node, attr, None)
        if children:
            return children
    if hasattr(node, "command"):
        return [node.command]
    return []


def _walk(node, var_table: dict[str, str]) -> tuple[bool, str]:
    kind = node.kind

    if kind == "command":
        return _check_command(node, var_table)

    if kind in ("commandsubstitution", "processsubstitution"):
        return _walk(node.command, var_table)

    for child in _children(node):
        if hasattr(child, "kind"):
            blocked, reason = _walk(child, var_table)
            if blocked:
                return True, reason
    return False, ""


def _check_command(node, var_table: dict[str, str]) -> tuple[bool, str]:
    command_word_seen = False
    command_word_value: str | None = None
    for i, part in enumerate(node.parts):
        if part.kind == "assignment":
            name, _, value = part.word.partition("=")
            var_table[name] = value
            continue

        if part.kind != "word":
            continue

        # Recurse into any substitutions inside this word.
        for sub in getattr(part, "parts", None) or []:
            if sub.kind in ("commandsubstitution", "processsubstitution"):
                blocked, reason = _walk(sub.command, var_table)
                if blocked:
                    return True, reason

        if not command_word_seen:
            command_word_seen = True

            # Refuse complex parameter expansion at command position — we
            # can't statically evaluate substring/strip/replace/indirect,
            # and the legitimate use case (running a command whose name is
            # dynamically built) is vanishingly rare.
            if _is_complex_param_expansion(part):
                return True, "complex parameter expansion at command position is forbidden"

            resolved = _resolve_command_word(part, var_table)
            command_word_value = resolved

            # Brace expansion: check every alternative.
            for candidate in _brace_expand(resolved):
                if candidate in BLOCKED_KEYWORDS:
                    return True, f"blocked keyword: `{candidate}`"

            # Assignment builtin? Harvest VAR=value args into the var table.
            if resolved in _ASSIGNMENT_BUILTINS:
                for arg_part in node.parts[i + 1:]:
                    if arg_part.kind == "word":
                        m = _ASSIGN_TOKEN_RE.match(arg_part.word)
                        if m:
                            var_table[m.group(1)] = m.group(2)
                return False, ""

    return False, ""


def is_blocked(command: str) -> tuple[bool, str]:
    if not isinstance(command, str) or not command.strip():
        return False, ""

    normalized, ansi_c_reason = _preprocess(command)
    if ansi_c_reason:
        return True, ansi_c_reason

    # `&&`/`||` rewritten to `;` (bashlex #54); `time`/`!` prefixes stripped
    # (bashlex chokes on `time`, and `!` only flips exit code).
    normalized = _rewrite_compound_ops(normalized)
    normalized = _strip_command_prefixes(normalized)

    trees = _parse(normalized)
    if trees is None:
        # Fallback: bashlex failed (e.g. case statements). Scan for blocked
        # keywords with a less precise regex. Only runs on parse failure to
        # avoid false positives (e.g. cd inside a heredoc body fed to cat).
        if _FALLBACK_RE.search(normalized):
            return True, "blocked keyword detected (fallback scan)"
        return False, ""

    var_table: dict[str, str] = {}
    for tree in trees:
        blocked, reason = _walk(tree, var_table)
        if blocked:
            return True, reason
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
