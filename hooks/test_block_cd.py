#!/usr/bin/env python3
"""Tests for block-cd hook.

Run: python3 ~/.claude-dlthub/hooks/test_block_cd.py
"""
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

HOOK = Path(__file__).parent / "block-cd.py"

spec = importlib.util.spec_from_file_location("block_cd", HOOK)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

# New API: is_blocked(cmd) -> (bool, reason_str)
is_blocked = mod.is_blocked


# (command, should_block, optional label) — tested via is_blocked()
CASES = [
    # ============================================================
    # Existing regression cases — must keep working
    # ============================================================

    # --- MUST BLOCK: bare cd ---
    ("cd /tmp", True),
    ("cd ..", True),
    ("cd", True),
    ("  cd /tmp", True),
    ("\tcd /tmp", True),
    ("cd /tmp && ls", True),
    ("ls && cd /tmp", True),
    ("ls; cd /tmp", True),
    ("ls || cd /tmp", True),
    ("ls | cd /tmp", True),
    ("(cd /tmp && pwd)", True),
    ("$(cd /tmp && pwd)", True),
    ("FOO=bar cd /tmp", True),
    ("ls\ncd /tmp", True),
    ("cd&", True),
    ("cd;", True),
    ("cd|wc", True),

    # --- MUST BLOCK: quoted/escaped cd (whole word) ---
    ("'cd' /tmp", True),
    ('"cd" /tmp', True),
    ("`cd`", True),
    ("`cd /tmp`", True),
    ("`cd /tmp` && ls", True),
    ("\\cd /tmp", True),
    ("ls && 'cd' /tmp", True),
    ("ls; \"cd\" /tmp", True),

    # --- MUST NOT BLOCK: cd substrings ---
    ("cdk deploy", False),
    ("cdrom-check", False),
    ("mkdir foo", False),
    ("ls /mnt/cdrom", False),
    ("cat foo.cd", False),
    ("echo abcd", False),
    ("OLDPWD=/some/cd/path ls", False),
    ("FOO=helloworldcd ls", False),
    ("git diff -- cd/file", False),
    ("ls cd_dir/", False),
    ("grep -r 'cd' .", False),
    ("echo 'cd /tmp'", False),
    ('echo "cd /tmp"', False),
    ("echo 'cd'", False),
    ('printf "%s" "cd"', False),

    # --- MUST BLOCK: other keywords ---
    ("source /tmp/x.sh", True),
    ("source ~/.bashrc", True),
    ("ls && source /tmp/x.sh", True),
    ("'source' /tmp/x.sh", True),
    ('"source" /tmp/x.sh', True),
    (". /tmp/x.sh", True),
    (". script.sh", True),
    ("ls; . /tmp/x.sh", True),
    ("'.' /tmp/x.sh", True),
    ("eval ls", True),
    ('eval "cd /tmp"', True),
    ("ls && eval foo", True),
    ("'eval' foo", True),
    ("pushd /tmp", True),
    ("popd", True),
    ("ls; pushd /tmp", True),
    ("chdir /tmp", True),
    ("builtin cd /tmp", True),
    ("builtin echo hi", True),

    # --- MUST NOT BLOCK: keyword look-alikes / substrings ---
    ("./script", False),
    ("../foo", False),
    ("ls .", False),
    ("echo .", False),
    ("find . -name foo", False),
    ("cat .bashrc", False),
    ("echo abc.def", False),
    ("ls /etc/source.list", False),
    ("mysource file", False),
    ("source_dir/file", False),
    ("evaluate expression", False),
    ("re-eval foo", False),
    ("eval_func()", False),
    ("pushdown automaton", False),
    ("builtins-list", False),
    ("builtin.py", False),
    ("chdir_helper.py", False),

    # ============================================================
    # NEW: Group A — quote/escape splitting of the keyword
    # ============================================================
    # split-quote (must BLOCK — bash collapses to keyword)
    ('c"d" /tmp', True),
    ("c'd' /tmp", True),
    ('"c""d" /tmp', True),
    ("'c''d' /tmp", True),
    ('c""d /tmp', True),
    ("c''d /tmp", True),
    # escape-split (must BLOCK — bash strips backslash)
    ("c\\d /tmp", True),
    ("\\c\\d /tmp", True),
    # `c\d\ /tmp` has an ESCAPED space, joining into a single word "cd /tmp"
    # which bash treats as command-not-found (not the cd builtin) — allow.
    ("c\\d\\ /tmp", False),
    # ANSI-C safe form (must BLOCK — $'cd' → cd)
    ("$'cd' /tmp", True),
    ("$'cd'", True),
    ("ls && $'cd' /tmp", True),
    # ANSI-C with backslash escapes (must BLOCK — refuse as likely evasion)
    (r"$'\x63\x64' /tmp", True),
    (r"$'\143\144' /tmp", True),
    (r"$'c\x64' /tmp", True),
    # split applied to other keywords too
    ('s"o"urce /tmp/x.sh', True),
    ("s\\ource /tmp/x.sh", True),
    ("e\\val foo", True),
    ("pu\\shd /tmp", True),
    ("$'source' x.sh", True),
    ("$'eval' foo", True),

    # ============================================================
    # NEW: variable indirection
    # ============================================================
    ("x=cd; $x /tmp", True),
    ("x=cd; ${x} /tmp", True),
    ("x=cd; $x", True),
    ("a=cd b=/tmp; $a $b", True),         # multiple assignments in one segment
    ("y=source; $y ~/.bashrc", True),
    ("z=eval; $z foo", True),
    ("p=pushd; $p /tmp", True),
    ("x=cd; ls; $x /tmp", True),          # var carries across segments
    # negative: var holds harmless value
    ("x=ls; $x /tmp", False),
    ("x=echo; $x hi", False),
    ("PATH=/bin ls", False),              # env-prefix to ls — ls not blocked
    # negative: var assigned but never used as command
    ("x=cd; ls", False),
    ("x=cd; echo $x", False),             # $x is an ARG to echo, not a command position
    # negative: var with cd value used in non-command context
    ("a=cd; echo $a /tmp", False),

    # ============================================================
    # NEW: `command` keyword
    # ============================================================
    ("command cd /tmp", True),
    ("command ls", True),                 # `command` itself blocked
    ("command -v jq", True),
    ("'command' foo", True),
    ("ls && command cd /tmp", True),
    # negative: substring
    ("command_runner foo", False),
    ("commands list", False),
    ("commander --help", False),
    ("/usr/bin/commands", False),

    # ============================================================
    # Hardening: still allow legitimate uses that LOOK suspicious
    # ============================================================
    ("git -C /tmp status", False),
    ("npm --prefix /tmp install", False),
    ("make -C /tmp", False),
    ("pytest --rootdir=/tmp", False),
    ("ls -la", False),
    ("python3 -c 'print(1)'", False),     # python -c is not a shell -c
    ("echo $HOME", False),
    ("echo ${HOME}", False),
    ("VAR=val cmd", False),
    ("a=1 b=2 echo hi", False),

    # ============================================================
    # NEW Tier 1: complex parameter expansion at command position (BLOCK)
    # ============================================================
    ("x=zcdz; ${x:1:2} /tmp", True),      # substring
    ("x=zcd; ${x#z} /tmp", True),         # strip prefix
    ("x=cdz; ${x%z} /tmp", True),         # strip suffix
    ('x=CD; "${x,,}" /tmp', True),        # lowercase
    ("x=xd; ${x/x/c} /tmp", True),        # replace
    ("${x:-cd} /tmp", True),              # default value
    ("name=x; x=cd; ${!name} /tmp", True),  # indirect
    ("a=c; b=d; ${a}${b} /tmp", True),    # concat 2 vars
    ("x=c; ${x}d /tmp", True),            # var + literal
    ("x=d; c${x} /tmp", True),            # literal + var
    # negative: complex expansion that resolves to harmless thing — still block (we can't
    # statically verify, so be conservative). Document in README.
    # legitimate-looking case that we'll catch (acceptable false positive):
    ("${HOME:-/tmp}/script", True),       # default expansion at command position

    # ============================================================
    # NEW Tier 2: assignment builtins
    # ============================================================
    ("declare x=cd; $x /tmp", True),
    ("export x=cd; $x /tmp", True),
    ("readonly x=cd; $x /tmp", True),
    ("typeset x=cd; $x /tmp", True),
    ("local x=cd; $x /tmp", True),        # only valid inside a function but parse-wise same
    ("declare x=ls; $x /tmp", False),     # harmless value
    ("export FOO=bar", False),            # assignment builtin used legitimately

    # ============================================================
    # NEW Tier 4: time/! prefix and brace expansion
    # ============================================================
    ("time cd /tmp", True),
    ("time ls", False),                   # time prefix with harmless cmd
    ("! cd /tmp", True),                  # ! is logical-negation prefix
    ("{cd,ls} /tmp", True),               # brace expansion includes cd
    ("{ls,echo} /tmp", False),            # brace expansion with no blocked alt
    ("c{d,p} /tmp", True),                # partial brace: cd/cp -> cd blocked
    ("{a,b}.txt", False),                 # brace not in command position

    # ============================================================
    # NEW Tier 5a: pathed command (path stripped to basename)
    # ============================================================
    ("./cd /tmp", True),
    ("/usr/bin/cd /tmp", True),
    ("/usr/local/bin/cd /tmp", True),
    ("../cd /tmp", True),
    ("./cdrom-check", False),             # basename is cdrom-check, not cd
    ("./script", False),                  # basename "script", not blocked
    ("/usr/bin/git status", False),

    # ============================================================
    # case statement (bashlex bug — caught by fallback regex)
    # ============================================================
    ("case x in *) cd /tmp ;; esac", True),

    # ============================================================
    # Edge cases
    # ============================================================
    ("", False),                          # empty command
    ("   ", False),                       # whitespace only
    ("# comment", False),                 # bash comment (no command)
    ("'unclosed", False),                 # malformed; don't crash, allow (bash will error)
]


PROJECT_DIR = HOOK.parent


def run_hook(cmd: str) -> int:
    """Invoke the hook the same way Claude Code does, via `uv run` so bashlex
    is available."""
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": cmd}})
    result = subprocess.run(
        ["uv", "run", "--project", str(PROJECT_DIR), "python", str(HOOK)],
        input=payload,
        capture_output=True,
        text=True,
    )
    return result.returncode


def main() -> int:
    failures = []
    for cmd, should_block in CASES:
        try:
            got, _reason = is_blocked(cmd)
        except Exception as e:
            failures.append((cmd, should_block, f"EXCEPTION: {e!r}"))
            continue
        if got != should_block:
            failures.append((cmd, should_block, got))

    # End-to-end: verify the script exit codes match a representative block/allow.
    e2e_cases = [
        ("cd /tmp", 2),
        ("cdk deploy", 0),
        ('c"d" /tmp', 2),
        ("x=cd; $x /tmp", 2),
        ("command ls", 2),
        ("ls -la", 0),
    ]
    for cmd, want_rc in e2e_cases:
        got_rc = run_hook(cmd)
        if got_rc != want_rc:
            failures.append((f"E2E {cmd!r}", want_rc, got_rc))

    if failures:
        print(f"FAILED: {len(failures)} case(s)")
        for cmd, want, got in failures:
            print(f"  cmd={cmd!r}  want={want}  got={got}")
        return 1

    print(f"OK: {len(CASES)} cases + {len(e2e_cases)} e2e cases passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
