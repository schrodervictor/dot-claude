"""Tests for guard-bash hook.

Run: uv run --project hooks/guard-bash pytest
"""
import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

HOOK = Path(__file__).parent / "guard-bash.py"

spec = importlib.util.spec_from_file_location("guard_bash", HOOK)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

# is_blocked(cmd) -> (bool, reason_str)
is_blocked = mod.is_blocked


# (command, should_block, optional label) — tested via is_blocked()
CASES = [
    # --- must block: bare cd ---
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

    # --- must block: quoted/escaped cd (whole word) ---
    ("'cd' /tmp", True),
    ('"cd" /tmp', True),
    ("`cd`", True),
    ("`cd /tmp`", True),
    ("`cd /tmp` && ls", True),
    ("\\cd /tmp", True),
    ("ls && 'cd' /tmp", True),
    ("ls; \"cd\" /tmp", True),

    # --- must not block: cd substrings ---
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

    # --- must block: other keywords ---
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

    # --- must not block: keyword look-alikes / substrings ---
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

    # --- Edge cases and hackery ---

    # split-quote (must block: bash collapses to keyword)
    ('c"d" /tmp', True),
    ("c'd' /tmp", True),
    ('"c""d" /tmp', True),
    ("'c''d' /tmp", True),
    ('c""d /tmp', True),
    ("c''d /tmp", True),
    # escape-split (must block: bash strips backslash)
    ("c\\d /tmp", True),
    ("\\c\\d /tmp", True),
    # `c\d\ /tmp` has an ESCAPED space, joining into a single word "cd /tmp"
    # which bash treats as command-not-found (not the cd builtin).
    ("c\\d\\ /tmp", False),
    # ansi-c safe form (must block: $'cd' becomes cd)
    ("$'cd' /tmp", True),
    ("$'cd'", True),
    ("ls && $'cd' /tmp", True),
    # ansi-c with backslash escapes (must block: refuse as likely evasion)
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

    # --- variable indirection ---
    ("x=cd; $x /tmp", True),
    ("x=cd; ${x} /tmp", True),
    ("x=cd; $x", True),
    ("a=cd b=/tmp; $a $b", True),  # multiple assignments in one segment
    ("y=source; $y ~/.bashrc", True),
    ("z=eval; $z foo", True),
    ("p=pushd; $p /tmp", True),
    ("x=cd; ls; $x /tmp", True),  # var carries across segments

    # --- negative: var holds harmless value ---
    ("x=ls; $x /tmp", False),
    ("x=echo; $x hi", False),
    ("PATH=/bin ls", False),  # env-prefix to ls — ls not blocked

    # --- negative: var assigned but never used as command ---
    ("x=cd; ls", False),
    ("x=cd; echo $x", False),  # $x is an ARG to echo, not a command position

    # --- negative: var with cd value used in non-command context ---
    ("a=cd; echo $a /tmp", False),

    # --- `command` keyword ---
    ("command cd /tmp", True),
    ("command ls", True),  # `command` itself blocked
    ("command -v jq", True),
    ("'command' foo", True),
    ("ls && command cd /tmp", True),
    # negative: substring
    ("command_runner foo", False),
    ("commands list", False),
    ("commander --help", False),
    ("/usr/bin/commands", False),

    # --- Hardening: still allow legitimate uses that LOOK suspicious ---
    ("git -C /tmp status", False),
    ("npm --prefix /tmp install", False),
    ("make -C /tmp", False),
    ("pytest --rootdir=/tmp", False),
    ("ls -la", False),
    ("python3 -c 'print(1)'", False),  # python -c is not a shell -c
    ("echo $HOME", False),
    ("echo ${HOME}", False),
    ("VAR=val cmd", False),
    ("a=1 b=2 echo hi", False),

    # --- block: complex parameter expansion at command position ---
    ("x=zcdz; ${x:1:2} /tmp", True),
    ("x=zcd; ${x#z} /tmp", True),
    ("x=cdz; ${x%z} /tmp", True),
    ('x=CD; "${x,,}" /tmp', True),
    ("x=xd; ${x/x/c} /tmp", True),
    ("${x:-cd} /tmp", True),
    ("name=x; x=cd; ${!name} /tmp", True),
    ("a=c; b=d; ${a}${b} /tmp", True),
    ("x=c; ${x}d /tmp", True),
    ("x=d; c${x} /tmp", True),

    # --- block: complex expansion that resolves to harmless thing ---
    # We can't statically verify, so be conservative.
    # Block anyway, because the Agent shoudn't be doing this and it
    # is very likely to be malicious or completely wrong.
    ("${HOME:-/tmp}/script", True),  # default expansion at command position

    # --- assignment builtins ---
    ("declare x=cd; $x /tmp", True),
    ("export x=cd; $x /tmp", True),
    ("readonly x=cd; $x /tmp", True),
    ("typeset x=cd; $x /tmp", True),
    ("local x=cd; $x /tmp", True),  # only valid inside a function but parse-wise same
    ("declare x=ls; $x /tmp", False),  # harmless value
    ("export FOO=bar", False),  # assignment builtin used legitimately

    # --- time/! prefix and brace expansion ---
    ("time cd /tmp", True),
    ("time ls", False),
    ("! cd /tmp", True),
    ("{cd,ls} /tmp", True),
    ("{ls,echo} /tmp", False),
    ("c{d,p} /tmp", True),
    ("{a,b}.txt", False),

    # --- pathed command (path stripped to basename) ---
    ("./cd /tmp", True),
    ("/usr/bin/cd /tmp", True),
    ("/usr/local/bin/cd /tmp", True),
    ("../cd /tmp", True),
    ("./cdrom-check", False),  # basename is cdrom-check, not cd
    ("./script", False),  # basename "script", not blocked
    ("/usr/bin/git status", False),

    # --- case statement (bashlex bug, caught by fallback regex) ---
    ("case x in *) cd /tmp ;; esac", True),

    # --- More edge cases ---
    ("", False),  # empty command
    ("   ", False),  # whitespace only
    ("# comment", False),  # bash comment (no command)
    ("'unclosed", False),  # malformed; don't crash, allow (bash will error)
]


PROJECT_DIR = HOOK.parent

E2E_CASES = [
    ("cd /tmp", 2),
    ("cdk deploy", 0),
    ('c"d" /tmp', 2),
    ("x=cd; $x /tmp", 2),
    ("command ls", 2),
    ("ls -la", 0),
]


@pytest.mark.parametrize("cmd,should_block", CASES, ids=[repr(c) for c, _ in CASES])
def test_is_blocked(cmd, should_block):
    got, _reason = is_blocked(cmd)
    assert got == should_block


@pytest.mark.parametrize("cmd,want_rc", E2E_CASES, ids=[repr(c) for c, _ in E2E_CASES])
def test_e2e_exit_code(cmd, want_rc):
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": cmd}})
    result = subprocess.run(
        ["uv", "run", "--project", str(PROJECT_DIR), "python", str(HOOK)],
        input=payload,
        capture_output=True,
        text=True,
    )
    assert result.returncode == want_rc
