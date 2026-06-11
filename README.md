# Claude Code customizations

A personal collection of customizations for the
[Claude Code](https://claude.com/claude-code) agent harness, like hooks,
skills and related tooling that adjusts how the agent behaves in my own
day-to-day workflow.

Most of it should transfer to other agent harnesses (Codex CLI, OpenCode, Cline,
etc.) with minor adjustments to the entry-point glue. The interesting logic
lives in plain code and standalone scripts.

> **No warranty. No support. Use at your own risk.**
>
> These customizations are tailored to my setup and may not fit yours.
> They can fail open, fail closed, or behave in surprising ways.
> Read the code before installing it!

## Contents

Hooks:

- [`hooks/guard-bash`](hooks/guard-bash/README.md) — `PreToolUse` hook that
  rejects `Bash` invocations using `cd`, `source`, `eval`, and other commands
  that mutate hidden shell state or run arbitrary code via indirection.

## Layout

Each hook is a self-contained uv project under `hooks/<name>/`, containing:

- `<name>.py`: the hook implementation
- `pyproject.toml` and `uv.lock`: dependencies
- `test_<name>.py`: pytest suite
- `settings.snippet.json`: JSON fragment to merge into `~/.claude/settings.json`

## Working on this repo

Common targets:

- `make help`: list available targets
- `make clean`: remove all `__pycache__`, `.venv`, etc.

Targets parameterised by `HOOK=<name>`:

- `make sync HOOK=<name>`: install dependencies for a single hook
- `make test HOOK=<name>`: run that hook's test suite
- `make install HOOK=<name>`: copy the hook to `~/.claude/hooks/<name>/` and
  sync its dependencies
- `make uninstall HOOK=<name>`: remove the installed copy

After `make install`, merge the printed `settings.snippet.json` fragment into
`~/.claude/settings.json` to activate the hook.

If you use different `.claude-*` directories, override `INSTALL_DIR`
accordingly.

## License

No license. No warranty. Treat as public-domain reference material.
Copy what's useful, ignore the rest.
