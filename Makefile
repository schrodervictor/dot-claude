HOOKS_DIR := $(CURDIR)/hooks
CLAUDE_CONFIG_DIR ?= $(HOME)/.claude
INSTALL_DIR ?= $(CLAUDE_CONFIG_DIR)/hooks

HOOKS = guard-bash
HOOK ?=

HOOK_SRC = $(HOOKS_DIR)/$(HOOK)
HOOK_DEST = $(INSTALL_DIR)/$(HOOK)

.PHONY: help check-vars sync test install uninstall diff clean

help:
	@printf '%s\n' \
		'Targets:' \
		'  sync       uv sync a hook' \
		'  test       run test suite of a hook' \
		'  install    copy a hook into $(INSTALL_DIR)/<name>/ and sync deps' \
		'  uninstall  remove an installed hook' \
		'  diff       show diff between the hook source and installed version' \
		'  clean      remove all runtime and dev artifacts' \
		'' \
		'Set the variable HOOK to call the targets above' \
		'Available hooks: $(HOOKS)'

check-vars:
	@if [ -z '$(HOOK)' ]; then \
		echo 'A valid HOOK var is mandatory'; \
		exit 1; \
	fi
	@if [ -z '$(filter $(HOOK),$(HOOKS))' ]; then \
		echo 'Invalid hook [$(HOOK)]. Options: $(HOOKS)'; \
		exit 1; \
	fi

sync: check-vars
	uv sync --project '$(HOOKS_DIR)/$(HOOK)'

test: check-vars
	uv run --project '$(HOOKS_DIR)/$(HOOK)' pytest

install: check-vars
	mkdir --parents '$(HOOK_DEST)'
	cp --recursive --no-target-directory '$(HOOK_SRC)' '$(HOOK_DEST)'
	uv sync --project '$(HOOK_DEST)'
	@echo 'Installed hook [$(HOOK)] to $(INSTALL_DIR)'
	@echo ''
	@echo 'To activate, merge this into $(CLAUDE_CONFIG_DIR)/settings.json:'
	@cat '$(HOOK_SRC)/settings.snippet.json'

uninstall: check-vars
	rm --recursive --force '$(HOOK_DEST)'

diff: check-vars
	-diff --recursive --unified '$(HOOK_DEST)' '$(HOOK_SRC)'

clean:
	find '$(HOOKS_DIR)' -type d \( \
		-name __pycache__ \
		-or -name .venv \
		-or -name '*.egg-info' \
	\) -prune -exec rm --recursive --force {} +
	find '$(HOOKS_DIR)' -type f -name '*.egg' -delete
