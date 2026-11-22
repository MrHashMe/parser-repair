# Thin cross-platform Makefile delegating every target to zero-dep `python tools/tasks.py`.
# Ensures identical behavior across macOS, Linux, and Windows 11 PowerShell.

PYTHON ?= python

.PHONY: help all test check-arch sbom infra-plan chaos figures demo verify

help:
	@$(PYTHON) tools/tasks.py --help

all:
	@$(PYTHON) tools/tasks.py all

test:
	@$(PYTHON) tools/tasks.py test

check-arch:
	@$(PYTHON) tools/tasks.py check-arch

sbom:
	@$(PYTHON) tools/tasks.py sbom

infra-plan:
	@$(PYTHON) tools/tasks.py infra-plan

chaos:
	@$(PYTHON) tools/tasks.py chaos

figures:
	@$(PYTHON) tools/tasks.py figures

demo:
	@$(PYTHON) tools/tasks.py demo

verify:
	@$(PYTHON) tools/tasks.py verify
