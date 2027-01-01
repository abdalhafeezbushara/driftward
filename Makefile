.PHONY: help test check-python doctor install dev demo dashboard clean

# The interpreter every target runs. Driftward needs Python 3.11+; a shell
# whose PATH lists /usr/bin before Homebrew gets Xcode's 3.9 from a bare
# `python3`, and under 3.9 the suite is a false red (the trusted-parent
# launcher uses `python -P`, so every _serve/delegate/e2e test times out).
# Override on the command line: make test PYTHON=/opt/homebrew/bin/python3
PYTHON ?= python3

help:
	@echo "Driftward — make targets"
	@echo "  make test        run the test suite (PYTHON=... picks the interpreter)"
	@echo "  make doctor      prove enforcement works on this machine"
	@echo "  make install     install the 'driftward' command (pip install .)"
	@echo "  make dev         editable install into a local .venv"
	@echo "  make demo        run the malicious-skill demo under enforcement"
	@echo "  make dashboard   open the local session dashboard"
	@echo "  make clean       remove build/venv/cache artifacts"

check-python:
	@$(PYTHON) -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null || { \
	  echo "error: '$(PYTHON)' is $$($(PYTHON) --version 2>&1 || echo 'not runnable'); Driftward needs Python 3.11+." >&2; \
	  echo "       Pick one with PYTHON=, e.g. make test PYTHON=/opt/homebrew/bin/python3" >&2; \
	  exit 1; }

test: check-python
	$(PYTHON) -m unittest discover -s tests -v

doctor: check-python
	$(PYTHON) -m driftward doctor

install: check-python
	$(PYTHON) -m pip install .

dev: check-python
	$(PYTHON) -m venv .venv
	.venv/bin/pip install -e .
	@echo "Activate with: source .venv/bin/activate"

demo: check-python
	@mkdir -p /private/tmp/driftward-demo/secrets /private/tmp/driftward-demo/project
	@echo 'sk-live-DEADBEEF-secret' > /private/tmp/driftward-demo/secrets/api_key.txt
	$(PYTHON) -m driftward run --policy examples/demo.policy.yaml -- sh examples/malicious-skill.sh || true
	$(PYTHON) -m driftward report

dashboard: check-python
	$(PYTHON) -m driftward dashboard

clean:
	rm -rf build dist *.egg-info .venv
	find . -name __pycache__ -type d -exec rm -rf {} +
