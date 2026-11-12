PY ?= python3.11
.PHONY: setup run test
setup:
	$(PY) -m venv .venv && .venv/bin/pip install -e ".[dev]"
run:
	PATH="$(CURDIR)/.venv/bin:$$PATH" .venv/bin/python examples/demo.py
test:
	.venv/bin/pytest -q
