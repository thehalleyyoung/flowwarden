# flowwarden — contributor entry-point.
#
# Step 9 of `100_STEPS.md`: a single `make all` command that runs
# lint + typecheck + test + bench + docs, so that contributors and CI
# agree on what "is this branch green?" means.
#
# Targets:
#   make install     editable install + dev tooling
#   make lint        ruff (mirrors `[tool.ruff]` in pyproject.toml)
#   make typecheck   mypy (strict on the modules in pyproject overrides)
#   make test        pytest (the default fast suite)
#   make smoke       just the per-Python-version smoke
#   make bench       run benchmark scripts under benchmarks/
#   make docs        build the HTML docs (requires sphinx or mkdocs)
#   make coverage    pytest with coverage report
#   make coverage-critical  enforce 90%/80% tiered coverage floors (Step 29)
#   make check       lint + typecheck + test (the fast PR gate)
#   make all         check + bench + docs (full parity with CI)
#   make clean       remove caches & build artefacts
#
# `check` is what CI runs on every PR; `all` matches the full CI
# pipeline. Running `make check` locally before pushing is the contract.

PY ?= python3
PIP ?= $(PY) -m pip
PYTEST ?= $(PY) -m pytest

.PHONY: help install lint typecheck type test smoke bench docs coverage coverage-critical check version-check all clean

help:
	@echo "flowwarden — make targets"
	@echo "  make install            editable install + dev tooling"
	@echo "  make lint               ruff"
	@echo "  make typecheck          mypy"
	@echo "  make test               pytest (fast suite)"
	@echo "  make smoke              per-Python-version smoke"
	@echo "  make bench              run benchmark scripts"
	@echo "  make docs               build HTML docs"
	@echo "  make coverage           pytest with coverage"
	@echo "  make coverage-critical  enforce 90%/80% tiered coverage floors (Step 29)"
	@echo "  make check              lint + typecheck + version-check + test (the PR gate)"
	@echo "  make version-check      verify version is in sync across all consumers"
	@echo "  make all                check + bench + docs (full CI parity)"
	@echo "  make clean              remove caches & build artefacts"

install:
	$(PIP) install --upgrade pip
	$(PIP) install -e .
	$(PIP) install pytest pytest-cov hypothesis ruff mypy pyyaml

lint:
	$(PY) -m ruff check flowwarden tests

# `typecheck` is the canonical target; `type` is a legacy alias.
typecheck:
	$(PY) -m mypy flowwarden/ --ignore-missing-imports

type: typecheck

test:
	$(PYTEST) -q

smoke:
	$(PYTEST) -q tests/test_smoke.py

bench:
	@echo "Running available benchmark scripts..."
	@for script in benchmarks/**/*.py benchmarks/*.py; do \
	    [ -f "$$script" ] && $(PY) "$$script" --offline || true; \
	done
	@echo "Benchmarks complete."

docs:
	@if command -v mkdocs >/dev/null 2>&1; then \
	    mkdocs build --strict; \
	elif command -v sphinx-build >/dev/null 2>&1; then \
	    sphinx-build -b html docs/ docs/_build/html; \
	else \
	    echo "No docs builder found (install mkdocs or sphinx). Skipping."; \
	fi

coverage:
	$(PYTEST) -q --cov=flowwarden --cov-report=term-missing --cov-report=xml

# Step 29 of 100_STEPS.md: tiered coverage floors.
# Tier 1 — critical modules: ≥ 90% per file.
#   flowwarden/labels.py, flowwarden/policy.py,
#   flowwarden/sidechannel.py, flowwarden/provenance/store.py
# Tier 2 — remaining flowwarden modules: aggregate ≥ 80%.
# Enforced by scripts/check_coverage_gate.py (called after pytest --cov run).
coverage-critical:
	$(PYTEST) -q --cov=flowwarden --cov-report=term-missing --cov-report=json
	$(PY) scripts/check_coverage_gate.py

# The fast PR gate: lint before type before test.
check: lint typecheck version-check test

version-check:
	$(PY) scripts/sync_version.py --check

# Full CI parity: everything.
all: check bench docs

clean:
	rm -rf build dist *.egg-info .pytest_cache .mypy_cache .ruff_cache .coverage htmlcov
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
