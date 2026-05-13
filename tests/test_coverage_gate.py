"""Coverage gating regression test — Step 29 of ``100_STEPS.md``.

Step 29 requires two tiered coverage floors:

Tier 1 — critical modules (≥ 90% each):
  * ``flowwarden/labels.py``        — the label lattice.
  * ``flowwarden/policy.py``        — the policy DSL evaluator.
  * ``flowwarden/sidechannel.py``   — the marker sidechannel.
  * ``flowwarden/provenance/store.py`` — the provenance graph store.

Tier 2 — remaining flowwarden modules: aggregate ≥ 80%.

The floor is enforced in four places, each pinned by a test below:

1. ``pyproject.toml`` declares ``[tool.coverage.run]`` /
   ``[tool.coverage.report]`` so coverage invocations are deterministic.
2. ``scripts/check_coverage_gate.py`` is the authoritative gate script
   used by both Makefile and CI.
3. The ``Makefile`` exposes a ``coverage-critical`` target that runs
   pytest --cov and then calls the gate script.
4. The ``ci.yml`` workflow has a ``coverage-critical`` job that does
   the same, gating merges.

If pytest-cov is installed and ``FLOWWARDEN_RUN_COVERAGE_GATE=1`` is set,
we additionally measure the four critical modules in-process and assert
the floors directly.
"""
from __future__ import annotations

import pathlib
import subprocess
import sys

import pytest


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PYPROJECT = REPO_ROOT / "pyproject.toml"
MAKEFILE = REPO_ROOT / "Makefile"
CI_YML = REPO_ROOT / ".github" / "workflows" / "ci.yml"
GATE_SCRIPT = REPO_ROOT / "scripts" / "check_coverage_gate.py"

# The four modules with a ≥ 90% per-file floor (Tier 1).
CRITICAL_MODULES = (
    "flowwarden/labels.py",
    "flowwarden/policy.py",
    "flowwarden/sidechannel.py",
    "flowwarden/provenance/store.py",
)
CRITICAL_FLOOR = 90.0
OVERALL_FLOOR = 80.0


def test_pyproject_declares_coverage_config() -> None:
    if not PYPROJECT.is_file():
        pytest.skip("not running from a source checkout")
    text = PYPROJECT.read_text(encoding="utf-8")
    assert "[tool.coverage.run]" in text, "pyproject is missing [tool.coverage.run]"
    assert "[tool.coverage.report]" in text, "pyproject is missing [tool.coverage.report]"
    assert "branch = true" in text, "branch coverage should be enabled"


def test_gate_script_exists_and_documents_thresholds() -> None:
    """scripts/check_coverage_gate.py must exist and reference both floors."""
    if not GATE_SCRIPT.is_file():
        pytest.skip("not running from a source checkout")
    text = GATE_SCRIPT.read_text(encoding="utf-8")
    assert "90" in text, "gate script missing 90% tier-1 threshold"
    assert "80" in text, "gate script missing 80% tier-2 threshold"
    for module in CRITICAL_MODULES:
        assert module in text, f"gate script does not reference critical module {module}"


def test_makefile_exposes_coverage_critical_target() -> None:
    if not MAKEFILE.is_file():
        pytest.skip("not running from a source checkout")
    text = MAKEFILE.read_text(encoding="utf-8")
    assert "coverage-critical:" in text, "Makefile missing coverage-critical target"
    assert "check_coverage_gate.py" in text, (
        "Makefile coverage-critical target must call scripts/check_coverage_gate.py"
    )


def test_ci_workflow_enforces_coverage_floor() -> None:
    if not CI_YML.is_file():
        pytest.skip("not running from a source checkout")
    text = CI_YML.read_text(encoding="utf-8")
    assert "coverage-critical" in text, "ci.yml missing coverage-critical job"
    assert "check_coverage_gate.py" in text, (
        "ci.yml coverage-critical job must call scripts/check_coverage_gate.py"
    )


def _have_pytest_cov() -> bool:
    try:
        import pytest_cov  # noqa: F401
    except Exception:
        return False
    return True


@pytest.mark.skipif(
    not _have_pytest_cov() or not __import__("os").environ.get("FLOWWARDEN_RUN_COVERAGE_GATE"),
    reason=(
        "in-process coverage gate is opt-in (set FLOWWARDEN_RUN_COVERAGE_GATE=1); "
        "CI runs it in a dedicated job"
    ),
)
def test_critical_modules_meet_floor_in_process() -> None:
    """Run the gate script as a subprocess after measuring full suite coverage."""
    import os
    env = {**os.environ, "FLOWWARDEN_RUN_COVERAGE_GATE": ""}
    # Measure coverage on the full package so all four critical modules
    # are exercised across the entire test suite.
    measure_cmd = [
        sys.executable,
        "-m",
        "pytest",
        "--no-header",
        "-p", "no:cacheprovider",
        "-k", "not test_critical_modules_meet_floor_in_process",
        "--cov=flowwarden",
        "--cov-report=json",
        "tests",
    ]
    subprocess.run(
        measure_cmd,
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=600,
        env=env,
    )

    # Run the gate script; it reads the coverage.json generated above.
    gate_cmd = [sys.executable, str(GATE_SCRIPT)]
    proc = subprocess.run(
        gate_cmd,
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )
    out = proc.stdout + proc.stderr
    if proc.returncode != 0:
        pytest.fail(
            f"Coverage gate script exited {proc.returncode}:\n{out}"
        )
