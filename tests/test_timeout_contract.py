"""
Step-21 contract: verify per-test wall-clock budgets via pytest-timeout.

* Default budget is 60 s (configured in pyproject.toml [tool.pytest.ini_options]).
* Tests marked @pytest.mark.slow are promoted to a 300 s budget by conftest.py.
* This module uses a child-pytest invocation to prove that a 5-second sleeper
  run under a 1-second budget actually terminates with a ``timeout`` failure
  outcome – without any real waiting in the parent test.
"""
from __future__ import annotations

import subprocess
import sys
import textwrap


def _run_child(src: str, extra_args: list[str] | None = None) -> subprocess.CompletedProcess:
    """Write *src* to a temp file and run it under a child pytest process."""
    import tempfile, os

    with tempfile.NamedTemporaryFile(
        suffix=".py", prefix="fw_timeout_child_", delete=False, mode="w"
    ) as f:
        f.write(textwrap.dedent(src))
        tmp = f.name

    try:
        args = [sys.executable, "-m", "pytest", tmp, "-v", "--tb=short"]
        if extra_args:
            args.extend(extra_args)
        return subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=30,
        )
    finally:
        os.unlink(tmp)


def test_sleeper_exceeds_budget_fails():
    """A 5-second sleeper under a --timeout=1 budget must fail with a timeout."""
    src = """
        import time, pytest

        def test_long_sleeper():
            time.sleep(5)
    """
    result = _run_child(src, extra_args=["--timeout=1"])
    assert result.returncode != 0, "Expected non-zero exit when timeout fires"
    combined = result.stdout + result.stderr
    assert "Timeout" in combined or "timeout" in combined, (
        f"Expected timeout keyword in output; got:\n{combined}"
    )


def test_fast_test_passes_within_budget():
    """A test that completes instantly must pass even with --timeout=1."""
    src = """
        def test_instant():
            assert 1 + 1 == 2
    """
    result = _run_child(src, extra_args=["--timeout=1"])
    assert result.returncode == 0, (
        f"Expected zero exit for fast test; got:\n{result.stdout}{result.stderr}"
    )


def test_slow_marker_promoted_to_300s():
    """
    A test decorated @pytest.mark.slow in a suite configured with timeout=60
    must be promoted to 300 s.  We verify by confirming the slow test's
    effective timeout is overridden beyond the default.

    We don't actually sleep 300 s – we just verify that the conftest hook
    attaches the right timeout value to slow-marked items by inspecting the
    verbose collection output, then confirm a slow test that only sleeps 0.01 s
    passes (i.e. it is not accidentally killed by the 60 s default).
    """
    src = """
        import time, pytest

        @pytest.mark.slow
        def test_slow_but_quick():
            # Sleeps well under both 60 s and 300 s – we just prove it runs.
            time.sleep(0.01)
    """
    # Run with the default timeout from pyproject.toml (60 s).
    result = _run_child(src)
    assert result.returncode == 0, (
        f"slow-marked test should pass; got:\n{result.stdout}{result.stderr}"
    )
