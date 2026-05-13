"""
Step-22 contract: verify the ``online`` marker is default-skipped.

* ``@pytest.mark.online`` tests are skipped when neither ``--run-online`` nor
  ``FLOWWARDEN_RUN_ONLINE`` is set.
* Passing ``--run-online`` opts in.
* Setting ``FLOWWARDEN_RUN_ONLINE`` to a truthy value opts in.
* Every documented falsy ``FLOWWARDEN_RUN_ONLINE`` value keeps the skip.

All assertions are made via child-pytest invocations so the parent suite
never actually requires a network connection.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

import pytest

# ---------------------------------------------------------------------------
# Falsy values that the implementation treats as "do not run online tests".
# Must stay in sync with ``tests/conftest.py::_FALSY_ENV_VALUES``.
# ---------------------------------------------------------------------------
FALSY_ENV_VALUES = ["0", "false", "no", "off", ""]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_TESTS_DIR = Path(__file__).resolve().parent
_ROOT = _TESTS_DIR.parent


def _run_child(
    src: str,
    *,
    extra_args: list[str] | None = None,
    env_overrides: dict[str, str] | None = None,
) -> subprocess.CompletedProcess:
    """Write *src* to a temp file and run it under a child pytest process.

    The child process inherits the current environment but with
    ``FLOWWARDEN_RUN_ONLINE`` unset by default (override via *env_overrides*).
    The child also inherits the project root on ``PYTHONPATH`` so it can
    import ``conftest`` helpers.
    """
    with tempfile.NamedTemporaryFile(
        suffix=".py",
        prefix="fw_online_child_",
        delete=False,
        mode="w",
        dir=str(_TESTS_DIR),
    ) as f:
        f.write(textwrap.dedent(src))
        tmp = Path(f.name)

    try:
        env = os.environ.copy()
        # Scrub any ambient online opt-in so tests are isolated.
        env.pop("FLOWWARDEN_RUN_ONLINE", None)
        if env_overrides:
            env.update(env_overrides)

        args = [
            sys.executable, "-m", "pytest",
            str(tmp),
            "-v", "--tb=short",
            # Use the project conftest so the online skip-logic is active.
            f"--override-ini=testpaths={_TESTS_DIR}",
        ]
        if extra_args:
            args.extend(extra_args)

        return subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
            cwd=str(_ROOT),
        )
    finally:
        tmp.unlink(missing_ok=True)


_ONLINE_TEST_SRC = """
import pytest

@pytest.mark.online
def test_needs_network():
    # If this runs, we should see PASSED; if skipped, SKIPPED.
    assert True
"""


# ---------------------------------------------------------------------------
# Contract tests
# ---------------------------------------------------------------------------


def test_online_marker_skipped_by_default():
    """Without any opt-in, ``@pytest.mark.online`` tests must be skipped."""
    result = _run_child(_ONLINE_TEST_SRC)
    combined = result.stdout + result.stderr
    assert "skipped" in combined.lower() or "SKIPPED" in combined, (
        f"Expected SKIPPED in child output; got:\n{combined}"
    )
    assert "PASSED" not in combined, (
        f"online test must NOT pass when no opt-in is present; got:\n{combined}"
    )


def test_online_marker_runs_with_flag():
    """Passing ``--run-online`` must allow online tests to execute."""
    result = _run_child(_ONLINE_TEST_SRC, extra_args=["--run-online"])
    combined = result.stdout + result.stderr
    assert result.returncode == 0, (
        f"Expected zero exit when --run-online is passed; got:\n{combined}"
    )
    assert "PASSED" in combined, (
        f"online test must PASS when --run-online is passed; got:\n{combined}"
    )


def test_online_marker_runs_with_env_var():
    """Setting ``FLOWWARDEN_RUN_ONLINE=1`` must allow online tests to execute."""
    result = _run_child(
        _ONLINE_TEST_SRC,
        env_overrides={"FLOWWARDEN_RUN_ONLINE": "1"},
    )
    combined = result.stdout + result.stderr
    assert result.returncode == 0, (
        f"Expected zero exit when FLOWWARDEN_RUN_ONLINE=1; got:\n{combined}"
    )
    assert "PASSED" in combined, (
        f"online test must PASS when FLOWWARDEN_RUN_ONLINE=1; got:\n{combined}"
    )


@pytest.mark.parametrize("falsy_val", FALSY_ENV_VALUES)
def test_online_marker_skipped_for_falsy_env(falsy_val: str):
    """Every documented falsy FLOWWARDEN_RUN_ONLINE value must keep the skip."""
    result = _run_child(
        _ONLINE_TEST_SRC,
        env_overrides={"FLOWWARDEN_RUN_ONLINE": falsy_val},
    )
    combined = result.stdout + result.stderr
    assert "SKIPPED" in combined or "skipped" in combined, (
        f"Expected SKIPPED for FLOWWARDEN_RUN_ONLINE={falsy_val!r}; got:\n{combined}"
    )
    assert "PASSED" not in combined, (
        f"online test must NOT pass when FLOWWARDEN_RUN_ONLINE={falsy_val!r}; got:\n{combined}"
    )


def test_non_online_test_always_runs():
    """A test without the online marker must always run regardless of opt-in."""
    src = """
        def test_plain():
            assert 1 + 1 == 2
    """
    for extra in [[], ["--run-online"]]:
        result = _run_child(src, extra_args=extra)
        assert result.returncode == 0, (
            f"Plain test must pass (extra={extra}); got:\n{result.stdout}{result.stderr}"
        )
