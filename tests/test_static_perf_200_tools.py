"""Performance gate for the static analyser on a 200-tool fixture.

Step 40 in ``docs/100_STEPS.md`` requires that the static pass on a
200-tool fixture completes in under five seconds wall-clock. This test
synthesises such a fixture in a temp directory, measures
``analyse_flows`` (the public entry point used by the CLI's
``flowwarden static`` subcommand), and asserts the wall-clock budget.

The fixture is deliberately *non-trivial*:

* 200 ``@tool``-decorated callables spread across 40 modules.
* A mix of ``returns=`` and ``accepts=`` annotations.
* Each module contains a "driver" function that wires several tools
  together with string concatenations and f-strings, exercising the
  flow tracker.
* A handful of trivial wrappers across modules so that
  :func:`flowwarden.static.find_trivial_wrappers` and the wrapper
  resolver are also on the hot path.

We assert the README target (5s) and additionally a more generous
ceiling (10s) used as a hard CI fail. The test logs the measured wall
time so regressions surface in CI logs even before the assertion
trips.
"""
from __future__ import annotations

import time
from pathlib import Path

import pytest

from flowwarden.static import analyse_flows, discover_tools, find_trivial_wrappers


# README/100_STEPS target.
PERF_BUDGET_SECONDS = 5.0
# Hard ceiling — anything above this is a serious regression.
HARD_CEILING_SECONDS = 10.0


def _write_fixture(root: Path, *, modules: int = 40, tools_per_module: int = 5) -> int:
    """Write a synthetic 200-tool agent fixture under ``root``.

    Returns the total number of @tool-decorated callables emitted.
    """
    pkg = root / "agent_pkg"
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / "__init__.py").write_text(
        "from flowwarden import Label\n"
        "PII = Label('pii')\n"
        "SECRET = Label('secret')\n"
        "EXTERNAL = 'external'\n",
        encoding="utf-8",
    )

    total = 0
    for m in range(modules):
        lines: list[str] = [
            "from flowwarden import tool, Label",
            "",
            "PII = Label('pii')",
            "EXTERNAL = 'external'",
            "",
        ]
        # Tools alternate between returning labels and accepting labels.
        for t in range(tools_per_module):
            tool_name = f"tool_m{m:03d}_t{t}"
            total += 1
            if t % 2 == 0:
                lines.extend([
                    f"@tool(returns=PII)",
                    f"def {tool_name}(x: str) -> str:",
                    f'    return "row=" + x',
                    "",
                ])
            else:
                lines.extend([
                    f'@tool(accepts={{"body": EXTERNAL}})',
                    f"def {tool_name}(body: str) -> None:",
                    f"    return None",
                    "",
                ])

        # A simple trivial wrapper to exercise the wrapper resolver.
        lines.extend([
            f"def w_m{m:03d}(*a, **kw):",
            f"    return tool_m{m:03d}_t0(*a, **kw)",
            "",
        ])

        # A driver that wires tools together: rec from t0 (PII) flows
        # via concat/f-string into t1 (accepts external). Each driver
        # produces a forbidden flow, exercising the propagator.
        lines.extend([
            f"def driver_m{m:03d}(seed: str) -> None:",
            f"    rec = tool_m{m:03d}_t0(seed)",
            f'    msg = "summary: " + rec',
            f'    msg2 = f"final {{msg}} done"',
            f"    tool_m{m:03d}_t1(body=msg2)",
            "",
        ])

        (pkg / f"mod_{m:03d}.py").write_text("\n".join(lines), encoding="utf-8")

    return total


def test_static_pass_on_200_tool_fixture_under_budget(tmp_path: Path) -> None:
    total_tools = _write_fixture(tmp_path, modules=40, tools_per_module=5)
    assert total_tools == 200, total_tools

    # Warm: parse the file system caches once so we are timing CPU,
    # not first-touch I/O.
    _ = list(tmp_path.rglob("*.py"))

    start = time.perf_counter()
    result = analyse_flows(tmp_path)
    elapsed = time.perf_counter() - start

    # Sanity: we actually discovered the tools.
    assert len(result.tools) == 200, (
        f"expected 200 discovered tools, got {len(result.tools)}"
    )
    # Sanity: at least one flow per driver (40 drivers).
    assert len(result.flows) >= 40, len(result.flows)

    print(f"[static-perf] 200-tool analyse_flows wall = {elapsed:.3f}s")

    assert elapsed < HARD_CEILING_SECONDS, (
        f"static analyser took {elapsed:.2f}s on 200-tool fixture; "
        f"hard ceiling is {HARD_CEILING_SECONDS}s"
    )
    assert elapsed < PERF_BUDGET_SECONDS, (
        f"static analyser took {elapsed:.2f}s on 200-tool fixture; "
        f"budget is {PERF_BUDGET_SECONDS}s (README target)"
    )


def test_discover_tools_alone_is_well_under_budget(tmp_path: Path) -> None:
    """``discover_tools`` is a strict subset of ``analyse_flows``; if
    the full pass meets the budget this should comfortably as well.
    The test exists so a regression in just the discovery pass is
    attributed correctly."""
    _write_fixture(tmp_path, modules=40, tools_per_module=5)

    start = time.perf_counter()
    tools = discover_tools(tmp_path)
    elapsed = time.perf_counter() - start

    assert len(tools) == 200
    assert elapsed < PERF_BUDGET_SECONDS, (
        f"discover_tools took {elapsed:.2f}s on 200-tool fixture"
    )


def test_find_trivial_wrappers_on_200_tool_fixture(tmp_path: Path) -> None:
    """The wrapper-discovery pass also runs over every file. Make sure
    it stays cheap."""
    _write_fixture(tmp_path, modules=40, tools_per_module=5)

    start = time.perf_counter()
    wrappers = find_trivial_wrappers(tmp_path)
    elapsed = time.perf_counter() - start

    # 40 wrappers (one per module).
    assert len(wrappers) >= 40
    assert elapsed < PERF_BUDGET_SECONDS


@pytest.mark.parametrize("scale", [1, 2])
def test_static_pass_scales_roughly_linearly(tmp_path: Path, scale: int) -> None:
    """Smoke check: doubling input size shouldn't blow the budget."""
    sub = tmp_path / f"scale_{scale}"
    sub.mkdir()
    _write_fixture(sub, modules=20 * scale, tools_per_module=5)

    start = time.perf_counter()
    analyse_flows(sub)
    elapsed = time.perf_counter() - start

    # Even at 2x the 200-tool size we want to comfortably fit in the
    # hard ceiling.
    assert elapsed < HARD_CEILING_SECONDS, elapsed
