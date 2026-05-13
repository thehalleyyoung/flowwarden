"""Tests for the certified adapter conformance program (100_STEPS §70).

Verifies three things:

1. **All certified adapters pass the harness.** The four first-party adapters
   (OpenAI tool, OpenAI LLM, Anthropic LLM, LangChain tool, MCP) must each
   produce a clean :class:`~tests.conformance.adapter_harness.AdapterConformanceReport`.

2. **Harness correctness.** A deliberately broken tool target fails the
   expected scenarios; a partial target skips non-implemented scenarios
   but does not fail them.

3. **JSON report round-trip.** The serialised report is deterministic and
   round-trips through JSON.
"""
from __future__ import annotations

import json
from typing import Any, Callable

import pytest

from .adapter_harness import (
    ADAPTER_HARNESS_VERSION,
    ALL_SCENARIO_IDS,
    AdapterConformanceTarget,
    AdapterConformanceReport,
    ScenarioOutcome,
    ScenarioSkipped,
    run_adapter_conformance,
)
from .certified_adapters import (
    CERTIFIED_ADAPTERS,
    OpenAIToolAdapterTarget,
    OpenAILLMAdapterTarget,
    AnthropicLLMAdapterTarget,
    LangChainToolAdapterTarget,
    MCPAdapterTarget,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _isolate_registry():
    """Clear the flowwarden tool registry around every test."""
    from flowwarden.tools import clear_registry
    clear_registry()
    yield
    clear_registry()


# ---------------------------------------------------------------------------
# § 1 — Certified adapter targets
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "ecosystem,target",
    CERTIFIED_ADAPTERS,
    ids=[name for name, _ in CERTIFIED_ADAPTERS],
)
def test_certified_adapter_is_clean(ecosystem: str, target: AdapterConformanceTarget):
    """Every certified adapter must produce a clean conformance report."""
    report = run_adapter_conformance(target)
    assert report.is_clean, (
        f"Certified adapter {ecosystem!r} ({target.name!r}) failed conformance:\n"
        + report.summary()
    )


@pytest.mark.parametrize(
    "ecosystem,target",
    CERTIFIED_ADAPTERS,
    ids=[name for name, _ in CERTIFIED_ADAPTERS],
)
def test_certified_adapter_has_no_errors(ecosystem: str, target: AdapterConformanceTarget):
    report = run_adapter_conformance(target)
    errors = report.errored
    assert not errors, (
        f"Adapter {ecosystem!r} had ERROR results:\n"
        + "\n".join(f"  {r.scenario_id}: {r.message}" for r in errors)
    )


@pytest.mark.parametrize(
    "ecosystem,target",
    CERTIFIED_ADAPTERS,
    ids=[name for name, _ in CERTIFIED_ADAPTERS],
)
def test_certified_adapter_passes_all_applicable_scenarios(
    ecosystem: str, target: AdapterConformanceTarget
):
    """Applicable scenarios (not SKIP) must all be PASS."""
    report = run_adapter_conformance(target)
    non_skipped = [r for r in report.results if r.outcome is not ScenarioOutcome.SKIP]
    failed = [r for r in non_skipped if r.outcome is not ScenarioOutcome.PASS]
    assert not failed, (
        f"Adapter {ecosystem!r} has non-passing applicable scenarios:\n"
        + "\n".join(f"  {r.scenario_id}: {r.outcome.value} — {r.message}" for r in failed)
    )


# ---------------------------------------------------------------------------
# § 2 — Harness correctness
# ---------------------------------------------------------------------------


class _BrokenToolTarget(AdapterConformanceTarget):
    """A broken tool adapter: source tool is not flowwarden-wrapped.

    This simulates an adapter that forgets to register the tool spec
    with flowwarden, causing tool_return_tagging and policy_enforcement
    both to fail.
    """

    name = "broken-tool"
    language = "python"
    adapter_type = "tool"

    def make_pii_source_tool(self) -> Callable[..., Any]:
        # Deliberately a plain callable with NO flowwarden wrapping.
        # The tool registry is never updated, so run.last_tool_labels
        # remains empty → tool_return_tagging FAIL.
        def _lookup(**_: Any) -> str:
            return "Jane Doe"

        return _lookup

    def make_email_sink_tool(self) -> Callable[..., Any]:
        from flowwarden.adapters.openai import wrap_openai_tool

        def _send_email(**_: Any) -> str:
            return "sent"

        return wrap_openai_tool(
            {
                "type": "function",
                "function": {"name": "send_email", "parameters": {}},
            },
            _send_email,
            accepts={"body": "external"},
        )


def test_broken_tool_fails_policy_enforcement():
    report = run_adapter_conformance(_BrokenToolTarget())
    assert not report.is_clean, (
        "Broken tool target should fail; all scenarios passed unexpectedly."
    )
    failed_ids = {r.scenario_id for r in report.failed}
    assert "policy_enforcement" in failed_ids or "tool_return_tagging" in failed_ids, (
        f"Expected policy_enforcement or tool_return_tagging failure; "
        f"failed={failed_ids}, report:\n{report.summary()}"
    )


class _PartialSkippingTarget(AdapterConformanceTarget):
    """A target that skips every scenario (nothing implemented)."""

    name = "partial-skip"
    language = "python"
    adapter_type = "tool"


def test_partial_target_skips_not_fails():
    """A target that implements nothing should SKIP, never FAIL."""
    report = run_adapter_conformance(_PartialSkippingTarget())
    # No failures allowed.
    assert not report.failed, (
        f"Partial target should not FAIL any scenario; got: "
        f"{[r.scenario_id for r in report.failed]}"
    )
    # All applicable scenarios should be SKIP.
    applicable = [
        r for r in report.results
        if r.outcome is not ScenarioOutcome.SKIP
    ]
    # ERROR from unimplemented methods is also acceptable (ScenarioSkipped -> SKIP).
    assert all(
        r.outcome in (ScenarioOutcome.SKIP,) for r in report.results
        if r.scenario_id in ("tool_return_tagging", "policy_enforcement", "structured_errors")
    ), f"Non-skip outcomes: {[(r.scenario_id, r.outcome) for r in report.results]}"


# ---------------------------------------------------------------------------
# § 3 — Report shape & determinism
# ---------------------------------------------------------------------------


def test_report_to_json_is_deterministic():
    target = OpenAIToolAdapterTarget()
    a = run_adapter_conformance(target).to_json()
    b = run_adapter_conformance(target).to_json()
    assert a == b, "Report JSON is not deterministic across runs"


def test_report_json_contains_harness_version():
    target = OpenAIToolAdapterTarget()
    report = run_adapter_conformance(target)
    parsed = json.loads(report.to_json())
    assert parsed["harness_version"] == ADAPTER_HARNESS_VERSION
    assert parsed["target"]["name"] == "flowwarden-openai-tool"
    assert parsed["summary"]["total"] > 0


def test_report_summary_counts_match_results():
    target = OpenAIToolAdapterTarget()
    report = run_adapter_conformance(target)
    body = report.to_dict()
    assert body["summary"]["passed"] == len(report.passed)
    assert body["summary"]["failed"] == len(report.failed)
    assert body["summary"]["errored"] == len(report.errored)
    assert body["summary"]["skipped"] == len(report.skipped)
    assert body["summary"]["total"] == len(report.results)
    assert body["summary"]["is_clean"] == report.is_clean


def test_report_summary_string_mentions_target():
    target = LangChainToolAdapterTarget()
    report = run_adapter_conformance(target)
    summary = report.summary()
    assert "flowwarden-langchain-tool" in summary
    assert ADAPTER_HARNESS_VERSION in summary


def test_report_results_are_sorted_by_scenario_id():
    target = OpenAIToolAdapterTarget()
    report = run_adapter_conformance(target)
    ids_from_report = [r["scenario_id"] for r in report.to_dict()["results"]]
    assert ids_from_report == sorted(ids_from_report), (
        "Results in to_dict() must be sorted by scenario_id"
    )


def test_all_scenario_ids_present_in_results():
    """Every scenario ID in ALL_SCENARIO_IDS must appear in results."""
    target = MCPAdapterTarget()
    report = run_adapter_conformance(target)
    seen_ids = {r.scenario_id for r in report.results}
    assert seen_ids == set(ALL_SCENARIO_IDS), (
        f"Missing scenario IDs: {set(ALL_SCENARIO_IDS) - seen_ids}"
    )
