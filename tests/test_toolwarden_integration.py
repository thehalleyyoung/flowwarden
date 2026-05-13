"""Tests for ``flowwarden.integrations.toolwarden``.

The ``toolwarden`` package is mocked entirely so these tests run offline
without a toolwarden install.  The integration logic is exercised against
minimal stub implementations of ``toolwarden.audit.AuditLog``,
``toolwarden.audit.AuditEntry``, ``toolwarden.decision.Decision``, and
``toolwarden.decision.Outcome``.
"""
from __future__ import annotations

import sys
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional
from types import ModuleType
from unittest.mock import patch

import pytest

from flowwarden import Label, tool
from flowwarden.integrations.toolwarden import (
    _ATTESTATION_TOOL,
    _PRINCIPAL_PREFIX,
    _principal,
    cross_reference_decisions,
    dataflow_attestation_for_run,
    per_call_decisions,
    run_with_toolwarden,
    ToolwardenAgentRun,
)
from flowwarden.policy import parse_policy
from flowwarden.runtime import FlowViolation
from flowwarden.tools import clear_registry


# ---------------------------------------------------------------------------
# Minimal toolwarden stubs
# ---------------------------------------------------------------------------


class FakeOutcome(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    REDACT = "redact"
    REQUIRE_APPROVAL = "require_approval"
    DRY_RUN = "dry_run"
    SANDBOX = "sandbox"


@dataclass
class FakeDecision:
    outcome: FakeOutcome
    tool: str
    args: Dict[str, Any]
    reasons: List[str] = field(default_factory=list)
    matched_rules: List[str] = field(default_factory=list)
    rewritten_args: Optional[Dict[str, Any]] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def allowed(self) -> bool:
        return self.outcome in (FakeOutcome.ALLOW, FakeOutcome.REDACT)


_FAKE_COUNTER = 0


def _fake_new_decision_id(ts: Optional[float] = None) -> str:
    global _FAKE_COUNTER
    _FAKE_COUNTER += 1
    return f"fake-decision-id-{_FAKE_COUNTER:04d}"


@dataclass
class FakeAuditEntry:
    ts: float
    principal: str
    tool: str
    outcome: str
    reasons: List[str]
    matched_rules: List[str]
    args: Dict[str, Any]
    rewritten_args: Optional[Dict[str, Any]] = None
    channel: str = "request"
    prev_hash: Optional[str] = None
    entry_hash: Optional[str] = None
    policy_version_id: Optional[str] = None
    decision_id: Optional[str] = None
    parent_decision_id: Optional[str] = None
    agent_chain: List[str] = field(default_factory=list)

    @classmethod
    def from_decision(
        cls,
        decision: FakeDecision,
        principal: str,
        ts: Optional[float] = None,
        channel: str = "request",
        policy_version_id: Optional[str] = None,
        decision_id: Optional[str] = None,
        parent_decision_id: Optional[str] = None,
        agent_chain: Optional[List[str]] = None,
    ) -> "FakeAuditEntry":
        version = policy_version_id
        if version is None and decision.metadata:
            version = decision.metadata.get("policy_version_id")
        ts_ = ts if ts is not None else time.time()
        return cls(
            ts=ts_,
            principal=principal,
            tool=decision.tool,
            outcome=decision.outcome.value,
            reasons=list(decision.reasons),
            matched_rules=list(decision.matched_rules),
            args=dict(decision.args),
            rewritten_args=decision.rewritten_args,
            channel=channel,
            policy_version_id=version,
            decision_id=decision_id or _fake_new_decision_id(ts_),
            parent_decision_id=parent_decision_id,
            agent_chain=list(agent_chain) if agent_chain else [],
        )


class FakeAuditLog:
    def __init__(self) -> None:
        self.entries: List[FakeAuditEntry] = []

    def record(self, entry: FakeAuditEntry) -> FakeAuditEntry:
        self.entries.append(entry)
        return entry

    def __len__(self) -> int:
        return len(self.entries)

    def __iter__(self):
        return iter(self.entries)


def _make_toolwarden_modules() -> dict:
    """Build a minimal ``toolwarden`` sys.modules hierarchy."""
    tw = ModuleType("toolwarden")

    audit_mod = ModuleType("toolwarden.audit")
    audit_mod.AuditEntry = FakeAuditEntry  # type: ignore[attr-defined]
    audit_mod.AuditLog = FakeAuditLog      # type: ignore[attr-defined]

    decision_mod = ModuleType("toolwarden.decision")
    decision_mod.Decision = FakeDecision   # type: ignore[attr-defined]
    decision_mod.Outcome = FakeOutcome     # type: ignore[attr-defined]

    return {
        "toolwarden": tw,
        "toolwarden.audit": audit_mod,
        "toolwarden.decision": decision_mod,
    }


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

ALLOW_ALL = "allow label(*) flow_to tool(*).\nallow label(*) flow_to llm_call(*)."
FORBID_PII_EMAIL = "forbid label(pii) flow_to tool(send_email)."

PII = Label("pii", level="confidential")


@pytest.fixture(autouse=True)
def _clear_tools():
    clear_registry()
    yield
    clear_registry()


@pytest.fixture()
def tw_modules():
    """Inject fake toolwarden modules into sys.modules for the test."""
    mods = _make_toolwarden_modules()
    old = {k: sys.modules.get(k) for k in mods}
    sys.modules.update(mods)
    yield mods
    for k, v in old.items():
        if v is None:
            sys.modules.pop(k, None)
        else:
            sys.modules[k] = v


def _run_context(policy_text: str, audit_log=None):
    """Return a :class:`ToolwardenAgentRun` context manager.

    The ``tw_modules`` fixture must already be active (sys.modules patched)
    when the returned context is entered.
    """
    return run_with_toolwarden(policy_text, audit_log=audit_log)


# ---------------------------------------------------------------------------
# Unit: _principal helper
# ---------------------------------------------------------------------------


def test_principal_format():
    assert _principal("abc-123") == f"{_PRINCIPAL_PREFIX}abc-123"


# ---------------------------------------------------------------------------
# Unit: cross_reference_decisions / dataflow_attestation_for_run / per_call_decisions
# ---------------------------------------------------------------------------


class TestQueryHelpers:
    """Test the query helpers against a pre-populated FakeAuditLog."""

    def _populate_log(self, run_id: str) -> FakeAuditLog:
        log = FakeAuditLog()
        principal = _principal(run_id)
        other_principal = _principal("other-run")

        def _entry(tool_name: str, run_principal: str) -> FakeAuditEntry:
            d = FakeDecision(
                outcome=FakeOutcome.ALLOW,
                tool=tool_name,
                args={},
            )
            return FakeAuditEntry.from_decision(d, principal=run_principal)

        log.record(_entry("get_customer", principal))
        log.record(_entry("send_email", other_principal))  # different run
        log.record(_entry("get_customer", principal))
        log.record(
            FakeAuditEntry.from_decision(
                FakeDecision(
                    outcome=FakeOutcome.ALLOW,
                    tool=_ATTESTATION_TOOL,
                    args={"fw_run_id": run_id, "fw_graph_hash": "sha256:abc"},
                ),
                principal=principal,
            )
        )
        return log

    def test_cross_reference_decisions_returns_own_entries(self):
        log = self._populate_log("run-99")
        entries = cross_reference_decisions("run-99", log)
        assert len(entries) == 3  # 2 calls + 1 attestation
        assert all(e.principal == _principal("run-99") for e in entries)

    def test_cross_reference_excludes_other_runs(self):
        log = self._populate_log("run-99")
        entries = cross_reference_decisions("other-run", log)
        assert len(entries) == 1
        assert entries[0].tool == "send_email"

    def test_cross_reference_empty_log(self):
        log = FakeAuditLog()
        assert cross_reference_decisions("no-such-run", log) == []

    def test_dataflow_attestation_for_run_finds_entry(self):
        log = self._populate_log("run-99")
        att = dataflow_attestation_for_run("run-99", log)
        assert att is not None
        assert att.tool == _ATTESTATION_TOOL
        assert att.args["fw_graph_hash"] == "sha256:abc"

    def test_dataflow_attestation_for_run_returns_none_when_absent(self):
        log = FakeAuditLog()
        assert dataflow_attestation_for_run("run-99", log) is None

    def test_per_call_decisions_excludes_attestation(self):
        log = self._populate_log("run-99")
        calls = per_call_decisions("run-99", log)
        assert len(calls) == 2
        assert all(e.tool != _ATTESTATION_TOOL for e in calls)

    def test_per_call_decisions_empty_when_no_calls(self):
        log = FakeAuditLog()
        assert per_call_decisions("run-99", log) == []


# ---------------------------------------------------------------------------
# Unit: ToolwardenAgentRun — entry without toolwarden installed
# ---------------------------------------------------------------------------


class TestImportError:
    def test_enter_raises_import_error_without_toolwarden(self, tmp_path):
        """__enter__ raises ImportError when toolwarden is absent."""
        for key in list(sys.modules):
            if key.startswith("toolwarden"):
                sys.modules.pop(key)
        policy = parse_policy(ALLOW_ALL)
        run = ToolwardenAgentRun(policy=policy)
        with pytest.raises(ImportError, match="toolwarden"):
            run.__enter__()


# ---------------------------------------------------------------------------
# Unit: ToolwardenAgentRun — happy path (allow-all policy)
# ---------------------------------------------------------------------------


class TestAllowAllPolicy:
    def test_allow_all_tool_call_writes_one_entry(self, tw_modules):
        @tool(returns=lambda r: Label("public"))
        def get_info(x: str) -> str:
            return f"info:{x}"

        with _run_context(ALLOW_ALL) as run:
            get_info("hello")

        calls = per_call_decisions(run.run_id, run.toolwarden_audit_log)
        assert len(calls) == 1
        assert calls[0].principal == _principal(run.run_id)
        assert calls[0].outcome == "allow"

    def test_allow_all_writes_attestation_on_exit(self, tw_modules):
        with _run_context(ALLOW_ALL) as run:
            pass

        att = dataflow_attestation_for_run(run.run_id, run.toolwarden_audit_log)
        assert att is not None
        assert att.tool == _ATTESTATION_TOOL
        assert att.args["fw_run_id"] == run.run_id
        assert att.args["fw_status"] == "ok"

    def test_attestation_records_error_status_on_exception(self, tw_modules):
        run = _run_context(ALLOW_ALL)
        with pytest.raises(RuntimeError):
            with run:
                raise RuntimeError("boom")

        att = dataflow_attestation_for_run(run.run_id, run.toolwarden_audit_log)
        assert att is not None
        assert att.args["fw_status"] == "error"

    def test_llm_call_writes_one_entry(self, tw_modules):
        with _run_context(ALLOW_ALL) as run:
            run.llm_call("Summarise this.", model="stub")

        calls = per_call_decisions(run.run_id, run.toolwarden_audit_log)
        assert len(calls) == 1
        assert calls[0].outcome == "allow"

    def test_multiple_calls_write_multiple_entries(self, tw_modules):
        @tool(returns=lambda r: Label("public"))
        def step_a(x: str) -> str:
            return x

        @tool(returns=lambda r: Label("public"))
        def step_b(x: str) -> str:
            return x

        with _run_context(ALLOW_ALL) as run:
            step_a("a")
            step_b("b")
            run.llm_call("Q", model="stub")

        calls = per_call_decisions(run.run_id, run.toolwarden_audit_log)
        assert len(calls) == 3

    def test_cross_reference_returns_all_including_attestation(self, tw_modules):
        @tool(returns=lambda r: Label("public"))
        def get_data(x: str) -> str:
            return x

        with _run_context(ALLOW_ALL) as run:
            get_data("q")

        all_entries = cross_reference_decisions(run.run_id, run.toolwarden_audit_log)
        assert len(all_entries) == 2  # 1 call + 1 attestation

    def test_run_id_is_consistent_across_entries(self, tw_modules):
        @tool(returns=lambda r: Label("public"))
        def get_data2(x: str) -> str:
            return x

        with _run_context(ALLOW_ALL) as run:
            get_data2("q")

        for e in run.toolwarden_audit_log.entries:
            assert e.principal == _principal(run.run_id)


# ---------------------------------------------------------------------------
# Unit: ToolwardenAgentRun — forbid policy
# ---------------------------------------------------------------------------


class TestForbidPolicy:
    def test_forbid_raises_flow_violation(self, tw_modules):
        @tool(returns=lambda r: Label("pii", level="confidential"))
        def get_customer(cid: str) -> str:
            return f"Customer:{cid}"

        @tool(accepts={"body": Label("pii", level="confidential")})
        def send_email(body: str) -> str:
            return "sent"

        policy_text = (
            "allow label(*) flow_to tool(*)."
            "\nforbid label(pii) flow_to tool(send_email)."
        )
        with pytest.raises(FlowViolation):
            with _run_context(policy_text) as run:
                result = get_customer("c1")
                send_email(result)


# ---------------------------------------------------------------------------
# Unit: run_with_toolwarden factory (context manager path)
# ---------------------------------------------------------------------------


class TestRunWithToolwarden:
    def test_factory_creates_toolwarden_agent_run(self, tw_modules):
        policy_text = ALLOW_ALL
        run = run_with_toolwarden(policy_text)
        assert isinstance(run, ToolwardenAgentRun)

    def test_factory_accepts_policy_object(self, tw_modules):
        policy = parse_policy(ALLOW_ALL)
        run = run_with_toolwarden(policy)
        assert isinstance(run, ToolwardenAgentRun)

    def test_factory_uses_supplied_audit_log(self, tw_modules):
        log = FakeAuditLog()
        run = run_with_toolwarden(ALLOW_ALL, audit_log=log)
        assert run._tw_audit_log is log

    def test_context_manager_enters_and_exits(self, tw_modules):
        """Full context-manager path populates the audit log."""
        run = run_with_toolwarden(ALLOW_ALL)
        with run:
            pass  # no tool calls — only the attestation entry should appear
        att = dataflow_attestation_for_run(run.run_id, run.toolwarden_audit_log)
        assert att is not None
        assert att.args["fw_status"] == "ok"

    def test_context_manager_records_error_on_exception(self, tw_modules):
        run = run_with_toolwarden(ALLOW_ALL)
        with pytest.raises(RuntimeError):
            with run:
                raise RuntimeError("boom")
        att = dataflow_attestation_for_run(run.run_id, run.toolwarden_audit_log)
        assert att is not None
        assert att.args["fw_status"] == "error"


# ---------------------------------------------------------------------------
# Unit: attestation args content
# ---------------------------------------------------------------------------


class TestAttestationContent:
    def test_attestation_has_policy_version(self, tw_modules):
        with _run_context(ALLOW_ALL) as run:
            pass
        att = dataflow_attestation_for_run(run.run_id, run.toolwarden_audit_log)
        assert "fw_policy_version" in att.args

    def test_attestation_has_graph_hash(self, tw_modules):
        with _run_context(ALLOW_ALL) as run:
            pass
        att = dataflow_attestation_for_run(run.run_id, run.toolwarden_audit_log)
        assert "fw_graph_hash" in att.args

    def test_attestation_has_provenance_snapshot(self, tw_modules):
        with _run_context(ALLOW_ALL) as run:
            pass
        att = dataflow_attestation_for_run(run.run_id, run.toolwarden_audit_log)
        assert "fw_provenance_snapshot" in att.args
        assert isinstance(att.args["fw_provenance_snapshot"], dict)


# ---------------------------------------------------------------------------
# Unit: per-call entry field content
# ---------------------------------------------------------------------------


class TestPerCallEntryContent:
    def test_tool_call_entry_has_fw_run_id_in_args(self, tw_modules):
        @tool(returns=lambda r: Label("public"))
        def get_data3(x: str) -> str:
            return x

        with _run_context(ALLOW_ALL) as run:
            get_data3("v")

        calls = per_call_decisions(run.run_id, run.toolwarden_audit_log)
        assert calls[0].args.get("fw_run_id") == run.run_id

    def test_tool_call_entry_has_label_info_in_args(self, tw_modules):
        @tool(returns=lambda r: Label("public"))
        def get_data4(x: str) -> str:
            return x

        with _run_context(ALLOW_ALL) as run:
            get_data4("v")

        calls = per_call_decisions(run.run_id, run.toolwarden_audit_log)
        assert "fw_labels_in" in calls[0].args
        assert "fw_labels_out" in calls[0].args
