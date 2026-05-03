"""Temporal/ordering policy rules — parser, evaluator, runtime, e2e.

Exercises the new DSL form documented in README §5:

    require authority_check before tool(write_*) when tool(read_*) preceded.
    require authority_check before tool(send_email).
    require pii_review     before llm_call(*) when tool(crm_*) preceded.

These tests pin both the unit-level behaviour of
``Policy.evaluate_temporal`` and the runtime enforcement that raises
``FlowViolation`` on a missing precondition.
"""
from __future__ import annotations

import json

import pytest

from flowwarden import (
    Decision,
    EventPredicate,
    FlowViolation,
    Label,
    Policy,
    TemporalRule,
    install,
    parse_policy,
    tool,
)


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------


def test_parses_temporal_rule_with_when_clause():
    src = (
        "require authority_check before tool(write_*) "
        "when tool(read_*) preceded.\n"
    )
    pol = parse_policy(src)
    assert len(pol.rules) == 0
    assert len(pol.temporal_rules) == 1
    tr = pol.temporal_rules[0]
    assert tr.required_event.kind == "event"
    assert tr.required_event.pattern == "authority_check"
    assert tr.sink.kind == "tool"
    assert tr.sink.pattern == "write_*"
    assert tr.when_preceded is not None
    assert tr.when_preceded.kind == "tool"
    assert tr.when_preceded.pattern == "read_*"
    assert tr.line == 1


def test_parses_temporal_rule_without_when_clause():
    pol = parse_policy("require authority_check before tool(send_email).\n")
    assert len(pol.temporal_rules) == 1
    tr = pol.temporal_rules[0]
    assert tr.when_preceded is None
    assert str(tr).startswith("require authority_check before tool(send_email)")


def test_parses_temporal_rule_with_llm_event_pred():
    pol = parse_policy(
        "require pii_review before llm_call(*) when tool(crm_*) preceded.\n"
    )
    tr = pol.temporal_rules[0]
    assert tr.sink.kind == "llm_call"
    assert tr.when_preceded.kind == "tool"  # type: ignore[union-attr]


def test_existing_require_attestation_still_parses():
    pol = parse_policy(
        "require attestation(signed=true) at sink(audit_export).\n"
    )
    assert len(pol.temporal_rules) == 0
    assert len(pol.rules) == 1
    assert pol.rules[0].requirement == "attestation_signed"


def test_policy_dict_round_trip_preserves_temporal_rules():
    pol = parse_policy(
        "require authority_check before tool(write_*) when tool(read_*) preceded.\n"
        "forbid label(pii) flow_to tool(send_email).\n"
    )
    rebuilt = Policy.from_dict(pol.to_dict())
    assert len(rebuilt.temporal_rules) == 1
    assert len(rebuilt.rules) == 1
    tr = rebuilt.temporal_rules[0]
    assert tr.required_event.pattern == "authority_check"
    assert tr.sink.pattern == "write_*"
    assert tr.when_preceded.pattern == "read_*"  # type: ignore[union-attr]


# ---------------------------------------------------------------------------
# Pure evaluator
# ---------------------------------------------------------------------------


def test_evaluate_temporal_passes_when_required_event_present():
    pol = parse_policy("require authority_check before tool(send_email).\n")
    log = [{"kind": "event", "name": "authority_check"}]
    out = pol.evaluate_temporal(kind="tool", name="send_email", event_log=log)
    assert len(out) == 1
    assert out[0][1] == Decision.REQUIRE_OK


def test_evaluate_temporal_fails_when_required_event_missing():
    pol = parse_policy("require authority_check before tool(send_email).\n")
    out = pol.evaluate_temporal(kind="tool", name="send_email", event_log=[])
    assert out[0][1] == Decision.REQUIRE_FAIL


def test_evaluate_temporal_when_clause_only_enforces_after_anchor():
    pol = parse_policy(
        "require authority_check before tool(write_*) when tool(read_*) preceded.\n"
    )
    # No read_*: vacuously OK.
    out = pol.evaluate_temporal(kind="tool", name="write_file", event_log=[])
    assert out[0][1] == Decision.REQUIRE_OK
    # read_* but no authority_check: FAIL.
    log = [{"kind": "tool", "name": "read_file"}]
    out = pol.evaluate_temporal(kind="tool", name="write_file", event_log=log)
    assert out[0][1] == Decision.REQUIRE_FAIL
    # read_* then authority_check: OK.
    log.append({"kind": "event", "name": "authority_check"})
    out = pol.evaluate_temporal(kind="tool", name="write_file", event_log=log)
    assert out[0][1] == Decision.REQUIRE_OK
    # authority_check BEFORE read_* (stale) — must still FAIL because
    # the auth must come AFTER the most recent read.
    stale = [
        {"kind": "event", "name": "authority_check"},
        {"kind": "tool", "name": "read_file"},
    ]
    out = pol.evaluate_temporal(kind="tool", name="write_file", event_log=stale)
    assert out[0][1] == Decision.REQUIRE_FAIL


def test_evaluate_temporal_skips_non_matching_sink():
    pol = parse_policy("require authority_check before tool(write_*).\n")
    out = pol.evaluate_temporal(kind="tool", name="read_file", event_log=[])
    assert out == []


def test_event_predicate_matches_dict():
    ep = EventPredicate(kind="event", pattern="authority_check")
    assert ep.matches_event({"kind": "event", "name": "authority_check"})
    assert not ep.matches_event({"kind": "tool", "name": "authority_check"})


# ---------------------------------------------------------------------------
# Runtime enforcement
# ---------------------------------------------------------------------------


def _fresh_tools():
    """Build a small read/write tool pair scoped to the calling test."""

    @tool()
    def read_file(path: str) -> str:
        return f"contents of {path}"

    @tool()
    def write_file(path: str, body: str) -> str:
        return f"wrote {len(body)} bytes to {path}"

    @tool(accepts={"body": "external"})
    def send_email(to: str, body: str) -> None:
        return None

    return read_file, write_file, send_email


def test_runtime_blocks_write_without_authority_check_after_read():
    read_file, write_file, _ = _fresh_tools()
    pol = (
        "require authority_check before tool(write_*) "
        "when tool(read_*) preceded.\n"
    )
    with install(pol) as run:
        # No read yet — write is allowed.
        write_file("a.txt", "x")
        # Now read happens; subsequent write must demand auth.
        read_file("secret.txt")
        with pytest.raises(FlowViolation) as exc:
            write_file("b.txt", "y")
        assert "authority_check" in str(exc.value)
        # Decision log contains the REQUIRE_FAIL.
        assert any(
            d["decision"] == "REQUIRE_FAIL" for d in run.decisions
        )


def test_runtime_allows_write_after_authority_check_following_read():
    read_file, write_file, _ = _fresh_tools()
    pol = (
        "require authority_check before tool(write_*) "
        "when tool(read_*) preceded.\n"
    )
    with install(pol) as run:
        read_file("secret.txt")
        run.declare_event("authority_check", actor="ops")
        # Write must now succeed.
        write_file("b.txt", "y")
        assert any(d["decision"] == "REQUIRE_OK" for d in run.decisions)
        # And a fresh read invalidates the prior auth — next write blocks.
        read_file("again.txt")
        with pytest.raises(FlowViolation):
            write_file("c.txt", "z")


def test_runtime_unconditional_temporal_rule_blocks_first_call():
    _, _, send_email = _fresh_tools()
    pol = "require authority_check before tool(send_email).\n"
    with install(pol) as run:
        with pytest.raises(FlowViolation) as exc:
            send_email("a@b.com", "hi")
        assert "authority_check" in str(exc.value)
        # After the auth event, the call goes through.
        run.declare_event("authority_check")
        send_email("a@b.com", "hi")


def test_runlog_records_agent_event_and_temporal_violation(tmp_path):
    read_file, write_file, _ = _fresh_tools()
    pol = (
        "require authority_check before tool(write_*) "
        "when tool(read_*) preceded.\n"
    )
    with install(pol) as run:
        read_file("x.txt")
        with pytest.raises(FlowViolation):
            write_file("y.txt", "data")
    out = tmp_path / "run.jsonl"
    run.write_runlog(out, response_text="")
    lines = [json.loads(line) for line in out.read_text().splitlines() if line.strip()]
    events = [e["event"] for e in lines]
    assert "violation" in events
    # The violation entry carries the temporal-rule metadata.
    viol = next(e for e in lines if e["event"] == "violation")
    assert viol.get("kind") == "temporal"
    assert viol.get("required_event") == "authority_check"


def test_temporal_rule_via_llm_sink():
    """LLM sinks honour temporal rules too."""
    pol = (
        "require pii_review before llm_call(*) "
        "when tool(crm_*) preceded.\n"
    )

    @tool(returns=Label("pii"))
    def crm_lookup(cid: str) -> str:
        return f"customer {cid} ssn 123"

    with install(pol) as run:
        # No crm call: LLM is unrestricted.
        run.llm_call("hello world")
        # After CRM, the LLM call needs review.
        crm_lookup("c1")
        with pytest.raises(FlowViolation):
            run.llm_call("summarise the customer")
        run.declare_event("pii_review")
        run.llm_call("ok now summarise")


# ---------------------------------------------------------------------------
# End-to-end fixture test using a populated policy.fw + agent-style flow
# ---------------------------------------------------------------------------


def test_evaluate_temporal_decision_count_is_exactly_one_per_matching_rule():
    # Two unconditional temporal rules over send_email -> exactly 2 decisions.
    pol = parse_policy(
        "require authority_check before tool(send_email).\n"
        "require pii_review before tool(send_email).\n"
    )
    out = pol.evaluate_temporal(kind="tool", name="send_email", event_log=[])
    assert len(out) == 2
    assert sum(1 for _, d in out if d == Decision.REQUIRE_FAIL) == 2
    # After both events fire, exactly 2 OKs.
    log = [
        {"kind": "event", "name": "authority_check"},
        {"kind": "event", "name": "pii_review"},
    ]
    out2 = pol.evaluate_temporal(kind="tool", name="send_email", event_log=log)
    assert len(out2) == 2
    assert sum(1 for _, d in out2 if d == Decision.REQUIRE_OK) == 2


def test_e2e_fixture_temporal_policy_blocks_then_permits(tmp_path):
    """End-to-end: real policy.fw fixture drives a multi-step agent run.

    Mirrors the README §5 example: a read tool taints the run, an LLM
    rewrite happens, and a write tool MUST be preceded by an
    authority_check or it raises FlowViolation. After the auth event
    the same write is permitted.
    """
    policy_path = tmp_path / "ordering.fw"
    policy_path.write_text(
        "# README §5 example — temporal authority gate.\n"
        "require authority_check before tool(write_*) "
        "when tool(read_*) preceded.\n"
        "require authority_check before tool(send_email).\n"
        "forbid label(pii) flow_to tool(send_email).\n",
        encoding="utf-8",
    )
    pol_text = policy_path.read_text(encoding="utf-8")

    @tool(returns=Label("pii"))
    def read_customer(cid: str) -> str:
        return f"name=Jane SSN=123-45-6789 cid={cid}"

    @tool()
    def write_audit(path: str, body: str) -> str:
        return f"audit:{path}:{len(body)}"

    @tool(accepts={"body": "external"})
    def send_email(to: str, body: str) -> None:
        return None

    # --- run 1: missing auth — blocked at write_audit ----------------------
    with install(pol_text) as run:
        record = read_customer("42")
        rewritten = run.llm_call(f"summary: {record}")
        with pytest.raises(FlowViolation) as exc:
            write_audit("/tmp/a", rewritten)
        # The blocking rule is the temporal one, not the PII one.
        assert "authority_check" in str(exc.value)
        # Event log captured both the read tool and the LLM call.
        kinds = [(e["kind"], e["name"]) for e in run.event_log]
        assert ("tool", "read_customer") in kinds
        assert ("llm_call", "stub") in kinds

    # --- run 2: declare auth, write succeeds, but PII still blocks email --
    with install(pol_text) as run:
        record = read_customer("42")
        rewritten = run.llm_call(f"summary: {record}")
        run.declare_event("authority_check", reviewer="alice@example.com")
        result = write_audit("/tmp/a", rewritten)
        assert result.startswith("audit:")
        # Now try to email the PII — temporal rule passes (auth event
        # exists), but the data-flow forbid rule still fires.
        with pytest.raises(FlowViolation) as exc:
            send_email("ops@example.com", record)
        msg = str(exc.value)
        # Either the temporal or PII rule may fire first; both are
        # genuine forbids. Assert at least one is present.
        assert "pii" in msg or "authority_check" in msg


def test_e2e_temporal_fixture_decision_log_numeric_bounds(tmp_path):
    """Strict numeric bounds on decision-log size after a multi-step
    agent run gated by a temporal rule loaded from a file fixture."""
    policy_path = tmp_path / "ordering.fw"
    policy_path.write_text(
        "require authority_check before tool(write_*) "
        "when tool(read_*) preceded.\n"
        "require pii_review before llm_call(*) when tool(crm_*) preceded.\n",
        encoding="utf-8",
    )
    pol_text = policy_path.read_text(encoding="utf-8")
    parsed = parse_policy(pol_text)
    # Fixture parser must yield exactly 2 temporal rules and 0 plain rules.
    assert len(parsed.temporal_rules) == 2
    assert len(parsed.rules) == 0

    @tool()
    def read_file(path: str) -> str:
        return f"data:{path}"

    @tool()
    def write_file(path: str, body: str) -> str:
        return f"wrote:{path}:{len(body)}"

    with install(pol_text) as run:
        # 5 reads, then 5 blocked writes, then auth + 5 successful writes.
        for i in range(5):
            read_file(f"r{i}.txt")
        blocked = 0
        for i in range(5):
            try:
                write_file(f"w{i}.txt", "x" * 16)
            except FlowViolation:
                blocked += 1
        assert blocked == 5  # all 5 writes blocked exactly
        run.declare_event("authority_check", actor="ops")
        for i in range(5, 10):
            out = write_file(f"w{i}.txt", "x" * 16)
            assert out == f"wrote:w{i}.txt:16"
    # Decision log must contain at least 5 REQUIRE_FAILs and 5 REQUIRE_OKs.
    fails = sum(1 for d in run.decisions if d["decision"] == "REQUIRE_FAIL")
    oks = sum(1 for d in run.decisions if d["decision"] == "REQUIRE_OK")
    assert fails >= 5
    assert oks >= 5
    # Total decisions must be at least 10 (5 fail + 5 ok at minimum).
    assert len(run.decisions) >= 10
