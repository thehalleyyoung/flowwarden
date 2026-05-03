"""End-to-end gallery test: every numbered example under ``examples/``
must (a) be discoverable, (b) execute cleanly through the real
flowwarden runtime (no mocks), and (c) produce the outcome its
``SCENARIO`` declares.

Per CONSTITUTION rule 3a this is the round's e2e fixture test: the
fixtures ARE the example scripts, run end-to-end against the actual
runtime, policy parser, provenance graph, and attestation pipeline.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from examples.gallery import discover, get
from flowwarden.tools import clear_registry


@pytest.fixture(autouse=True)
def _isolate_registry():
    clear_registry()
    yield
    clear_registry()


def test_all_five_use_cases_are_discoverable():
    entries = discover()
    ids = sorted(e.scenario["id"] for e in entries)
    assert ids == [
        "01-pii-from-crm-to-email",
        "02-secret-into-llm-context",
        "03-cross-tenant-isolation",
        "04-summariser-label-propagation",
        "05-regulator-attestation-pack",
    ], ids
    # Every entry's number is the leading digit of its filename.
    for entry in entries:
        assert entry.path.name.startswith(f"{entry.number:02d}-")


@pytest.mark.parametrize("scenario_id", [
    "01-pii-from-crm-to-email",
    "02-secret-into-llm-context",
    "03-cross-tenant-isolation",
    "04-summariser-label-propagation",
])
def test_violation_scenarios_block_correctly(scenario_id):
    entry = get(scenario_id)
    result = entry.run()
    assert result["raised"] is True, (
        f"{scenario_id}: expected FlowViolation but did not raise"
    )
    assert result["violation_text"], "violation text should not be empty"
    # Every blocked scenario must record at least one FORBID decision.
    forbid_decisions = [
        d for d in result["decisions"]
        if d.get("decision") == "FORBID"
    ]
    assert forbid_decisions, f"{scenario_id}: no FORBID decision recorded"


def test_secret_blocked_before_llm_rewriter_runs():
    """The rewriter callable must NEVER receive the secret bytes."""
    entry = get("02-secret-into-llm-context")
    result = entry.run()
    assert result["rewriter_calls"] == [], (
        "secret bytes leaked to the LLM rewriter despite the FORBID rule"
    )


def test_cross_tenant_blocked_node_recorded_in_graph():
    entry = get("03-cross-tenant-isolation")
    result = entry.run()
    assert len(result["cross_tenant_nodes"]) >= 1
    node = result["cross_tenant_nodes"][0]
    assert node.policy_decision == "FORBID"
    assert node.name == "vector_search_globex"
    # Inbound labels must include the acme tenant marker.
    label_names = {l.name for l in node.labels_in}
    assert "tenant" in label_names


def test_summariser_propagates_label_then_email_blocks():
    entry = get("04-summariser-label-propagation")
    result = entry.run()
    assert result["summariser_succeeded"] is True
    assert result["raised"] is True
    # The summariser node itself must NOT be a FORBID — it's allowed.
    summariser_nodes = result["summariser_nodes"]
    assert summariser_nodes
    assert all(n.policy_decision != "FORBID" for n in summariser_nodes)
    # And it must carry the PII label out, so the downstream email
    # tool inherited it (this is the propagation contract).
    assert any(
        any(l.name == "pii" for l in n.labels_out)
        for n in summariser_nodes
    )


def test_attestation_pack_signs_and_verifies_three_runs(tmp_path: Path):
    entry = get("05-regulator-attestation-pack")
    result = entry.run(out_dir=tmp_path)
    assert result["verified_all"] is True
    assert result["tamper_rejected_all"] is True
    assert len(result["pack"]) == 3
    # Each pack entry produced two files (attestation + runlog).
    written = sorted(p.name for p in tmp_path.iterdir())
    assert len(written) == 6
    assert sum(1 for n in written if n.endswith(".attestation.json")) == 3
    assert sum(1 for n in written if n.endswith(".runlog.jsonl")) == 3
    # Attestations must be valid JSON with the cyclonedx-ai schema tag.
    for entry_meta in result["pack"]:
        att_path = Path(entry_meta["attestation_path"])
        att_bytes = att_path.read_bytes()
        # Real attestations carry policy decisions, label inheritance,
        # signatures, and graph hashes — they should not be tiny stubs.
        # Empirically these are several hundred bytes; require >= 256 to
        # catch accidental empty/skeleton writes, and bound the upper end
        # to catch unexpected size regressions.
        assert 256 <= len(att_bytes) <= 200_000, (att_path, len(att_bytes))
        att = json.loads(att_bytes)
        assert att["schema"].startswith("cyclonedx-ai/")
        assert att["sig"].startswith("hmac-sha256:")
        assert att["response_hash"].startswith("sha256:")
        # Graph hash must be present and stable across runs of identical
        # inputs (it's a content hash, not a timestamp).
        assert att["provenance_graph_hash"].startswith("sha256:")
        # sha256 hex digest is exactly 64 chars after the "sha256:" prefix.
        assert len(att["response_hash"]) == len("sha256:") + 64
        assert len(att["provenance_graph_hash"]) == len("sha256:") + 64
        # And every attestation must record a policy_version and a
        # policy_decisions list (may be empty for compliant runs that
        # never tripped a rule — that's the entire point of an
        # attestation pack: clean runs are also evidence).
        assert isinstance(att["policy_decisions"], list)
        assert att.get("policy_version"), att.get("policy_version")
    # The corresponding runlogs must each be non-empty JSONL streams.
    for entry_meta in result["pack"]:
        rl_path = Path(entry_meta["attestation_path"]).with_suffix("").with_suffix(".runlog.jsonl") \
            if "runlog_path" not in entry_meta else Path(entry_meta["runlog_path"])
        # Runlog file is always next to the attestation in tmp_path.
        runlogs = list(tmp_path.glob("*.runlog.jsonl"))
        assert runlogs
        for rl in runlogs:
            lines = [ln for ln in rl.read_text().splitlines() if ln.strip()]
            assert len(lines) >= 1, rl
            for ln in lines:
                json.loads(ln)  # must parse as JSON


def test_every_scenario_has_runnable_main_block():
    """Every example file must have an ``if __name__ == '__main__'``
    block so it can be invoked directly from the CLI as the README
    says."""
    for entry in discover():
        body = entry.path.read_text(encoding="utf-8")
        assert "__name__" in body and "__main__" in body, entry.path.name
        # And the docstring must mention "Run with:" so users know how.
        assert "Run with:" in body, entry.path.name
