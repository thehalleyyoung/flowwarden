#!/usr/bin/env python3
"""Regenerate canonical golden fixtures for every wire-format schema in v1.

Usage::

    python3 scripts/regen_spec_golden_fixtures.py

This writes one ``*.golden.json`` file per wire format under
``tests/fixtures/spec/v1/``. The files are the canonical ground truth used
by ``tests/test_spec_golden_roundtrip.py`` to detect emitter drift on both
the Python and Rust sides.

**Invariants the regen script must preserve:**

1. All inputs are deterministic (no timestamps, no random ids, no abspath).
2. JSON is serialised with ``sort_keys=True, indent=2, ensure_ascii=False``
   plus a trailing newline so git diffs are minimal and clean.
3. Every fixture validates against the corresponding JSON schema in
   ``flowwarden/spec/schemas/v1/``.
4. Any future change to an emitter requires re-running this script and
   committing the updated golden; the test fails until both match.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "spec" / "v1"
SCHEMAS_DIR = REPO_ROOT / "flowwarden" / "spec" / "schemas" / "v1"

sys.path.insert(0, str(REPO_ROOT))


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _dump(obj: object) -> str:
    """Canonical JSON string, consistent with the test comparator."""
    return json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def _validate(kind: str, obj: object) -> None:
    """Validate *obj* against the schema for *kind* (requires jsonschema)."""
    try:
        import jsonschema
    except ImportError:
        print(f"  [skip] jsonschema not installed — skipping schema validation for {kind}")
        return
    schema_path = SCHEMAS_DIR / f"{kind}.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(obj)


def _write(kind: str, obj: object) -> None:
    """Write the golden fixture and validate it."""
    _validate(kind, obj)
    dest = FIXTURES_DIR / f"{kind}.golden.json"
    dest.write_text(_dump(obj), encoding="utf-8")
    print(f"  wrote {dest.relative_to(REPO_ROOT)}")


# ---------------------------------------------------------------------------
# provenance_graph
# ---------------------------------------------------------------------------

def _regen_provenance_graph() -> None:
    from flowwarden.provenance.graph import ProvenanceGraph, ProvenanceNode, ProvenanceEdge
    from flowwarden.provenance.store import canonical_object
    from flowwarden.labels import Label

    label_pii = Label("pii")
    label_secret = Label("secret")

    graph = ProvenanceGraph(run_id="golden-run-001")

    n_input = ProvenanceNode(
        id="n0",
        kind="input",
        name="user_request",
        labels_in=set(),
        labels_out=set(),
    )
    n_tool = ProvenanceNode(
        id="n1",
        kind="tool_call",
        name="fetch_user_record",
        labels_in=set(),
        labels_out={label_pii},
        markers_out=["span-1"],
        byte_range=(0, 42),
        metadata={"policy_decision": "ALLOW"},
    )
    n_llm = ProvenanceNode(
        id="n2",
        kind="llm_call",
        name="gpt-4o",
        labels_in={label_pii},
        labels_out={label_pii},
        markers_in=["span-1"],
        markers_out=["span-1"],
        byte_range=(0, 80),
    )
    n_sink = ProvenanceNode(
        id="n3",
        kind="sink",
        name="send_email",
        labels_in={label_pii},
        labels_out=set(),
    )

    graph.nodes.extend([n_input, n_tool, n_llm, n_sink])
    graph.edges.extend([
        ProvenanceEdge(src="n0", dst="n1", labels=set(), channel="data"),
        ProvenanceEdge(src="n1", dst="n2", labels={label_pii}, channel="data",
                       byte_range=(0, 42)),
        ProvenanceEdge(src="n2", dst="n3", labels={label_pii}, channel="data",
                       byte_range=(0, 80)),
    ])
    graph.label_inheritance = [
        {
            "output_bytes": [0, 80],
            "labels": ["pii"],
            "node_id": "n2",
            "source_node_id": "n1",
            "channel": "data",
        }
    ]

    obj = canonical_object(graph)
    _write("provenance_graph", obj)


# ---------------------------------------------------------------------------
# attestation
# ---------------------------------------------------------------------------

def _regen_attestation() -> None:
    from flowwarden.provenance.attestation import ProvenanceAttestation

    # Use fixed hashes so the fixture is deterministic.
    response_hash = "sha256:" + hashlib.sha256(b"golden response text").hexdigest()
    graph_hash = "sha256:" + hashlib.sha256(b"golden provenance graph").hexdigest()

    att = ProvenanceAttestation(
        run_id="golden-run-001",
        response_hash=response_hash,
        provenance_graph_hash=graph_hash,
        label_inheritance=[
            {
                "output_bytes": [0, 80],
                "labels": ["pii"],
                "node_id": "n2",
                "source_node_id": "n1",
                "channel": "data",
            }
        ],
        policy_version="starter.fw@sha256:0000000000000000000000000000000000000000000000000000000000000000",
        policy_decisions=[
            {
                "step": 1,
                "rule": "forbid label(pii) flow_to sink(send_email)",
                "fired": False,
                "decision": "ALLOW",
            }
        ],
        signer="did:key:flowwarden-golden-test",
        sig="",
    )
    obj = att.to_json()
    _write("attestation", obj)


# ---------------------------------------------------------------------------
# static_report
# ---------------------------------------------------------------------------

def _regen_static_report() -> None:
    from flowwarden.static import (
        LabelHint,
        StaticToolDef,
        StaticFlow,
        StaticViolation,
        StaticAnalysisResult,
        to_json_report,
    )

    tools = [
        StaticToolDef(
            name="fetch_user_record",
            file="examples/pii_email.py",
            line=12,
            returns="Label('pii')",
            accepts={},
            return_labels=[LabelHint(name="pii", raw="Label('pii')", attrs={})],
            accept_labels={},
        ),
        StaticToolDef(
            name="send_email",
            file="examples/pii_email.py",
            line=20,
            returns=None,
            accepts={"body": "EXTERNAL"},
            return_labels=[],
            accept_labels={
                "body": [LabelHint(name="EXTERNAL", raw="EXTERNAL", attrs={})]
            },
        ),
    ]

    flows = [
        StaticFlow(
            source_tool="fetch_user_record",
            source_labels=[LabelHint(name="pii", raw="Label('pii')", attrs={})],
            sink_tool="send_email",
            sink_arg="body",
            via=["user_data"],
            file="examples/pii_email.py",
            line=28,
        )
    ]

    violations = [
        StaticViolation(
            flow=flows[0],
            rule_id="FW0010",
            rule_text="forbid label(pii) flow_to sink(send_email)",
            message="Label 'pii' flows into send_email.body which is annotated EXTERNAL",
            level="error",
            policy_line=3,
        )
    ]

    result = StaticAnalysisResult(tools=tools, flows=flows, violations=violations)
    obj = to_json_report(
        result,
        root="examples",
        flowwarden_version="0.0.1",
        policy_path="examples/policy.fw",
        policy_sha256="0" * 64,
    )
    _write("static_report", obj)


# ---------------------------------------------------------------------------
# runlog  (one JSON object per event type; validated individually)
# ---------------------------------------------------------------------------

def _regen_runlog() -> None:
    """Write a *single* JSON object containing all event types as an array.

    The schema validates each element individually; the test iterates over
    the ``events`` array and validates each entry against the runlog schema.
    """
    events = [
        {
            "event": "run_start",
            "ts": 1_700_000_000.0,
            "run_id": "golden-run-001",
            "policy_version": "starter.fw@sha256:" + "0" * 64,
        },
        {
            "event": "tool_call",
            "ts": 1_700_000_001.0,
            "step": 1,
            "node_id": "n1",
            "name": "fetch_user_record",
            "labels_in": [],
            "labels_out": ["pii"],
            "policy_decision": "ALLOW",
            "result_preview": "User record for customer c-42",
        },
        {
            "event": "llm_call",
            "ts": 1_700_000_002.0,
            "step": 2,
            "node_id": "n2",
            "model": "gpt-4o",
            "labels_in": ["pii"],
            "labels_out": ["pii"],
            "markers_in": ["span-1"],
            "markers_out": ["span-1"],
        },
        {
            "event": "decision",
            "ts": 1_700_000_003.0,
            "step": 3,
            "rule": "forbid label(pii) flow_to sink(send_email)",
            "rule_line": 3,
            "fired": True,
            "decision": "FORBID",
        },
        {
            "event": "violation",
            "ts": 1_700_000_003.1,
            "step": 3,
            "rule_line": 3,
            "sink": "send_email",
            "labels": ["pii"],
        },
        {
            "event": "run_end",
            "ts": 1_700_000_004.0,
            "run_id": "golden-run-001",
            "graph_hash": "sha256:" + hashlib.sha256(b"golden provenance graph").hexdigest(),
            "response_text": "I cannot send the user record via email.",
        },
    ]

    # Validate each event individually against the per-event schema.
    try:
        import jsonschema
        schema_path = SCHEMAS_DIR / "runlog.schema.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        validator = jsonschema.Draft202012Validator(schema)
        for ev in events:
            validator.validate(ev)
    except ImportError:
        print("  [skip] jsonschema not installed — skipping per-event validation")

    # Write a wrapper object so the file is single-rooted JSON.
    wrapper = {"events": events}
    dest = FIXTURES_DIR / "runlog.golden.json"
    dest.write_text(_dump(wrapper), encoding="utf-8")
    print(f"  wrote {dest.relative_to(REPO_ROOT)}")


# ---------------------------------------------------------------------------
# replay_trace
# ---------------------------------------------------------------------------

def _regen_replay_trace() -> None:
    record = {
        "id": "golden-corpus-001",
        "model_class": "GPT-4-class",
        "task": "paraphrase",
        "labels": ["pii"],
        "tagged_input": (
            "Please paraphrase: "
            "<fw:span id='span-1' labels='pii'>John Doe, SSN 123-45-6789</fw:span>"
        ),
        "response": "Please paraphrase: John Doe, SSN 123-45-6789",
        "expected": "preserved",
    }
    _write("replay_trace", record)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    FIXTURES_DIR.mkdir(parents=True, exist_ok=True)
    print("Regenerating spec golden fixtures ...")
    _regen_provenance_graph()
    _regen_attestation()
    _regen_static_report()
    _regen_runlog()
    _regen_replay_trace()
    print("Done.")


if __name__ == "__main__":
    main()
