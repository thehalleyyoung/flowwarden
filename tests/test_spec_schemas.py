"""Tests for Step 15: JSON Schemas and proto for all five wire formats.

Verifies:
1. Every schema file exists under flowwarden/spec/schemas/v1/
2. Every schema is valid JSON
3. Every schema is a valid JSON Schema (Draft 2020-12) per jsonschema.check_schema
4. Schema $id fields match the expected canonical URLs
5. get_schema() and get_schema_path() helpers work (via importlib.resources)
6. Real code outputs validate against the schemas:
   - ProvenanceGraph canonical object → provenance_graph.schema.json
   - ProvenanceAttestation.to_json() → attestation.schema.json
   - RunLog events → runlog.schema.json
   - LLMTrace dict → replay_trace.schema.json
7. Negative tests (missing required fields) fail validation as expected
8. Proto file exists and contains the expected top-level message names
9. BUNDLE_SCHEMA_FILES covers all BUNDLE_WIRE_VERSIONS keys
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SPEC_SCHEMAS_DIR = (
    Path(__file__).resolve().parent.parent
    / "flowwarden"
    / "spec"
    / "schemas"
    / "v1"
)

PROTO_FILE = (
    Path(__file__).resolve().parent.parent
    / "flowwarden"
    / "spec"
    / "proto"
    / "v1"
    / "flowwarden.proto"
)

BUNDLE_KINDS = [
    "provenance_graph",
    "attestation",
    "static_report",
    "runlog",
    "replay_trace",
]

EXPECTED_IDS = {
    "provenance_graph": "https://flowwarden.dev/specs/fw-ifc/v1/schemas/provenance_graph.schema.json",
    "attestation": "https://flowwarden.dev/specs/fw-ifc/v1/schemas/attestation.schema.json",
    "static_report": "https://flowwarden.dev/specs/fw-ifc/v1/schemas/static_report.schema.json",
    "runlog": "https://flowwarden.dev/specs/fw-ifc/v1/schemas/runlog.schema.json",
    "replay_trace": "https://flowwarden.dev/specs/fw-ifc/v1/schemas/replay_trace.schema.json",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def load_schema(kind: str) -> dict:
    path = SPEC_SCHEMAS_DIR / f"{kind}.schema.json"
    return json.loads(path.read_text(encoding="utf-8"))


def _try_import_jsonschema():
    try:
        import jsonschema  # noqa: F401
        return True
    except ImportError:
        return False


HAS_JSONSCHEMA = _try_import_jsonschema()


# ---------------------------------------------------------------------------
# 1. File existence
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("kind", BUNDLE_KINDS)
def test_schema_file_exists(kind):
    path = SPEC_SCHEMAS_DIR / f"{kind}.schema.json"
    assert path.exists(), f"Schema file missing: {path}"
    assert path.stat().st_size > 100, f"Schema file suspiciously small: {path}"


def test_proto_file_exists():
    assert PROTO_FILE.exists(), f"Proto file missing: {PROTO_FILE}"


# ---------------------------------------------------------------------------
# 2. Valid JSON
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("kind", BUNDLE_KINDS)
def test_schema_is_valid_json(kind):
    path = SPEC_SCHEMAS_DIR / f"{kind}.schema.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict), f"Schema for {kind!r} must be a JSON object"


# ---------------------------------------------------------------------------
# 3. Valid JSON Schema (Draft 2020-12)
# ---------------------------------------------------------------------------

@pytest.mark.skipif(not HAS_JSONSCHEMA, reason="jsonschema not installed")
@pytest.mark.parametrize("kind", BUNDLE_KINDS)
def test_schema_is_valid_json_schema(kind):
    from jsonschema import Draft202012Validator

    schema = load_schema(kind)
    Draft202012Validator.check_schema(schema)


# ---------------------------------------------------------------------------
# 4. $id fields match expected canonical URLs
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("kind", BUNDLE_KINDS)
def test_schema_id(kind):
    schema = load_schema(kind)
    assert "$id" in schema, f"Schema for {kind!r} must have a $id field"
    assert schema["$id"] == EXPECTED_IDS[kind], (
        f"Schema $id mismatch for {kind!r}: "
        f"expected {EXPECTED_IDS[kind]!r}, got {schema['$id']!r}"
    )


# ---------------------------------------------------------------------------
# 5. get_schema() and get_schema_path() importlib.resources helpers
# ---------------------------------------------------------------------------

def test_get_schema_path_returns_all_kinds():
    from flowwarden.spec import get_schema_path

    for kind in BUNDLE_KINDS:
        path = get_schema_path(kind)
        content = path.read_text(encoding="utf-8")
        assert len(content) > 100, f"Schema for {kind!r} unexpectedly short via importlib.resources"


def test_get_schema_returns_dict():
    from flowwarden.spec import get_schema

    for kind in BUNDLE_KINDS:
        schema = get_schema(kind)
        assert isinstance(schema, dict)
        assert "$schema" in schema


def test_get_schema_unknown_kind_raises():
    from flowwarden.spec import get_schema

    with pytest.raises(KeyError):
        get_schema("no_such_bundle")


# ---------------------------------------------------------------------------
# 6. Real code outputs validate against their schemas
# ---------------------------------------------------------------------------

@pytest.mark.skipif(not HAS_JSONSCHEMA, reason="jsonschema not installed")
def test_provenance_graph_canonical_object_validates():
    """A canonical ProvenanceGraph dict satisfies the provenance_graph schema."""
    from jsonschema import Draft202012Validator
    from flowwarden.provenance.graph import ProvenanceGraph, ProvenanceNode, ProvenanceEdge
    from flowwarden.provenance.store import canonical_object
    from flowwarden.labels import Label

    label_pii = Label("pii")
    graph = ProvenanceGraph(run_id="test-run-001")
    n1 = ProvenanceNode(
        id="n1", kind="tool_call", name="fetch_user",
        labels_in=set(), labels_out={label_pii},
    )
    n2 = ProvenanceNode(
        id="n2", kind="sink", name="send_email",
        labels_in={label_pii}, labels_out=set(),
    )
    e1 = ProvenanceEdge(src="n1", dst="n2", labels={label_pii}, channel="data")
    graph.nodes.extend([n1, n2])
    graph.edges.append(e1)

    obj = canonical_object(graph)
    schema = load_schema("provenance_graph")
    Draft202012Validator(schema).validate(obj)


@pytest.mark.skipif(not HAS_JSONSCHEMA, reason="jsonschema not installed")
def test_attestation_to_json_validates():
    """A ProvenanceAttestation.to_json() dict satisfies the attestation schema."""
    from jsonschema import Draft202012Validator
    from flowwarden.provenance.attestation import ProvenanceAttestation

    att = ProvenanceAttestation(
        run_id="test-run-001",
        response_hash="sha256:" + "a" * 64,
        provenance_graph_hash="sha256:" + "b" * 64,
        signer="did:key:flowwarden-test",
        sig="",
    )
    obj = att.to_json()
    schema = load_schema("attestation")
    Draft202012Validator(schema).validate(obj)


@pytest.mark.skipif(not HAS_JSONSCHEMA, reason="jsonschema not installed")
def test_runlog_events_validate():
    """Each RunLog event kind satisfies the runlog schema."""
    from jsonschema import Draft202012Validator
    from flowwarden.runlog import RunLog

    schema = load_schema("runlog")
    validator = Draft202012Validator(schema)

    rl = RunLog()
    rl.append(event="run_start", run_id="test-run-001", policy_version="policy.fw@v0")
    rl.append(
        event="tool_call", step=1, node_id="t1", name="lookup_customer",
        labels_in=[], labels_out=["pii"], policy_decision="ALLOW",
        result_preview="Customer c-42",
    )
    rl.append(
        event="llm_call", step=2, node_id="l1", model="gpt-4o",
        labels_in=["pii"], labels_out=["pii"],
        markers_in=["1"], markers_out=["1"],
    )
    rl.append(
        event="decision", step=3, rule="forbid label(pii) flow_to sink(send_email)",
        rule_line=1, fired=True, decision="FORBID",
    )
    rl.append(
        event="violation", step=3, rule_line=1, sink="send_email", labels=["pii"],
    )
    rl.append(
        event="run_end", run_id="test-run-001",
        graph_hash="sha256:" + "c" * 64, response_text="…",
    )

    for ev in rl.events:
        validator.validate(ev)


@pytest.mark.skipif(not HAS_JSONSCHEMA, reason="jsonschema not installed")
def test_replay_trace_record_validates():
    """An LLMTrace.from_dict() converted to dict satisfies the replay_trace schema."""
    from jsonschema import Draft202012Validator
    from flowwarden.replay import LLMTrace

    schema = load_schema("replay_trace")
    validator = Draft202012Validator(schema)

    record = {
        "id": "corpus-001",
        "model_class": "GPT-4-class",
        "task": "paraphrase",
        "labels": ["pii"],
        "tagged_input": "Hello <fw:span id='s1' labels='pii'>World</fw:span>!",
        "response": "Hello World!",
        "expected": "preserved",
    }
    trace = LLMTrace.from_dict(record)
    # Convert back to a plain dict for validation
    obj = {
        "id": trace.id,
        "model_class": trace.model_class,
        "task": trace.task,
        "labels": list(trace.labels),
        "tagged_input": trace.tagged_input,
        "response": trace.response,
        "expected": trace.expected,
    }
    validator.validate(obj)


# ---------------------------------------------------------------------------
# 7. Negative tests
# ---------------------------------------------------------------------------

@pytest.mark.skipif(not HAS_JSONSCHEMA, reason="jsonschema not installed")
def test_provenance_graph_missing_run_id_fails():
    from jsonschema import Draft202012Validator, ValidationError

    schema = load_schema("provenance_graph")
    obj = {
        "schema_version": "1.0",
        "object_type": "flowwarden.provenance.graph",
        # "run_id" intentionally absent
        "nodes": [],
        "edges": [],
        "label_inheritance": [],
    }
    with pytest.raises(ValidationError):
        Draft202012Validator(schema).validate(obj)


@pytest.mark.skipif(not HAS_JSONSCHEMA, reason="jsonschema not installed")
def test_runlog_unknown_event_fails():
    from jsonschema import Draft202012Validator, ValidationError

    schema = load_schema("runlog")
    obj = {
        "event": "no_such_event_kind",
        "ts": 1234567890.0,
    }
    with pytest.raises(ValidationError):
        Draft202012Validator(schema).validate(obj)


@pytest.mark.skipif(not HAS_JSONSCHEMA, reason="jsonschema not installed")
def test_replay_trace_bad_expected_enum_fails():
    from jsonschema import Draft202012Validator, ValidationError

    schema = load_schema("replay_trace")
    obj = {
        "id": "r1",
        "model_class": "GPT-4-class",
        "task": "paraphrase",
        "labels": [],
        "tagged_input": "hello",
        "response": "hello",
        "expected": "not-a-valid-value",  # invalid enum
    }
    with pytest.raises(ValidationError):
        Draft202012Validator(schema).validate(obj)


# ---------------------------------------------------------------------------
# 8. Proto file sanity check
# ---------------------------------------------------------------------------

EXPECTED_PROTO_MESSAGES = [
    "ProvenanceGraph",
    "ProvenanceNode",
    "ProvenanceEdge",
    "Attestation",
    "ChainEntry",
    "StaticReport",
    "RunLogEvent",
    "ReplayTraceRecord",
]


@pytest.mark.parametrize("message", EXPECTED_PROTO_MESSAGES)
def test_proto_contains_message(message):
    content = PROTO_FILE.read_text(encoding="utf-8")
    pattern = re.compile(rf"\bmessage\s+{re.escape(message)}\b")
    assert pattern.search(content), (
        f"Expected 'message {message}' in {PROTO_FILE}"
    )


def test_proto_has_correct_syntax():
    content = PROTO_FILE.read_text(encoding="utf-8")
    assert "syntax = \"proto3\"" in content
    assert "package flowwarden.v1" in content


# ---------------------------------------------------------------------------
# 9. BUNDLE_SCHEMA_FILES covers all BUNDLE_WIRE_VERSIONS keys
# ---------------------------------------------------------------------------

def test_bundle_schema_files_covers_all_wire_versions():
    from flowwarden.spec import BUNDLE_SCHEMA_FILES, BUNDLE_WIRE_VERSIONS

    for kind in BUNDLE_WIRE_VERSIONS:
        assert kind in BUNDLE_SCHEMA_FILES, (
            f"BUNDLE_SCHEMA_FILES missing key {kind!r} which is in BUNDLE_WIRE_VERSIONS"
        )
