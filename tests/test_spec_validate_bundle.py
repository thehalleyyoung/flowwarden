"""Tests for flowwarden.spec.validate_bundle (Step 155).

Covers all five wire-format bundle types:

* provenance_graph
* attestation
* static_report
* runlog
* replay_trace

Each bundle type is tested with:
* a minimal valid document → no errors
* a document missing a required field → validation error reported
* the convenience ``flowwarden.stable.validate_bundle`` re-export
"""
from __future__ import annotations

import json
import pytest

from flowwarden.spec import (
    BUNDLE_SCHEMA_FILES,
    BundleValidationError,
    validate_bundle,
)


# ---------------------------------------------------------------------------
# Minimal valid fixtures
# ---------------------------------------------------------------------------

_VALID_PROVENANCE_GRAPH: dict = {
    "schema_version": "1.0",
    "object_type": "flowwarden.provenance.graph",
    "run_id": "run-001",
    "nodes": [],
    "edges": [],
    "label_inheritance": [],
}

_SHA256_RESPONSE = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
_SHA256_GRAPH = "sha256:aabbcc0000000000000000000000000000000000000000000000000000001234"

_VALID_ATTESTATION: dict = {
    "schema": "cyclonedx-ai/1.0",
    "run_id": "run-001",
    "response_hash": _SHA256_RESPONSE,
    "provenance_graph_hash": _SHA256_GRAPH,
    "signer": "did:key:z6MkexamplePublicKey",
}

_VALID_STATIC_REPORT: dict = {
    "schema_version": "1.0",
    "flowwarden_version": "0.0.1",
    "root": "/some/project",
    "tools": [],
    "flows": [],
    "violations": [],
    "summary": {
        "tool_count": 0,
        "flow_count": 0,
        "violation_count": 0,
        "error_count": 0,
        "warning_count": 0,
    },
}

_VALID_RUNLOG_EVENT: dict = {
    "event": "run_start",
    "run_id": "run-001",
    "ts": 1700000000,
    "policy_version": "sha256:aabbcc",
}

_VALID_REPLAY_TRACE: dict = {
    "id": "trace-001",
    "model_class": "GPT-4-class",
    "task": "summarise",
    "labels": ["pii"],
    "tagged_input": "<fw:span id='s1' labels='pii'>text</fw:span>",
    "response": "text",
}


# ---------------------------------------------------------------------------
# Bundle-type registration
# ---------------------------------------------------------------------------


def test_bundle_schema_files_has_five_types() -> None:
    """BUNDLE_SCHEMA_FILES must list all five wire-format bundle types."""
    expected = {
        "provenance_graph",
        "attestation",
        "static_report",
        "runlog",
        "replay_trace",
    }
    assert set(BUNDLE_SCHEMA_FILES.keys()) == expected


# ---------------------------------------------------------------------------
# validate_bundle — success path
# ---------------------------------------------------------------------------


def test_validate_provenance_graph_valid() -> None:
    errors = validate_bundle("provenance_graph", _VALID_PROVENANCE_GRAPH, raise_on_error=False)
    assert errors == []


def test_validate_attestation_valid() -> None:
    errors = validate_bundle("attestation", _VALID_ATTESTATION, raise_on_error=False)
    assert errors == []


def test_validate_static_report_valid() -> None:
    errors = validate_bundle("static_report", _VALID_STATIC_REPORT, raise_on_error=False)
    assert errors == []


def test_validate_runlog_event_valid() -> None:
    """validate_bundle on a raw runlog event (not wrapped in {events: [...]})."""
    errors = validate_bundle("runlog", _VALID_RUNLOG_EVENT, raise_on_error=False)
    assert errors == []


def test_validate_runlog_wrapped_events_valid() -> None:
    """validate_bundle on a wrapped {events: [...]} payload validates each event."""
    payload = {"events": [_VALID_RUNLOG_EVENT]}
    errors = validate_bundle("runlog", payload, raise_on_error=False)
    assert errors == []


def test_validate_replay_trace_valid() -> None:
    errors = validate_bundle("replay_trace", _VALID_REPLAY_TRACE, raise_on_error=False)
    assert errors == []


# ---------------------------------------------------------------------------
# validate_bundle — failure path (raise_on_error=False returns errors)
# ---------------------------------------------------------------------------


def test_validate_provenance_graph_missing_required_field() -> None:
    bad = dict(_VALID_PROVENANCE_GRAPH)
    del bad["run_id"]
    errors = validate_bundle("provenance_graph", bad, raise_on_error=False)
    assert errors, "expected at least one error for missing required field"
    assert any("run_id" in e for e in errors)


def test_validate_attestation_missing_required_field() -> None:
    bad = dict(_VALID_ATTESTATION)
    del bad["signer"]
    errors = validate_bundle("attestation", bad, raise_on_error=False)
    assert errors, "expected at least one error for missing signer"


def test_validate_static_report_missing_required_field() -> None:
    bad = dict(_VALID_STATIC_REPORT)
    del bad["tools"]
    errors = validate_bundle("static_report", bad, raise_on_error=False)
    assert errors, "expected at least one error for missing tools"


def test_validate_replay_trace_missing_required_field() -> None:
    bad = dict(_VALID_REPLAY_TRACE)
    del bad["model_class"]
    errors = validate_bundle("replay_trace", bad, raise_on_error=False)
    assert errors, "expected at least one error for missing model_class"


# ---------------------------------------------------------------------------
# validate_bundle — raise_on_error=True (default)
# ---------------------------------------------------------------------------


def test_validate_bundle_raises_on_error_by_default() -> None:
    bad = dict(_VALID_PROVENANCE_GRAPH)
    del bad["run_id"]
    with pytest.raises(BundleValidationError) as exc_info:
        validate_bundle("provenance_graph", bad)
    err = exc_info.value
    assert err.bundle_type == "provenance_graph"
    assert err.errors
    assert "run_id" in str(err)


def test_validate_bundle_does_not_raise_on_success() -> None:
    # Should not raise; returns empty list.
    result = validate_bundle("attestation", _VALID_ATTESTATION)
    assert result == []


# ---------------------------------------------------------------------------
# validate_bundle — unknown bundle type
# ---------------------------------------------------------------------------


def test_validate_bundle_unknown_type_raises_key_error() -> None:
    with pytest.raises(KeyError, match="unknown_type"):
        validate_bundle("unknown_type", {})


# ---------------------------------------------------------------------------
# BundleValidationError attributes
# ---------------------------------------------------------------------------


def test_bundle_validation_error_attributes() -> None:
    bad = dict(_VALID_STATIC_REPORT)
    del bad["summary"]
    try:
        validate_bundle("static_report", bad)
        pytest.fail("expected BundleValidationError")
    except BundleValidationError as exc:
        assert exc.bundle_type == "static_report"
        assert isinstance(exc.errors, list)
        assert len(exc.errors) >= 1
        # The stringified exception must mention the bundle type
        assert "static_report" in str(exc)


# ---------------------------------------------------------------------------
# flowwarden.stable re-export
# ---------------------------------------------------------------------------


def test_validate_bundle_exposed_in_stable() -> None:
    from flowwarden import stable as fw_stable

    assert hasattr(fw_stable, "validate_bundle"), (
        "validate_bundle must be present in flowwarden.stable"
    )
    assert hasattr(fw_stable, "BundleValidationError"), (
        "BundleValidationError must be present in flowwarden.stable"
    )
    # Smoke-test the re-export works end-to-end.
    errors = fw_stable.validate_bundle(
        "provenance_graph", _VALID_PROVENANCE_GRAPH, raise_on_error=False
    )
    assert errors == []


# ---------------------------------------------------------------------------
# flowwarden top-level re-export
# ---------------------------------------------------------------------------


def test_validate_bundle_exposed_at_top_level() -> None:
    import flowwarden as fw

    assert hasattr(fw, "validate_bundle"), (
        "validate_bundle must be importable from the top-level flowwarden package"
    )
    assert fw.validate_bundle is validate_bundle


# ---------------------------------------------------------------------------
# Runlog wrapper: bad events field type
# ---------------------------------------------------------------------------


def test_validate_runlog_wrapped_bad_events_type() -> None:
    payload = {"events": "not-a-list"}
    errors = validate_bundle("runlog", payload, raise_on_error=False)
    assert errors, "events must be a list"


# ---------------------------------------------------------------------------
# Empty provenance graph is valid (nodes/edges may be empty arrays)
# ---------------------------------------------------------------------------


def test_validate_provenance_graph_empty_nodes_and_edges_valid() -> None:
    data = {
        "schema_version": "1.0",
        "object_type": "flowwarden.provenance.graph",
        "run_id": "run-empty",
        "nodes": [],
        "edges": [],
        "label_inheritance": [],
    }
    errors = validate_bundle("provenance_graph", data, raise_on_error=False)
    assert errors == []
