"""Tests for ProvenanceAttestation.redact() — step 241."""
from __future__ import annotations

import pytest

from flowwarden.provenance.attestation import ProvenanceAttestation


@pytest.fixture()
def att():
    return ProvenanceAttestation(
        run_id="run-001",
        response_hash="sha256:abc",
        provenance_graph_hash="sha256:def",
        label_inheritance=[
            {"source": "lookup", "sink": "email", "labels": ["pii", "internal"]},
            {"source": "read_key", "sink": "log", "labels": ["secret"]},
        ],
        policy_version="v1",
        policy_decisions=[
            {"label": "pii", "decision": "FORBID", "tool": "email"},
            {"label": "internal", "decision": "ALLOW", "tool": "log"},
        ],
        signer="test-signer",
        sig="hmac-sha256:deadbeef",
    )


def test_redact_returns_new_instance(att):
    redacted = att.redact(["pii"])
    assert redacted is not att


def test_redact_does_not_mutate_original(att):
    original_labels = [list(e["labels"]) for e in att.label_inheritance]
    att.redact(["pii"])
    for orig, entry in zip(original_labels, att.label_inheritance):
        assert entry["labels"] == orig


def test_redact_replaces_label_in_inheritance(att):
    redacted = att.redact(["pii"])
    flat = [l for e in redacted.label_inheritance for l in e["labels"]]
    assert "<redacted>" in flat
    assert "pii" not in flat


def test_redact_leaves_other_labels_intact(att):
    redacted = att.redact(["pii"])
    flat = [l for e in redacted.label_inheritance for l in e["labels"]]
    assert "internal" in flat
    assert "secret" in flat


def test_redact_replaces_in_policy_decisions(att):
    redacted = att.redact(["pii"])
    labels = [d["label"] for d in redacted.policy_decisions]
    assert "<redacted>" in labels
    assert "pii" not in labels


def test_redact_multiple_labels(att):
    redacted = att.redact(["pii", "secret"])
    flat = [l for e in redacted.label_inheritance for l in e["labels"]]
    assert "pii" not in flat
    assert "secret" not in flat
    assert "<redacted>" in flat


def test_redact_empty_labels_changes_nothing(att):
    redacted = att.redact([])
    assert redacted.label_inheritance == att.label_inheritance
    assert redacted.policy_decisions == att.policy_decisions


def test_redact_preserves_sig(att):
    redacted = att.redact(["pii"])
    assert redacted.sig == att.sig


def test_redact_preserves_run_metadata(att):
    redacted = att.redact(["pii"])
    assert redacted.run_id == att.run_id
    assert redacted.response_hash == att.response_hash
    assert redacted.policy_version == att.policy_version
