"""Tests for the CycloneDX-AI 1.0 BOM emitter.

Step 91 of 100_STEPS.md: ProvenanceAttestation.to_cyclonedx_bom() must
produce a schema-valid CycloneDX 1.6 BOM for every run, verified offline
against the bundled schema (flowwarden/provenance/schemas/cyclonedx-1.6-ai.schema.json).

All tests are fully offline (no network calls).
"""
from __future__ import annotations

import json
import uuid

import pytest

import jsonschema  # dev extra — already present in the test environment

from flowwarden.provenance.attestation import (
    ProvenanceAttestation,
    validate_cyclonedx_bom,
    _load_cyclonedx_schema,
    _FW_BOM_NAMESPACE,
)
from flowwarden.provenance.graph import ProvenanceGraph


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_graph(run_id: str = "test-run-001") -> ProvenanceGraph:
    return ProvenanceGraph(run_id=run_id)


def _make_attestation(
    run_id: str = "test-run-001",
    response: str = "Hello, world!",
) -> ProvenanceAttestation:
    graph = _make_graph(run_id)
    return ProvenanceAttestation.from_run(
        graph=graph,
        response_text=response,
        policy_version="sha256:" + "a" * 64,
        policy_decisions=[{"rule": "no-pii", "fired": False, "decision": "ALLOW"}],
        signer="did:key:flowwarden-test",
        sidechannel_calibration={"backend": "deterministic-hash", "theta": 0.78},
    )


# ---------------------------------------------------------------------------
# Schema loading
# ---------------------------------------------------------------------------

class TestSchemaLoading:
    def test_schema_loads_and_is_valid_json(self) -> None:
        schema = _load_cyclonedx_schema()
        assert schema["$id"].startswith("https://flowwarden.dev/")
        assert schema["type"] == "object"

    def test_schema_requires_bom_format(self) -> None:
        schema = _load_cyclonedx_schema()
        assert "bomFormat" in schema["required"]

    def test_schema_requires_spec_version(self) -> None:
        schema = _load_cyclonedx_schema()
        assert "specVersion" in schema["required"]


# ---------------------------------------------------------------------------
# BOM structure
# ---------------------------------------------------------------------------

class TestCycloneDxBomStructure:
    def test_bom_format_is_cyclonedx(self) -> None:
        att = _make_attestation()
        bom = att.to_cyclonedx_bom()
        assert bom["bomFormat"] == "CycloneDX"

    def test_spec_version_is_1_6(self) -> None:
        att = _make_attestation()
        bom = att.to_cyclonedx_bom()
        assert bom["specVersion"] == "1.6"

    def test_version_is_integer_ge_1(self) -> None:
        att = _make_attestation()
        bom = att.to_cyclonedx_bom()
        assert isinstance(bom["version"], int)
        assert bom["version"] >= 1

    def test_serial_number_is_urn_uuid(self) -> None:
        att = _make_attestation()
        bom = att.to_cyclonedx_bom()
        sn = bom["serialNumber"]
        assert sn.startswith("urn:uuid:")
        # Must be a valid RFC 4122 UUID
        uuid_part = sn[len("urn:uuid:"):]
        parsed = uuid.UUID(uuid_part)
        assert str(parsed) == uuid_part

    def test_serial_number_is_deterministic_for_same_run_id(self) -> None:
        att1 = _make_attestation(run_id="stable-run")
        att2 = _make_attestation(run_id="stable-run")
        bom1 = att1.to_cyclonedx_bom(timestamp="2024-01-01T00:00:00Z")
        bom2 = att2.to_cyclonedx_bom(timestamp="2024-01-01T00:00:00Z")
        assert bom1["serialNumber"] == bom2["serialNumber"]

    def test_serial_number_differs_for_different_run_ids(self) -> None:
        att1 = _make_attestation(run_id="run-A")
        att2 = _make_attestation(run_id="run-B")
        assert att1.to_cyclonedx_bom()["serialNumber"] != att2.to_cyclonedx_bom()["serialNumber"]

    def test_metadata_has_timestamp(self) -> None:
        att = _make_attestation()
        bom = att.to_cyclonedx_bom()
        ts = bom["metadata"]["timestamp"]
        assert ts  # non-empty
        # Must look like an ISO 8601 UTC timestamp
        assert "T" in ts

    def test_metadata_has_flowwarden_tool_entry(self) -> None:
        att = _make_attestation()
        bom = att.to_cyclonedx_bom(fw_version="0.0.1")
        tools = bom["metadata"]["tools"]
        fw_tool = next((t for t in tools if t.get("name") == "flowwarden"), None)
        assert fw_tool is not None
        assert fw_tool["vendor"] == "flowwarden"
        assert fw_tool["version"] == "0.0.1"

    def test_metadata_component_type_is_ml_model(self) -> None:
        att = _make_attestation()
        bom = att.to_cyclonedx_bom()
        assert bom["metadata"]["component"]["type"] == "machine-learning-model"

    def test_components_has_one_run_entry(self) -> None:
        att = _make_attestation(run_id="run-xyz")
        bom = att.to_cyclonedx_bom()
        comps = bom["components"]
        assert len(comps) == 1
        assert comps[0]["bom-ref"] == "run-run-xyz"

    def test_component_type_is_ml_model(self) -> None:
        att = _make_attestation()
        bom = att.to_cyclonedx_bom()
        assert bom["components"][0]["type"] == "machine-learning-model"

    def test_no_root_schema_field(self) -> None:
        """The flowwarden custom 'schema' discriminator must NOT appear at the BOM root."""
        att = _make_attestation()
        bom = att.to_cyclonedx_bom()
        assert "schema" not in bom

    def test_no_top_level_schema_key(self) -> None:
        att = _make_attestation()
        bom = att.to_cyclonedx_bom()
        # Only CycloneDX root keys
        allowed_root = {"bomFormat", "specVersion", "version", "serialNumber", "metadata", "components", "externalReferences", "$schema"}
        unexpected = set(bom.keys()) - allowed_root
        assert not unexpected, f"Unexpected root keys: {unexpected}"


# ---------------------------------------------------------------------------
# BOM properties carry attestation data
# ---------------------------------------------------------------------------

class TestCycloneDxBomProperties:
    def _props_dict(self, bom: dict) -> dict[str, str]:
        return {p["name"]: p["value"] for p in bom["components"][0]["properties"]}

    def test_run_id_in_properties(self) -> None:
        att = _make_attestation(run_id="run-42")
        props = self._props_dict(att.to_cyclonedx_bom())
        assert props["flowwarden:run_id"] == "run-42"

    def test_response_hash_in_properties(self) -> None:
        att = _make_attestation(response="ping")
        props = self._props_dict(att.to_cyclonedx_bom())
        assert props["flowwarden:response_hash"].startswith("sha256:")

    def test_provenance_graph_hash_in_properties(self) -> None:
        att = _make_attestation()
        props = self._props_dict(att.to_cyclonedx_bom())
        assert props["flowwarden:provenance_graph_hash"].startswith("sha256:")

    def test_signer_in_properties(self) -> None:
        att = _make_attestation()
        props = self._props_dict(att.to_cyclonedx_bom())
        assert props["flowwarden:signer"] == "did:key:flowwarden-test"

    def test_schema_discriminator_in_properties(self) -> None:
        att = _make_attestation()
        props = self._props_dict(att.to_cyclonedx_bom())
        assert props["flowwarden:schema"] == "cyclonedx-ai/1.0-flowwarden"

    def test_policy_decisions_serialised_as_json_string(self) -> None:
        att = _make_attestation()
        props = self._props_dict(att.to_cyclonedx_bom())
        raw = props["flowwarden:policy_decisions"]
        parsed = json.loads(raw)
        assert isinstance(parsed, list)

    def test_sidechannel_calibration_serialised_as_json_string(self) -> None:
        att = _make_attestation()
        props = self._props_dict(att.to_cyclonedx_bom())
        raw = props["flowwarden:sidechannel_calibration"]
        parsed = json.loads(raw)
        assert parsed["backend"] == "deterministic-hash"

    def test_empty_policy_decisions_not_in_properties(self) -> None:
        graph = _make_graph()
        att = ProvenanceAttestation.from_run(
            graph=graph,
            response_text="hi",
            policy_version="",
            policy_decisions=[],
            signer="did:key:test",
        )
        props = self._props_dict(att.to_cyclonedx_bom())
        assert "flowwarden:policy_decisions" not in props

    def test_all_property_values_are_strings(self) -> None:
        att = _make_attestation()
        for p in att.to_cyclonedx_bom()["components"][0]["properties"]:
            assert isinstance(p["name"], str)
            assert isinstance(p["value"], str), f"{p['name']} value is not a string"


# ---------------------------------------------------------------------------
# Schema validation (offline)
# ---------------------------------------------------------------------------

class TestCycloneDxBomSchemaValidation:
    def test_minimal_valid_bom_passes(self) -> None:
        bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1}
        validate_cyclonedx_bom(bom)  # must not raise

    def test_from_run_bom_passes_schema(self) -> None:
        att = _make_attestation()
        bom = att.to_cyclonedx_bom()
        validate_cyclonedx_bom(bom)  # must not raise

    def test_bom_with_label_inheritance_passes_schema(self) -> None:
        graph = _make_graph(run_id="run-li")
        att = ProvenanceAttestation.from_run(
            graph=graph,
            response_text="hello",
            policy_version="sha256:" + "b" * 64,
            policy_decisions=[],
            signer="did:key:fw-test",
            sidechannel_calibration={},
        )
        att.label_inheritance = [
            {"node": "n1", "from": ["n0"], "labels": ["pii"], "output_bytes": [0, 10]}
        ]
        bom = att.to_cyclonedx_bom()
        validate_cyclonedx_bom(bom)

    def test_wrong_bom_format_fails_schema(self) -> None:
        bom = {"bomFormat": "NotCycloneDX", "specVersion": "1.6", "version": 1}
        with pytest.raises(jsonschema.ValidationError):
            validate_cyclonedx_bom(bom)

    def test_wrong_spec_version_fails_schema(self) -> None:
        bom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1}
        with pytest.raises(jsonschema.ValidationError):
            validate_cyclonedx_bom(bom)

    def test_missing_bom_format_fails_schema(self) -> None:
        bom = {"specVersion": "1.6", "version": 1}
        with pytest.raises(jsonschema.ValidationError):
            validate_cyclonedx_bom(bom)

    def test_invalid_serial_number_fails_schema(self) -> None:
        bom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "serialNumber": "not-a-urn-uuid",
        }
        with pytest.raises(jsonschema.ValidationError):
            validate_cyclonedx_bom(bom)

    def test_component_without_type_fails_schema(self) -> None:
        bom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "components": [{"name": "agent"}],  # missing "type"
        }
        with pytest.raises(jsonschema.ValidationError):
            validate_cyclonedx_bom(bom)

    def test_invalid_component_type_fails_schema(self) -> None:
        bom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "components": [{"type": "dragon", "name": "agent"}],
        }
        with pytest.raises(jsonschema.ValidationError):
            validate_cyclonedx_bom(bom)

    def test_property_with_non_string_value_fails_schema(self) -> None:
        bom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "components": [
                {
                    "type": "machine-learning-model",
                    "name": "agent",
                    "properties": [{"name": "x", "value": 42}],  # integer, not string
                }
            ],
        }
        with pytest.raises(jsonschema.ValidationError):
            validate_cyclonedx_bom(bom)
