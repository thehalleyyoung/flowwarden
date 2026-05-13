"""CycloneDX-AI compatible provenance attestation + signature.

We sign the canonical JSON of the attestation body with HMAC-SHA256
keyed by a per-deployment ``signer_secret``. Ed25519 lives behind the
m6 milestone — using HMAC for v0 keeps the dependency surface zero
while the signature/verify roundtrip remains identical from the
caller's perspective.
"""
from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import pathlib
import uuid
from dataclasses import dataclass, field
from typing import Any

from .graph import ProvenanceGraph
from . import signing as _signing
from .signing import SignerKey


_SCHEMA = "cyclonedx-ai/1.0-flowwarden"
_FW_BOM_NAMESPACE = "flowwarden:"

# Stable UUID namespace for deterministic serialNumber derivation.
_FW_UUID_NS = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")

_SCHEMA_PATH = pathlib.Path(__file__).parent / "schemas" / "cyclonedx-1.6-ai.schema.json"


def _load_cyclonedx_schema() -> dict[str, Any]:
    """Load the bundled CycloneDX 1.6-AI JSON Schema (offline)."""
    return json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))


def validate_cyclonedx_bom(bom: dict[str, Any]) -> None:
    """Validate *bom* against the bundled CycloneDX 1.6-AI schema.

    Raises ``jsonschema.ValidationError`` on any schema violation.
    """
    import jsonschema  # dev extra — always present in CI

    schema = _load_cyclonedx_schema()
    jsonschema.validate(instance=bom, schema=schema)


@dataclass
class ProvenanceAttestation:
    run_id: str
    response_hash: str
    provenance_graph_hash: str
    label_inheritance: list[dict[str, Any]] = field(default_factory=list)
    policy_version: str = ""
    policy_decisions: list[dict[str, Any]] = field(default_factory=list)
    signer: str = ""
    sig: str = ""
    schema: str = _SCHEMA
    signature_chain: list[dict[str, Any]] = field(default_factory=list)
    sidechannel_calibration: dict[str, Any] = field(default_factory=dict)
    hybrid_signatures: list[dict[str, Any]] = field(default_factory=list)
    label_coverage: dict[str, Any] = field(default_factory=dict)

    def body(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema": self.schema,
            "run_id": self.run_id,
            "response_hash": self.response_hash,
            "provenance_graph_hash": self.provenance_graph_hash,
            "label_inheritance": self.label_inheritance,
            "policy_version": self.policy_version,
            "policy_decisions": self.policy_decisions,
            "signer": self.signer,
        }
        if self.label_coverage:
            out["label_coverage"] = self.label_coverage
        return out

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {**self.body(), "sig": self.sig}
        if self.signature_chain:
            out["signature_chain"] = list(self.signature_chain)
        if self.hybrid_signatures:
            out["hybrid_signatures"] = list(self.hybrid_signatures)
        # label_coverage already included via body() when non-empty
        return out

    # ------------------------------------------------------------------
    # Ed25519 signature chain (m6)
    # ------------------------------------------------------------------

    def add_ed25519_signature(self, key: SignerKey) -> dict[str, Any]:
        """Append an Ed25519 chain link signed by ``key``.

        Returns the new chain entry. The first signer's ``did:key`` is
        also mirrored into the ``signer`` field so legacy single-signer
        consumers can still read it without parsing the chain. The
        mirror happens **before** signing so the signed body matches
        what verifiers will see.
        """
        if not self.signer or self.signer.startswith("did:key:flowwarden-"):
            self.signer = key.did
        entry = _signing.sign_chain_entry(self.body(), self.signature_chain, key)
        self.signature_chain.append(entry)
        return entry

    def verify_ed25519_chain(self) -> bool:
        """Verify the Ed25519 signature chain (returns False if empty)."""
        return _signing.verify_chain(self.body(), self.signature_chain)

    def chain_signers(self) -> list[str]:
        return _signing.signers_of(self.signature_chain)

    # ------------------------------------------------------------------
    # CycloneDX 1.6 BOM emitter
    # ------------------------------------------------------------------

    def to_cyclonedx_bom(
        self,
        *,
        timestamp: str | None = None,
        fw_version: str = "0.0.0",
    ) -> dict[str, Any]:
        """Emit a CycloneDX 1.6-AI BOM representing this attestation.

        *timestamp* (ISO 8601 string) defaults to UTC now.
        *fw_version* is the flowwarden tool version embedded in ``metadata.tools``.
        """
        if timestamp is None:
            timestamp = datetime.datetime.now(datetime.timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )

        # Deterministic serialNumber derived from run_id via UUID v5.
        serial_uuid = uuid.uuid5(_FW_UUID_NS, f"flowwarden:run:{self.run_id}")
        serial_number = f"urn:uuid:{serial_uuid}"

        # Build per-component properties (only non-empty values).
        props: list[dict[str, str]] = [
            {"name": f"{_FW_BOM_NAMESPACE}run_id", "value": self.run_id},
            {"name": f"{_FW_BOM_NAMESPACE}response_hash", "value": self.response_hash},
            {"name": f"{_FW_BOM_NAMESPACE}provenance_graph_hash", "value": self.provenance_graph_hash},
            {"name": f"{_FW_BOM_NAMESPACE}signer", "value": self.signer},
            {"name": f"{_FW_BOM_NAMESPACE}schema", "value": self.schema},
        ]
        if self.policy_decisions:
            props.append({
                "name": f"{_FW_BOM_NAMESPACE}policy_decisions",
                "value": json.dumps(self.policy_decisions, separators=(",", ":")),
            })
        if self.sidechannel_calibration:
            props.append({
                "name": f"{_FW_BOM_NAMESPACE}sidechannel_calibration",
                "value": json.dumps(self.sidechannel_calibration, separators=(",", ":")),
            })

        component: dict[str, Any] = {
            "type": "machine-learning-model",
            "bom-ref": f"run-{self.run_id}",
            "name": f"flowwarden-run-{self.run_id}",
            "properties": props,
        }

        bom: dict[str, Any] = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "serialNumber": serial_number,
            "metadata": {
                "timestamp": timestamp,
                "tools": [
                    {
                        "vendor": "flowwarden",
                        "name": "flowwarden",
                        "version": fw_version,
                    }
                ],
                "component": {
                    "type": "machine-learning-model",
                    "name": "flowwarden-agent",
                },
            },
            "components": [component],
        }
        return bom

    @classmethod
    def from_run(
        cls,
        graph: ProvenanceGraph,
        response_text: str,
        policy_version: str,
        policy_decisions: list[dict[str, Any]],
        signer: str = "did:key:flowwarden-test",
        sidechannel_calibration: dict[str, Any] | None = None,
    ) -> "ProvenanceAttestation":
        return cls(
            run_id=graph.run_id,
            response_hash="sha256:" + hashlib.sha256(response_text.encode("utf-8")).hexdigest(),
            provenance_graph_hash=graph.hash(),
            label_inheritance=list(graph.label_inheritance),
            policy_version=policy_version,
            policy_decisions=policy_decisions,
            signer=signer,
            sidechannel_calibration=dict(sidechannel_calibration) if sidechannel_calibration else {},
        )


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_attestation(att: ProvenanceAttestation, secret: bytes) -> ProvenanceAttestation:
    mac = hmac.new(secret, _canonical(att.body()), hashlib.sha256).hexdigest()
    att.sig = f"hmac-sha256:{mac}"
    return att


def verify_attestation(att: ProvenanceAttestation, secret: bytes) -> bool:
    if not att.sig.startswith("hmac-sha256:"):
        return False
    expected = hmac.new(secret, _canonical(att.body()), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, att.sig.split(":", 1)[1])


def attestation_from_json(body: dict[str, Any]) -> ProvenanceAttestation:
    """Reconstruct an attestation (including its Ed25519 chain) from JSON."""
    return ProvenanceAttestation(
        run_id=body.get("run_id", ""),
        response_hash=body.get("response_hash", ""),
        provenance_graph_hash=body.get("provenance_graph_hash", ""),
        label_inheritance=body.get("label_inheritance", []),
        policy_version=body.get("policy_version", ""),
        policy_decisions=body.get("policy_decisions", []),
        signer=body.get("signer", ""),
        sig=body.get("sig", ""),
        schema=body.get("schema", _SCHEMA),
        signature_chain=list(body.get("signature_chain", [])),
        hybrid_signatures=list(body.get("hybrid_signatures", [])),
        label_coverage=dict(body.get("label_coverage", {})),
    )


def sign_attestation_ed25519(att: ProvenanceAttestation, key: SignerKey) -> ProvenanceAttestation:
    """Append an Ed25519 chain link to ``att`` signed by ``key``."""
    att.add_ed25519_signature(key)
    return att


def verify_attestation_ed25519(att: ProvenanceAttestation) -> bool:
    """Verify the attestation's Ed25519 signature chain."""
    return att.verify_ed25519_chain()
