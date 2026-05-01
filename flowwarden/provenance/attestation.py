"""CycloneDX-AI compatible provenance attestation + signature.

We sign the canonical JSON of the attestation body with HMAC-SHA256
keyed by a per-deployment ``signer_secret``. Ed25519 lives behind the
m6 milestone — using HMAC for v0 keeps the dependency surface zero
while the signature/verify roundtrip remains identical from the
caller's perspective.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, field, asdict
from typing import Any

from .graph import ProvenanceGraph


_SCHEMA = "cyclonedx-ai/1.0-flowwarden"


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

    def body(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "run_id": self.run_id,
            "response_hash": self.response_hash,
            "provenance_graph_hash": self.provenance_graph_hash,
            "label_inheritance": self.label_inheritance,
            "policy_version": self.policy_version,
            "policy_decisions": self.policy_decisions,
            "signer": self.signer,
        }

    def to_json(self) -> dict[str, Any]:
        return {**self.body(), "sig": self.sig}

    @classmethod
    def from_run(
        cls,
        graph: ProvenanceGraph,
        response_text: str,
        policy_version: str,
        policy_decisions: list[dict[str, Any]],
        signer: str = "did:key:flowwarden-test",
    ) -> "ProvenanceAttestation":
        return cls(
            run_id=graph.run_id,
            response_hash="sha256:" + hashlib.sha256(response_text.encode("utf-8")).hexdigest(),
            provenance_graph_hash=graph.hash(),
            label_inheritance=list(graph.label_inheritance),
            policy_version=policy_version,
            policy_decisions=policy_decisions,
            signer=signer,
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
