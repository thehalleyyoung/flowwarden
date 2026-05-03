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
from . import signing as _signing
from .signing import SignerKey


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
    signature_chain: list[dict[str, Any]] = field(default_factory=list)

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
        out: dict[str, Any] = {**self.body(), "sig": self.sig}
        if self.signature_chain:
            out["signature_chain"] = list(self.signature_chain)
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
    )


def sign_attestation_ed25519(att: ProvenanceAttestation, key: SignerKey) -> ProvenanceAttestation:
    """Append an Ed25519 chain link to ``att`` signed by ``key``."""
    att.add_ed25519_signature(key)
    return att


def verify_attestation_ed25519(att: ProvenanceAttestation) -> bool:
    """Verify the attestation's Ed25519 signature chain."""
    return att.verify_ed25519_chain()
