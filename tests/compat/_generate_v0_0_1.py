"""Regenerate the v0.0.1 frozen compat artifacts.

This script is **not a test** — it produces the JSON/`.fw` artifacts
under ``tests/compat/artifacts/v0.0.1/`` that the cross-version
:mod:`tests.compat.test_v0_0_1_artifacts` suite then loads with the
*current* code path. After bumping the wire format, do **not** rerun
this script — instead, add a new ``v0.x.y/`` directory and a new test
module so the v0.0.1 artifacts remain a permanent backward-compat
fixture.

Run it manually with::

    python3 -m tests.compat._generate_v0_0_1

It uses fixed deterministic inputs (a fixed Ed25519 seed, a fixed
HMAC secret, a fixed run_id and timestamps) so the resulting JSON
files are byte-stable across regenerations on the same code base.
"""
from __future__ import annotations

import json
from pathlib import Path

from flowwarden import policy_version_string
from flowwarden.provenance.attestation import (
    ProvenanceAttestation,
    sign_attestation,
)
from flowwarden.provenance.graph import ProvenanceGraph
from flowwarden.provenance.signing import SignerKey


HERE = Path(__file__).resolve().parent
ARTIFACTS = HERE / "artifacts" / "v0.0.1"
ATT_DIR = ARTIFACTS / "attestations"
POL_DIR = ARTIFACTS / "policies"

# Deterministic inputs ------------------------------------------------------

HMAC_SECRET = b"flowwarden-compat-v0.0.1-hmac-secret"
ED25519_SEED_HEX = (
    # RFC 8032 §7.1 TEST 1 secret key — public, deterministic, well-known.
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
)
RUN_ID = "compat-v0.0.1-run-0001"
RESPONSE_TEXT = "Customer 77: Jane Doe summary (redacted)."
LABEL_INHERITANCE = [
    {
        "node": "n1",
        "labels": ["pii"],
        "from": ["lookup_customer"],
    },
    {
        "node": "n2",
        "labels": ["pii"],
        "from": ["n1"],
    },
]

# Two starter rules — small enough to remain stable and to round-trip
# through any future parser/printer change without surprises.
POLICY_TEXT = (
    "# flowwarden compat v0.0.1 policy fixture\n"
    "forbid label(pii) flow_to tool(send_email).\n"
    "forbid label(secret) flow_to tool(send_*).\n"
)
POLICY_VERSION = policy_version_string("policy.fw", POLICY_TEXT)
POLICY_DECISIONS = [
    {
        "rule": "forbid label(pii) flow_to tool(send_email)",
        "decision": "forbid",
        "source": "lookup_customer",
        "sink": "send_email",
        "labels": ["pii"],
    },
]


def _build_graph() -> ProvenanceGraph:
    return ProvenanceGraph(run_id=RUN_ID, label_inheritance=list(LABEL_INHERITANCE))


def _write_json(path: Path, body: dict) -> None:
    path.write_text(
        json.dumps(body, sort_keys=True, separators=(",", ":"), indent=2) + "\n",
        encoding="utf-8",
    )


def regenerate() -> None:
    ATT_DIR.mkdir(parents=True, exist_ok=True)
    POL_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Frozen policy file --------------------------------------------------
    pol_path = POL_DIR / "starter_min.fw"
    pol_path.write_text(POLICY_TEXT, encoding="utf-8")

    graph = _build_graph()

    # 2. HMAC-signed attestation --------------------------------------------
    att_hmac = ProvenanceAttestation.from_run(
        graph,
        response_text=RESPONSE_TEXT,
        policy_version=POLICY_VERSION,
        policy_decisions=list(POLICY_DECISIONS),
        signer="did:key:flowwarden-compat",
    )
    sign_attestation(att_hmac, HMAC_SECRET)
    _write_json(ATT_DIR / "attestation_hmac.json", att_hmac.to_json())

    # 3. Ed25519-signed (single-link signature chain) attestation -----------
    key = SignerKey.from_seed_hex(ED25519_SEED_HEX)
    att_ed = ProvenanceAttestation.from_run(
        graph,
        response_text=RESPONSE_TEXT,
        policy_version=POLICY_VERSION,
        policy_decisions=list(POLICY_DECISIONS),
        signer="did:key:flowwarden-compat",
    )
    att_ed.add_ed25519_signature(key)
    _write_json(ATT_DIR / "attestation_ed25519.json", att_ed.to_json())

    # 4. Manifest of the deterministic inputs (so a future maintainer can
    #    audit drift without re-reading this script).
    manifest = {
        "spec_version": "v0.0.1",
        "hmac_secret_utf8": HMAC_SECRET.decode("utf-8"),
        "ed25519_seed_hex": ED25519_SEED_HEX,
        "ed25519_did": key.did,
        "run_id": RUN_ID,
        "response_text": RESPONSE_TEXT,
        "policy_version": POLICY_VERSION,
        "policy_path": "policies/starter_min.fw",
        "files": {
            "attestation_hmac.json": "HMAC-SHA256 signed attestation",
            "attestation_ed25519.json": "Ed25519 signature-chain attestation",
            "policies/starter_min.fw": "minimal 2-rule starter policy",
        },
    }
    _write_json(ARTIFACTS / "manifest.json", manifest)


if __name__ == "__main__":
    regenerate()
    print(f"regenerated v0.0.1 compat artifacts under {ARTIFACTS}")
