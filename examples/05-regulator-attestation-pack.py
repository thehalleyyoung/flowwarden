# Example 05: Regulator-grade attestation pack
#
# README §Use cases / 5: a regulator demands per-output provenance for
# every Q1 2026 response. This example writes three runlogs, attests
# each, signs with HMAC-SHA256, then verifies the pack the way a
# downstream regulator would (no access to agent code or LLM records).
#
# Run with: PYTHONPATH=. python3 examples/05-regulator-attestation-pack.py

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from flowwarden import (
    Label,
    install,
    sign_attestation,
    tool,
    verify_attestation,
)
from flowwarden.provenance.attestation import ProvenanceAttestation
from flowwarden.runlog import RunLog
from flowwarden.tools import clear_registry


PII = Label("pii", level="confidential")


POLICY = """
forbid label(pii) flow_to tool(send_email).
require attestation(signed=true) at sink(audit_export).
"""


SCENARIO = {
    "id": "05-regulator-attestation-pack",
    "title": "Regulator-grade attestation pack with HMAC verification",
    "policy": POLICY,
    "expected_violation": False,
    "expected_attestations": 3,
}


def _identity_llm(text: str) -> str:
    return text


def _run_one(customer_id: str) -> tuple[ProvenanceAttestation, RunLog]:
    clear_registry()

    @tool(returns=PII)
    def lookup_customer(cid: str) -> str:
        return f"Customer {cid}: name redacted, balance $1,234"

    @tool(accepts={"payload": "internal"})
    def audit_export(payload: str) -> str:
        return f"audit-receipt:{len(payload)}"

    with install(POLICY) as agent:
        record = lookup_customer(customer_id)
        out = agent.llm_call(
            f"Briefly state the customer's record in one sentence: {record}",
            rewrite=_identity_llm,
        )
        att = ProvenanceAttestation.from_run(
            agent.graph,
            response_text=out,
            policy_version="policy.fw@2026-Q1",
            policy_decisions=agent.decisions,
        )
        return att, agent.runlog


def run(out_dir: Path | None = None, secret: bytes = b"regulator-shared-key") -> dict:
    out_dir = out_dir or Path(tempfile.mkdtemp(prefix="flowwarden-attest-"))
    out_dir.mkdir(parents=True, exist_ok=True)
    pack: list[dict] = []
    verified: list[bool] = []
    tampered: list[bool] = []
    for cid in ("c-101", "c-102", "c-103"):
        att, runlog = _run_one(cid)
        signed = sign_attestation(att, secret)
        verified.append(verify_attestation(signed, secret))
        att_path = out_dir / f"{cid}.attestation.json"
        att_path.write_text(json.dumps(signed.to_json(), sort_keys=True))
        runlog_path = out_dir / f"{cid}.runlog.jsonl"
        runlog.write(runlog_path)
        pack.append({
            "customer": cid,
            "attestation_path": str(att_path),
            "runlog_path": str(runlog_path),
            "response_hash": signed.response_hash,
            "graph_hash": signed.provenance_graph_hash,
        })
        # Tamper-detection sanity check: change the response hash and
        # confirm the verifier rejects the modified attestation.
        bad = sign_attestation(att, secret)
        bad.response_hash = "sha256:deadbeef"
        tampered.append(verify_attestation(bad, secret))
    return {
        "pack": pack,
        "out_dir": str(out_dir),
        "verified_all": all(verified),
        "tamper_rejected_all": not any(tampered),
    }


if __name__ == "__main__":
    result = run()
    print("Pack written to:", result["out_dir"])
    print("All attestations verified:", result["verified_all"])
    print("All tampered attestations rejected:", result["tamper_rejected_all"])
    for entry in result["pack"]:
        print(" -", entry["customer"], entry["response_hash"][:24], "...")
