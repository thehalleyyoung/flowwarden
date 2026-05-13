"""Replay-determinism infrastructure (step §86 of 100_STEPS.md).

Contract
--------
Given a **replay trace** — the complete, immutable record of:

* the provenance graph produced by a run,
* the LLM response text,
* the policy version string,
* the policy decisions list (sorted by stable key),
* the sidechannel calibration parameters, and
* the signer identity + secret,

calling :func:`replay_attestation` always produces **byte-identical**
canonical-JSON bytes, regardless of when or where it is called.

This property lets auditors:

1. Archive a replay trace alongside an attestation and later *verify*
   that the attestation was produced from that exact trace.
2. Detect any code change that would alter the attestation logic.

Wire format (``replay_trace.json``)
------------------------------------
Each replay trace is a JSON object with the following keys::

    {
      "run_id":               str,
      "response_text":        str,
      "policy_version":       str,
      "policy_decisions":     list[dict],   # sorted by {"rule", "node"}
      "sidechannel_calibration": dict,      # backend + theta values
      "signer":               str,
      "signer_secret_hex":    str,          # hex-encoded HMAC secret
      "graph":                dict          # ProvenanceGraph.to_json()
    }

The format is intentionally identical to the spec v1 ``replay_trace``
bundle so :func:`save_replay_corpus` / :func:`load_replay_corpus_file`
double as both corpus IO and regression fixtures.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .attestation import (
    ProvenanceAttestation,
    attestation_from_json,
    sign_attestation,
)
from .graph import ProvenanceGraph


__all__ = [
    "ReplayTrace",
    "replay_attestation",
    "canonical_attestation_bytes",
    "save_replay_corpus",
    "load_replay_corpus_file",
]


# ---------------------------------------------------------------------------
# Canonical bytes helper
# ---------------------------------------------------------------------------


def canonical_attestation_bytes(att: ProvenanceAttestation) -> bytes:
    """Return the stable, byte-deterministic JSON encoding of ``att``.

    Rules:
    * ``json.dumps`` with ``sort_keys=True``, ``separators=(",", ":")``,
      and ``allow_nan=False`` so floats are rejected if non-finite.
    * The full ``to_json()`` dict is used (body + ``sig`` field +
      optional ``signature_chain`` / ``sidechannel_calibration``).
    """
    return json.dumps(
        att.to_json(),
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


# ---------------------------------------------------------------------------
# ReplayTrace dataclass
# ---------------------------------------------------------------------------


@dataclass
class ReplayTrace:
    """Immutable record of all inputs required to reproduce an attestation.

    Attributes:
        run_id:                  The run identifier (matches the graph's).
        graph:                   The :class:`ProvenanceGraph` produced by the run.
        response_text:           The final LLM response text.
        policy_version:          Content-addressed policy id (e.g. ``sha256:…``).
        policy_decisions:        List of per-rule decision dicts.  Sorted by
                                 ``(rule, node)`` keys before signing.
        sidechannel_calibration: Calibration parameters used for label recovery
                                 (backend name + per-task theta values).
        signer:                  DID or identifier of the signing key.
        signer_secret_hex:       Hex-encoded 32-byte HMAC secret.
    """

    run_id: str
    graph: ProvenanceGraph
    response_text: str
    policy_version: str = ""
    policy_decisions: list[dict[str, Any]] = field(default_factory=list)
    sidechannel_calibration: dict[str, Any] = field(default_factory=dict)
    signer: str = "did:key:flowwarden-test"
    signer_secret_hex: str = "0" * 64  # 32-byte zero secret for tests

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-safe dict (suitable for archiving)."""
        return {
            "run_id": self.run_id,
            "graph": self.graph.to_json(),
            "response_text": self.response_text,
            "policy_version": self.policy_version,
            "policy_decisions": sorted(
                self.policy_decisions,
                key=lambda d: (str(d.get("rule", "")), str(d.get("node", ""))),
            ),
            "sidechannel_calibration": self.sidechannel_calibration,
            "signer": self.signer,
            "signer_secret_hex": self.signer_secret_hex,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ReplayTrace":
        """Reconstruct from a serialised dict produced by :meth:`to_dict`."""
        graph = ProvenanceGraph.from_json(data["graph"])
        return cls(
            run_id=str(data["run_id"]),
            graph=graph,
            response_text=str(data.get("response_text", "")),
            policy_version=str(data.get("policy_version", "")),
            policy_decisions=list(data.get("policy_decisions", [])),
            sidechannel_calibration=dict(data.get("sidechannel_calibration") or {}),
            signer=str(data.get("signer", "did:key:flowwarden-test")),
            signer_secret_hex=str(data.get("signer_secret_hex", "0" * 64)),
        )


# ---------------------------------------------------------------------------
# Core replay function
# ---------------------------------------------------------------------------


def replay_attestation(trace: ReplayTrace) -> bytes:
    """Reproduce a byte-identical attestation from a :class:`ReplayTrace`.

    Determinism guarantees:
    * The provenance graph is hashed with canonical ordering (nodes sorted
      by id, edges by (src, dst, channel)) so insertion order has no effect.
    * Policy decisions are sorted by ``(rule, node)`` before signing.
    * Sidechannel calibration is included in the signed body.
    * JSON is serialised with ``sort_keys=True``, fixed separators, and
      ``allow_nan=False``.

    Returns the canonical UTF-8 bytes of the full attestation JSON (including
    the HMAC ``sig`` field).
    """
    # Sort policy decisions by stable keys before signing.
    sorted_decisions = sorted(
        trace.policy_decisions,
        key=lambda d: (str(d.get("rule", "")), str(d.get("node", ""))),
    )

    att = ProvenanceAttestation.from_run(
        graph=trace.graph,
        response_text=trace.response_text,
        policy_version=trace.policy_version,
        policy_decisions=sorted_decisions,
        signer=trace.signer,
        sidechannel_calibration=trace.sidechannel_calibration,
    )

    secret = bytes.fromhex(trace.signer_secret_hex)
    sign_attestation(att, secret)

    return canonical_attestation_bytes(att)


# ---------------------------------------------------------------------------
# Corpus IO
# ---------------------------------------------------------------------------


def save_replay_corpus(traces: list[ReplayTrace], path: str | Path) -> None:
    """Write a list of :class:`ReplayTrace` instances to a JSONL file."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", encoding="utf-8") as fh:
        for t in traces:
            fh.write(json.dumps(t.to_dict(), sort_keys=True) + "\n")


def load_replay_corpus_file(path: str | Path) -> list[ReplayTrace]:
    """Load a JSONL file of serialised :class:`ReplayTrace` instances."""
    p = Path(path)
    traces: list[ReplayTrace] = []
    with p.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            traces.append(ReplayTrace.from_dict(json.loads(line)))
    return traces
