#!/usr/bin/env python3
"""Regenerate the FW-IFC v0.1 golden conformance vectors.

100_STEPS §24: Python is the *reference* generator and consumer of
the FW-IFC conformance vectors. Rust, TypeScript, Go, and JVM
bindings must reproduce the byte-identical canonical-JSON encoding
and the matching SHA-256 digest before they can claim FW-IFC v0.1
conformance.

Run from the repo root::

    python3 scripts/regen_fw_ifc_vectors.py

Vectors are written under ``specs/fw-ifc/v0.1/vectors/``. Each vector
is a JSON file with three top-level keys:

* ``meta``: identifying metadata (kind, name, description, spec_version).
* ``inputs``: the human-readable inputs that produced the vector
  (Python source-of-truth lives in this generator script).
* ``expected``: the canonical JSON the reference encoder emits, plus
  the SHA-256 digest of those bytes. External bindings consume the
  vector by re-running their encoder against the inputs and asserting
  byte-equality with ``expected.canonical_json`` and digest equality
  with ``expected.digest_sha256``.

A top-level ``INDEX.json`` lists every vector with its digest so a
binding can fingerprint the whole suite in one shot.

The accompanying test ``tests/test_fw_ifc_vectors.py`` re-runs every
vector in CI: any drift between the generator and the on-disk vectors
fails the build and forces an explicit, reviewed regeneration.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import flowwarden
from flowwarden import (
    Label,
    LabelSet,
    ProvenanceAttestation,
    Sidechannel,
    canonical_attestation,
    canonical_label,
    canonical_label_set,
    canonical_marker_span,
    canonical_policy,
    embed_markers,
    parse_markers,
    parse_policy,
)
from flowwarden.canonical import (
    attestation_to_canonical_json,
    label_set_to_canonical_json,
    label_to_canonical_json,
    marker_span_to_canonical_json,
    policy_to_canonical_json,
)
from flowwarden.spec import (
    ATTESTATION_BUNDLE_SPEC,
    FW_IFC_SPEC_VERSION,
    LABEL_LATTICE_SPEC,
    MARKER_CODEC_SPEC,
    POLICY_IR_SPEC,
    canonical_json_dumps,
)


REPO_ROOT = Path(__file__).resolve().parents[1]
VECTORS_ROOT = REPO_ROOT / "specs" / "fw-ifc" / "v0.1" / "vectors"

#: Deterministic HMAC key used by every marker-codec vector. All-zero
#: by design so external bindings can reproduce the MAC bytes without
#: shipping a real secret. **Never** use this key in production.
ZERO_KEY: bytes = b"\x00" * 16


# ---------------------------------------------------------------------------
# Vector helpers
# ---------------------------------------------------------------------------


def _sha256(blob: str) -> str:
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _write_vector(
    kind: str,
    name: str,
    description: str,
    inputs: dict[str, Any],
    canonical_dict: Any,
) -> dict[str, Any]:
    """Write one vector file and return its index entry."""
    canonical_json = canonical_json_dumps(canonical_dict)
    digest = _sha256(canonical_json)
    body = {
        "meta": {
            "spec_version": FW_IFC_SPEC_VERSION,
            "kind": kind,
            "name": name,
            "description": description,
        },
        "inputs": inputs,
        "expected": {
            # ``canonical_dict`` is the JSON-decoded form of
            # ``canonical_json``; we ship both so vector consumers can
            # diff structurally without re-parsing.
            "canonical": json.loads(canonical_json),
            "canonical_json": canonical_json,
            "digest_sha256": digest,
        },
    }
    rel_dir = kind.split("/", 1)[1] if "/" in kind else kind
    out_dir = VECTORS_ROOT / rel_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"{name}.json"
    # Pretty-print the *vector file* for diff-friendliness; the
    # canonical-JSON byte form is preserved verbatim inside it.
    out_path.write_text(
        json.dumps(body, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return {
        "kind": kind,
        "name": name,
        "path": str(out_path.relative_to(VECTORS_ROOT).as_posix()),
        "digest_sha256": digest,
    }


# ---------------------------------------------------------------------------
# Spec descriptors (the four FW-IFC wire-format anchors)
# ---------------------------------------------------------------------------


def gen_spec_descriptor_vectors() -> list[dict[str, Any]]:
    out = []
    for spec in (LABEL_LATTICE_SPEC, MARKER_CODEC_SPEC, POLICY_IR_SPEC, ATTESTATION_BUNDLE_SPEC):
        # Use the spec's own canonical-JSON encoding as the vector
        # body so a binding can verify it parses the same descriptor
        # the Python reference holds.
        canonical_dict = json.loads(spec.to_canonical_json())
        name = spec.kind.split("/", 1)[1]
        out.append(_write_vector(
            kind="spec-descriptors",
            name=name,
            description=f"Canonical encoding of the {spec.kind} descriptor.",
            inputs={"python_class": type(spec).__name__},
            canonical_dict=canonical_dict,
        ))
    return out


# ---------------------------------------------------------------------------
# Label lattice vectors
# ---------------------------------------------------------------------------


def gen_label_lattice_vectors() -> list[dict[str, Any]]:
    out = []

    # 01: minimal label, default level, no role/attrs
    lab = Label("pii")
    out.append(_write_vector(
        kind="label-lattice",
        name="01-label-minimal",
        description="A bare Label with name only; default level; no role; empty attrs.",
        inputs={"python_repr": "Label('pii')"},
        canonical_dict=canonical_label(lab),
    ))

    # 02: label with role, level, and sorted attrs
    lab = Label(
        "tenant",
        level="confidential",
        role="owner",
        attrs=(("zeta", "z"), ("alpha", "a")),
    )
    out.append(_write_vector(
        kind="label-lattice",
        name="02-label-with-role-and-attrs",
        description=(
            "A Label with role and attrs. Attrs are emitted as [[k, v], ...] "
            "sorted lexicographically by key, regardless of input order."
        ),
        inputs={"python_repr": "Label('tenant', level='confidential', role='owner', attrs=(('zeta','z'),('alpha','a')))"},
        canonical_dict=canonical_label(lab),
    ))

    # 03: empty LabelSet
    out.append(_write_vector(
        kind="label-lattice",
        name="03-label-set-empty",
        description="The lattice bottom: an empty LabelSet encodes as [].",
        inputs={"python_repr": "LabelSet()"},
        canonical_dict=canonical_label_set(LabelSet()),
    ))

    # 04: LabelSet with multiple labels (sorted by canonical encoding)
    ls = LabelSet({
        Label("pii", level="confidential"),
        Label("tenant", attrs=(("tenant", "acme"),)),
        Label("audit", level="internal"),
    })
    out.append(_write_vector(
        kind="label-lattice",
        name="04-label-set-three",
        description=(
            "A LabelSet with three labels. Members are emitted sorted by their "
            "own canonical-JSON encoding so frozenset iteration order does not "
            "leak into the wire form."
        ),
        inputs={"python_repr": "LabelSet({Label('pii','confidential'), Label('tenant', attrs=(('tenant','acme'),)), Label('audit','internal')})"},
        canonical_dict=canonical_label_set(ls),
    ))

    # 05: NFC / NFD equivalence
    nfd = "cafe\u0301"
    nfc = "café"
    lab_nfd = Label(nfd)
    lab_nfc = Label(nfc)
    nfd_json = label_to_canonical_json(lab_nfd)
    nfc_json = label_to_canonical_json(lab_nfc)
    assert nfd_json == nfc_json, "NFC normalisation must collapse decomposed strings"
    out.append(_write_vector(
        kind="label-lattice",
        name="05-unicode-nfc",
        description=(
            "NFD-decomposed strings ('cafe\\u0301') normalise to NFC ('café') so "
            "they encode byte-identically. Bindings must apply NFC before encoding."
        ),
        inputs={
            "python_repr_nfd": "Label('cafe\\u0301')",
            "python_repr_nfc": "Label('café')",
        },
        canonical_dict=canonical_label(lab_nfc),
    ))

    return out


# ---------------------------------------------------------------------------
# Marker-codec vectors
# ---------------------------------------------------------------------------


def _make_sidechannel(deterministic: bool = True) -> Sidechannel:
    sc = Sidechannel(secret=ZERO_KEY if deterministic else b"")
    return sc


def gen_marker_codec_vectors() -> list[dict[str, Any]]:
    out = []

    # 01: a single un-signed MarkerSpan, no nesting
    from flowwarden.sidechannel import MarkerSpan
    span = MarkerSpan(
        id="1",
        labels=LabelSet({Label("pii", level="confidential")}),
        body="alice@example.com",
        start=10,
        end=27,
        mac=None,
    )
    out.append(_write_vector(
        kind="marker-codec",
        name="01-marker-span-unsigned",
        description="A single MarkerSpan with explicit byte offsets, no MAC, no nesting.",
        inputs={
            "python_repr": "MarkerSpan(id='1', labels=LabelSet({Label('pii','confidential')}), body='alice@example.com', start=10, end=27)",
        },
        canonical_dict=canonical_marker_span(span),
    ))

    # 02: signed embed/parse round-trip — visible XML dialect
    sc = _make_sidechannel()
    text = "Hello world"
    encoded, sc = embed_markers(
        text,
        [("world", LabelSet({Label("pii", level="confidential")}))],
        sidechannel=sc,
        signed=True,
    )
    spans = parse_markers(encoded, sc)
    span = spans[0]
    out.append(_write_vector(
        kind="marker-codec",
        name="02-marker-visible-xml-roundtrip",
        description=(
            "Signed visible-XML marker round-trip. Inputs use the deterministic "
            "all-zero HMAC key (ZERO_KEY) so the MAC is reproducible across "
            "bindings. The ``encoded`` string is the byte-exact wire form; the "
            "``canonical`` payload is the recovered MarkerSpan."
        ),
        inputs={
            "plaintext": text,
            "labelled_segments": [["world", ["pii@confidential"]]],
            "hmac_key_hex": ZERO_KEY.hex(),
            "signed": True,
            "stealth": False,
            "encoded_wire_form": encoded,
        },
        canonical_dict=canonical_marker_span(span),
    ))

    # 03: signed embed/parse round-trip — zero-width stealth dialect
    sc = _make_sidechannel()
    text = "secret token here"
    encoded, sc = embed_markers(
        text,
        [("secret", LabelSet({Label("secret", level="restricted")}))],
        sidechannel=sc,
        signed=True,
        stealth=True,
    )
    spans = parse_markers(encoded, sc)
    span = spans[0]
    out.append(_write_vector(
        kind="marker-codec",
        name="03-marker-stealth-roundtrip",
        description=(
            "Signed zero-width-stealth marker round-trip. The ``encoded_wire_form_hex`` "
            "field encodes the wire bytes as UTF-8 hex because the codepoints "
            "themselves are non-printing."
        ),
        inputs={
            "plaintext": text,
            "labelled_segments": [["secret", ["secret@restricted"]]],
            "hmac_key_hex": ZERO_KEY.hex(),
            "signed": True,
            "stealth": True,
            "encoded_wire_form_hex": encoded.encode("utf-8").hex(),
        },
        canonical_dict=canonical_marker_span(span),
    ))

    # 04: nested spans (visible XML)
    sc = _make_sidechannel()
    text = "outer inner tail"
    encoded, sc = embed_markers(
        text,
        [
            ("outer inner tail", LabelSet({Label("audit")})),
            ("inner", LabelSet({Label("pii", level="confidential")})),
        ],
        sidechannel=sc,
        signed=True,
    )
    spans = parse_markers(encoded, sc)
    # Find the outer span (the one containing nested ``inner``)
    outer = next(s for s in spans if s.inner)
    out.append(_write_vector(
        kind="marker-codec",
        name="04-marker-nested",
        description=(
            "Signed visible-XML marker with one nested span. Bindings must "
            "preserve nesting order in the recovered ``inner`` list."
        ),
        inputs={
            "plaintext": text,
            "labelled_segments": [
                ["outer inner tail", ["audit@internal"]],
                ["inner", ["pii@confidential"]],
            ],
            "hmac_key_hex": ZERO_KEY.hex(),
            "signed": True,
            "stealth": False,
            "encoded_wire_form": encoded,
        },
        canonical_dict=canonical_marker_span(outer),
    ))

    return out


# ---------------------------------------------------------------------------
# Policy-IR vectors
# ---------------------------------------------------------------------------


def gen_policy_ir_vectors() -> list[dict[str, Any]]:
    out = []

    # 01: empty policy
    pol = parse_policy("")
    out.append(_write_vector(
        kind="policy-ir",
        name="01-policy-empty",
        description="An empty .fw policy lowers to an IR with no rules.",
        inputs={"fw_source": ""},
        canonical_dict=canonical_policy(pol),
    ))

    # 02: each parser-level rule kind, minimal forms
    src = (
        "forbid label(pii) flow_to tool(send_email).\n"
        "allow label(public) flow_to tool(*).\n"
        "redact label(secret) flow_to tool(send_email).\n"
        "require attestation(signed=true) at sink(audit_export).\n"
    )
    pol = parse_policy(src)
    out.append(_write_vector(
        kind="policy-ir",
        name="02-policy-each-rule-kind",
        description=(
            "One rule of each parser-level FW-IFC rule_kind "
            "(forbid/allow/redact/require). 'audit' is in the spec rule_kinds "
            "list but is currently emitted via attestation-side logic, not "
            "the .fw parser surface. Pins decision token names and the "
            "per-rule IR shape."
        ),
        inputs={"fw_source": src},
        canonical_dict=canonical_policy(pol),
    ))

    # 03: representative multi-rule policy mirroring starter.fw idioms
    # *minus* the float-bearing rules (config embedding_theta=0.78,
    # require provenance_coverage(0.80)). The canonical encoder
    # forbids floats; pinning a float-stable policy IR is a separate
    # future spec event tracked under 100_STEPS.
    src = (
        "# Cross-tenant + PII baseline (starter.fw idioms, no floats)\n"
        "forbid label(pii) flow_to tool(send_email).\n"
        "forbid label(phi) flow_to tool(send_email).\n"
        "forbid label(secret) flow_to tool(send_*).\n"
        "forbid label(tenant=acme) flow_to tool(*) where tool.tenant != \"acme\".\n"
        "forbid label(untrusted) flow_to tool(shell_exec).\n"
        "require attestation(signed=true) at sink(audit_export).\n"
        "config propagation_mode = \"marker_then_embedding\".\n"
    )
    pol = parse_policy(src)
    out.append(_write_vector(
        kind="policy-ir",
        name="03-policy-starter-subset",
        description=(
            "A representative subset of starter.fw covering data-class forbids, "
            "cross-tenant isolation, prompt-injection containment, an audit "
            "attestation requirement, and a string config. Floats are excluded "
            "because the FW-IFC canonical encoder rejects them."
        ),
        inputs={"fw_source": src},
        canonical_dict=canonical_policy(pol),
    ))

    return out


# ---------------------------------------------------------------------------
# Attestation-bundle vectors
# ---------------------------------------------------------------------------


def gen_attestation_bundle_vectors() -> list[dict[str, Any]]:
    out = []

    # 01: minimal unsigned attestation
    att = ProvenanceAttestation(
        run_id="run-0001",
        response_hash="sha256:" + "0" * 64,
        provenance_graph_hash="sha256:" + "1" * 64,
        policy_version="sha256:" + "2" * 64,
    )
    out.append(_write_vector(
        kind="attestation-bundle",
        name="01-attestation-minimal",
        description="A minimal ProvenanceAttestation with no policy decisions and no signature.",
        inputs={
            "run_id": "run-0001",
            "response_hash": "sha256:" + "0" * 64,
            "provenance_graph_hash": "sha256:" + "1" * 64,
            "policy_version": "sha256:" + "2" * 64,
        },
        canonical_dict=canonical_attestation(att),
    ))

    # 02: with label_inheritance + policy_decisions
    att = ProvenanceAttestation(
        run_id="run-0002",
        response_hash="sha256:" + "a" * 64,
        provenance_graph_hash="sha256:" + "b" * 64,
        policy_version="sha256:" + "c" * 64,
        label_inheritance=[
            {"node_id": "n1", "labels": ["pii@confidential"]},
            {"node_id": "n2", "labels": ["pii@confidential", "audit@internal"]},
        ],
        policy_decisions=[
            {"rule": "forbid label(pii) flow_to tool(send_email)", "decision": "FORBID", "node_id": "n2"},
        ],
        signer="ed25519:test-key-id",
        sig="",
    )
    out.append(_write_vector(
        kind="attestation-bundle",
        name="02-attestation-with-decisions",
        description=(
            "ProvenanceAttestation with label_inheritance and policy_decisions "
            "populated; ``signer`` set but unsigned (sig=''). Pins the canonical "
            "shape of nested decision records."
        ),
        inputs={
            "run_id": "run-0002",
            "label_inheritance": [
                {"node_id": "n1", "labels": ["pii@confidential"]},
                {"node_id": "n2", "labels": ["pii@confidential", "audit@internal"]},
            ],
            "policy_decisions": [
                {"rule": "forbid label(pii) flow_to tool(send_email)", "decision": "FORBID", "node_id": "n2"},
            ],
            "signer": "ed25519:test-key-id",
        },
        canonical_dict=canonical_attestation(att),
    ))

    # 03: with a signature_chain link (well-formed but not real Ed25519)
    att = ProvenanceAttestation(
        run_id="run-0003",
        response_hash="sha256:" + "d" * 64,
        provenance_graph_hash="sha256:" + "e" * 64,
        policy_version="sha256:" + "f" * 64,
        signer="ed25519:test-key-id",
        sig="ed25519:" + "0" * 128,
        signature_chain=[
            {
                "alg": "Ed25519",
                "key_id": "test-key-id",
                "sig": "ed25519:" + "0" * 128,
                "prev": "",
            },
        ],
    )
    out.append(_write_vector(
        kind="attestation-bundle",
        name="03-attestation-signature-chain",
        description=(
            "ProvenanceAttestation with a single Ed25519 signature_chain link. "
            "Bytes are deterministic but the signature is *not* a valid "
            "Ed25519 signature — bindings should test wire shape only."
        ),
        inputs={
            "run_id": "run-0003",
            "signer": "ed25519:test-key-id",
            "signature_chain_link_keys": ["alg", "key_id", "sig", "prev"],
        },
        canonical_dict=canonical_attestation(att),
    ))

    return out


# ---------------------------------------------------------------------------
# Index
# ---------------------------------------------------------------------------


def write_index(entries: list[dict[str, Any]]) -> None:
    """Write the suite-wide INDEX.json with one entry per vector."""
    by_kind: dict[str, list[dict[str, Any]]] = {}
    for e in entries:
        by_kind.setdefault(e["kind"], []).append(
            {"name": e["name"], "path": e["path"], "digest_sha256": e["digest_sha256"]}
        )
    for kind in by_kind:
        by_kind[kind].sort(key=lambda x: x["name"])
    # Hash of all per-vector digests in canonical order — single-shot
    # fingerprint a binding can compare to declare suite-level conformance.
    flat = sorted((e["kind"], e["name"], e["digest_sha256"]) for e in entries)
    suite_digest = hashlib.sha256(
        canonical_json_dumps(flat).encode("utf-8")
    ).hexdigest()
    index = {
        "spec_version": FW_IFC_SPEC_VERSION,
        "generator": "scripts/regen_fw_ifc_vectors.py",
        "flowwarden_version": flowwarden.__version__,
        "vector_count": len(entries),
        "suite_digest_sha256": suite_digest,
        "vectors": by_kind,
    }
    out_path = VECTORS_ROOT / "INDEX.json"
    out_path.write_text(
        json.dumps(index, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def main() -> None:
    VECTORS_ROOT.mkdir(parents=True, exist_ok=True)
    entries: list[dict[str, Any]] = []
    entries.extend(gen_spec_descriptor_vectors())
    entries.extend(gen_label_lattice_vectors())
    entries.extend(gen_marker_codec_vectors())
    entries.extend(gen_policy_ir_vectors())
    entries.extend(gen_attestation_bundle_vectors())
    write_index(entries)
    print(f"wrote {len(entries)} vectors under {VECTORS_ROOT}")


if __name__ == "__main__":
    main()
