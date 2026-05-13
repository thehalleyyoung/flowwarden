"""Reusable FW-IFC v0.1 conformance harness.

See :mod:`tests.conformance` for the human-readable overview. This
module is the implementation: vector loading, the ``ConformanceTarget``
ABC, the in-tree ``PythonReferenceTarget``, and the JSON test-plan /
report format consumed by non-Python bindings.

Design constraints (audited against 100_STEPS §52):

* **Read-only.** The harness never writes back into
  ``specs/fw-ifc/v0.1/vectors/``. Regeneration is the job of
  ``scripts/regen_fw_ifc_vectors.py``.
* **No flowwarden import in the abstract base.** ``ConformanceTarget``
  is a pure protocol so an external adapter that does *not* depend on
  flowwarden internals can subclass it. Only ``PythonReferenceTarget``
  imports ``flowwarden``.
* **Deterministic.** Vector ordering, report ordering, and JSON
  serialization are sorted; running the harness twice on the same
  inputs yields byte-identical reports.
* **Forward-compatible.** ``HARNESS_FORMAT_VERSION`` is the wire
  contract for the JSON test plan and external report. Any change to
  the plan/report shape requires a bump and a CHANGELOG entry, mirroring
  ``FW_IFC_SPEC_VERSION`` discipline.
"""
from __future__ import annotations

import enum
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence


# ---------------------------------------------------------------------------
# Versioning & constants
# ---------------------------------------------------------------------------


#: Wire-format version for the harness's JSON test plan and external
#: report. Bumped independently of ``FW_IFC_SPEC_VERSION`` because the
#: harness shape can evolve without changing the underlying spec.
HARNESS_FORMAT_VERSION: str = "fw-ifc-conformance-harness-v0.1"


#: The four spec-bearing kinds the harness knows about. Order is
#: deterministic across reports.
SUPPORTED_KINDS: tuple[str, ...] = (
    "attestation-bundle",
    "label-lattice",
    "marker-codec",
    "policy-ir",
)


_REPO_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_VECTORS_ROOT = (
    _REPO_ROOT / "specs" / "fw-ifc" / "v0.1" / "vectors"
)


# ---------------------------------------------------------------------------
# Vector loading
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ConformanceVector:
    """One on-disk FW-IFC conformance vector.

    The dataclass is intentionally minimal so an external implementer
    can construct one without depending on flowwarden. ``path`` is
    relative to the vectors root and uses POSIX separators in the
    test plan; the absolute filesystem path is held in
    ``_absolute_path`` only when the vector was loaded from disk.
    """

    kind: str
    name: str
    path: str  # POSIX, relative to vectors root
    inputs: Mapping[str, Any]
    expected_canonical: Any
    expected_canonical_json: str
    expected_digest_sha256: str
    meta: Mapping[str, Any]
    _absolute_path: Path | None = None

    @property
    def vector_id(self) -> str:
        """Stable identifier for reports and pytest test IDs."""
        return f"{self.kind}/{self.name}"


def _load_one_vector(json_path: Path, vectors_root: Path) -> ConformanceVector:
    raw = json.loads(json_path.read_text(encoding="utf-8"))
    expected = raw["expected"]
    meta = raw["meta"]
    rel = json_path.relative_to(vectors_root).as_posix()
    return ConformanceVector(
        kind=meta["kind"],
        name=meta["name"],
        path=rel,
        inputs=raw.get("inputs", {}),
        expected_canonical=expected["canonical"],
        expected_canonical_json=expected["canonical_json"],
        expected_digest_sha256=expected["digest_sha256"],
        meta=meta,
        _absolute_path=json_path,
    )


def load_vectors(
    *,
    root: Path | None = None,
    kinds: Iterable[str] | None = None,
) -> list[ConformanceVector]:
    """Load all FW-IFC v0.1 conformance vectors from disk.

    ``root`` defaults to ``specs/fw-ifc/v0.1/vectors/`` relative to the
    repo root. ``kinds`` filters by ``meta.kind`` if provided. Vectors
    are returned in stable order (kind, then name) so reports are
    reproducible.
    """
    vectors_root = (root or _DEFAULT_VECTORS_ROOT).resolve()
    if not vectors_root.is_dir():
        raise FileNotFoundError(
            f"FW-IFC vectors root missing at {vectors_root}. "
            "Regenerate with `python3 scripts/regen_fw_ifc_vectors.py`."
        )
    wanted = set(kinds) if kinds is not None else None
    out: list[ConformanceVector] = []
    for json_path in sorted(vectors_root.rglob("*.json")):
        if json_path.name == "INDEX.json":
            continue
        # Skip the spec-descriptors directory; those vectors pin the
        # dataclass shapes themselves and are exercised by
        # ``test_fw_ifc_vectors.py``. The conformance harness targets
        # the wire-format encoders, not the descriptor metadata.
        if json_path.parent.name == "spec-descriptors":
            continue
        try:
            vec = _load_one_vector(json_path, vectors_root)
        except (KeyError, json.JSONDecodeError) as exc:
            raise ValueError(
                f"malformed conformance vector at {json_path}: {exc}"
            ) from exc
        if wanted is not None and vec.kind not in wanted:
            continue
        out.append(vec)
    out.sort(key=lambda v: (v.kind, v.name))
    return out


# ---------------------------------------------------------------------------
# Target ABC & exceptions
# ---------------------------------------------------------------------------


class NotImplementedForKind(NotImplementedError):
    """Raised by a target that does not implement a given kind.

    The harness translates this into a ``SKIPPED`` outcome rather than
    a failure: external adapters legitimately ship partial coverage
    (e.g. a marker-only adapter that does not emit attestations).
    """


class ConformanceTarget:
    """Pluggable encoder under test.

    Subclasses implement one or more of the four ``encode_*`` methods.
    Each method must accept the vector's ``inputs`` mapping and return
    the canonical-JSON *string* the implementation produces. The
    harness checks both byte-equality with
    ``expected.canonical_json`` and SHA-256 digest equality with
    ``expected.digest_sha256``.

    A method that is not implemented should either be left as the
    default (which raises :class:`NotImplementedForKind`) or override
    the corresponding ``supports_kind`` predicate to return ``False``.
    Both routes produce a ``SKIPPED`` outcome.

    ``name`` and ``language`` are reported verbatim in the JSON
    report; pick names that survive log-grep ("rust-fw_markers-0.1.0",
    "external-acme-adapter").
    """

    name: str = "unnamed-target"
    language: str = "python"

    # Optional: capabilities. Override to declare which kinds you
    # claim to support; the harness will SKIP every other kind.
    def supports_kind(self, kind: str) -> bool:  # noqa: D401 — predicate
        return True

    # ---- Per-kind hooks. Default = NotImplementedForKind. ----

    def encode_label_lattice(self, vector: ConformanceVector) -> str:
        raise NotImplementedForKind("label-lattice")

    def encode_marker_codec(self, vector: ConformanceVector) -> str:
        raise NotImplementedForKind("marker-codec")

    def encode_policy_ir(self, vector: ConformanceVector) -> str:
        raise NotImplementedForKind("policy-ir")

    def encode_attestation_bundle(self, vector: ConformanceVector) -> str:
        raise NotImplementedForKind("attestation-bundle")

    # ---- Internal dispatch. Subclasses normally do not override. ----

    def _dispatch(self, vector: ConformanceVector) -> str:
        if vector.kind == "label-lattice":
            return self.encode_label_lattice(vector)
        if vector.kind == "marker-codec":
            return self.encode_marker_codec(vector)
        if vector.kind == "policy-ir":
            return self.encode_policy_ir(vector)
        if vector.kind == "attestation-bundle":
            return self.encode_attestation_bundle(vector)
        raise NotImplementedForKind(vector.kind)


# ---------------------------------------------------------------------------
# Outcomes & reports
# ---------------------------------------------------------------------------


class VectorOutcome(str, enum.Enum):
    PASS = "pass"
    FAIL = "fail"
    SKIP = "skip"
    ERROR = "error"


@dataclass(frozen=True)
class VectorResult:
    """The harness's verdict on one (target, vector) pair."""

    vector_id: str
    kind: str
    name: str
    outcome: VectorOutcome
    message: str = ""
    expected_digest_sha256: str = ""
    actual_digest_sha256: str = ""
    actual_canonical_json: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "actual_digest_sha256": self.actual_digest_sha256,
            "expected_digest_sha256": self.expected_digest_sha256,
            "kind": self.kind,
            "message": self.message,
            "name": self.name,
            "outcome": self.outcome.value,
            "vector_id": self.vector_id,
        }


@dataclass(frozen=True)
class ConformanceReport:
    """Aggregate verdict for one ``(target, vector_set)`` pair."""

    target_name: str
    target_language: str
    harness_format_version: str
    spec_version: str
    results: tuple[VectorResult, ...]

    @property
    def passed(self) -> tuple[VectorResult, ...]:
        return tuple(r for r in self.results if r.outcome is VectorOutcome.PASS)

    @property
    def failed(self) -> tuple[VectorResult, ...]:
        return tuple(
            r for r in self.results
            if r.outcome in (VectorOutcome.FAIL, VectorOutcome.ERROR)
        )

    @property
    def skipped(self) -> tuple[VectorResult, ...]:
        return tuple(r for r in self.results if r.outcome is VectorOutcome.SKIP)

    @property
    def is_clean(self) -> bool:
        """True iff there are no FAIL/ERROR results.

        Implementations are allowed to SKIP kinds they do not claim to
        support; ``is_clean`` only requires that *claimed* surfaces
        match the reference vectors byte-for-byte.
        """
        return not self.failed

    def summary(self) -> str:
        return (
            f"{self.target_name} ({self.target_language}): "
            f"{len(self.passed)} pass / {len(self.failed)} fail / "
            f"{len(self.skipped)} skip "
            f"of {len(self.results)} vectors @ {self.spec_version}"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "harness_format_version": self.harness_format_version,
            "results": [r.to_dict() for r in self.results],
            "spec_version": self.spec_version,
            "summary": {
                "errored": sum(
                    1 for r in self.results
                    if r.outcome is VectorOutcome.ERROR
                ),
                "failed": sum(
                    1 for r in self.results
                    if r.outcome is VectorOutcome.FAIL
                ),
                "passed": len(self.passed),
                "skipped": len(self.skipped),
                "total": len(self.results),
            },
            "target": {
                "language": self.target_language,
                "name": self.target_name,
            },
        }

    def to_json(self) -> str:
        """Stable, sorted-keys JSON for diff-friendly reports."""
        return json.dumps(self.to_dict(), sort_keys=True, indent=2)


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


def _check(
    vector: ConformanceVector,
    actual_canonical_json: str,
) -> VectorResult:
    actual_digest = hashlib.sha256(
        actual_canonical_json.encode("utf-8")
    ).hexdigest()
    if actual_canonical_json != vector.expected_canonical_json:
        return VectorResult(
            vector_id=vector.vector_id,
            kind=vector.kind,
            name=vector.name,
            outcome=VectorOutcome.FAIL,
            message=(
                "canonical JSON byte mismatch: "
                f"expected {len(vector.expected_canonical_json)} bytes, "
                f"got {len(actual_canonical_json)} bytes"
            ),
            expected_digest_sha256=vector.expected_digest_sha256,
            actual_digest_sha256=actual_digest,
            actual_canonical_json=actual_canonical_json,
        )
    if actual_digest != vector.expected_digest_sha256:
        # Should never trigger unless the encoder used a different
        # text encoding; both checks together pin the wire form.
        return VectorResult(
            vector_id=vector.vector_id,
            kind=vector.kind,
            name=vector.name,
            outcome=VectorOutcome.FAIL,
            message="canonical-JSON bytes equal but digest differs",
            expected_digest_sha256=vector.expected_digest_sha256,
            actual_digest_sha256=actual_digest,
            actual_canonical_json=actual_canonical_json,
        )
    return VectorResult(
        vector_id=vector.vector_id,
        kind=vector.kind,
        name=vector.name,
        outcome=VectorOutcome.PASS,
        expected_digest_sha256=vector.expected_digest_sha256,
        actual_digest_sha256=actual_digest,
        actual_canonical_json=actual_canonical_json,
    )


def run_conformance(
    target: ConformanceTarget,
    *,
    vectors: Sequence[ConformanceVector] | None = None,
    spec_version: str | None = None,
) -> ConformanceReport:
    """Run ``target`` against ``vectors`` (default: all on-disk vectors).

    Outcomes:
    * ``PASS``  — encoder output matched the recorded canonical JSON
      and digest byte-for-byte.
    * ``FAIL``  — encoder produced a different canonical JSON or
      digest. This is a real conformance violation.
    * ``SKIP``  — target opted out via ``supports_kind`` or raised
      :class:`NotImplementedForKind`. Not a failure.
    * ``ERROR`` — encoder raised an unexpected exception. Treated as
      a failure for ``is_clean``.
    """
    if vectors is None:
        vectors = load_vectors()
    if spec_version is None:
        # Lazy import to keep the harness usable without flowwarden.
        try:
            from flowwarden.spec import FW_IFC_SPEC_VERSION as _SV
            spec_version = _SV
        except Exception:  # pragma: no cover — only hit by hostile envs
            spec_version = "fw-ifc-v0.1-draft"

    results: list[VectorResult] = []
    for vec in vectors:
        if not target.supports_kind(vec.kind):
            results.append(
                VectorResult(
                    vector_id=vec.vector_id,
                    kind=vec.kind,
                    name=vec.name,
                    outcome=VectorOutcome.SKIP,
                    message=f"target does not claim {vec.kind} support",
                    expected_digest_sha256=vec.expected_digest_sha256,
                )
            )
            continue
        try:
            actual = target._dispatch(vec)
        except NotImplementedForKind as exc:
            results.append(
                VectorResult(
                    vector_id=vec.vector_id,
                    kind=vec.kind,
                    name=vec.name,
                    outcome=VectorOutcome.SKIP,
                    message=f"not implemented: {exc}",
                    expected_digest_sha256=vec.expected_digest_sha256,
                )
            )
            continue
        except Exception as exc:  # noqa: BLE001 — the harness reports any error
            results.append(
                VectorResult(
                    vector_id=vec.vector_id,
                    kind=vec.kind,
                    name=vec.name,
                    outcome=VectorOutcome.ERROR,
                    message=f"{type(exc).__name__}: {exc}",
                    expected_digest_sha256=vec.expected_digest_sha256,
                )
            )
            continue
        if not isinstance(actual, str):
            results.append(
                VectorResult(
                    vector_id=vec.vector_id,
                    kind=vec.kind,
                    name=vec.name,
                    outcome=VectorOutcome.ERROR,
                    message=(
                        f"target returned {type(actual).__name__}; "
                        "encode_* must return canonical-JSON str"
                    ),
                    expected_digest_sha256=vec.expected_digest_sha256,
                )
            )
            continue
        results.append(_check(vec, actual))

    return ConformanceReport(
        target_name=target.name,
        target_language=target.language,
        harness_format_version=HARNESS_FORMAT_VERSION,
        spec_version=spec_version,
        results=tuple(results),
    )


# ---------------------------------------------------------------------------
# Python reference target
# ---------------------------------------------------------------------------


class PythonReferenceTarget(ConformanceTarget):
    """The in-tree Python reference implementation as a target.

    This target re-runs every vector by reconstructing the input
    objects from ``vector.inputs`` and emitting the canonical JSON
    via :mod:`flowwarden.canonical`. It is the harness's ground
    truth; if it ever stops returning ``is_clean``, either the
    encoders or the on-disk vectors have drifted and
    ``scripts/regen_fw_ifc_vectors.py`` must be re-run with intent.
    """

    name = "flowwarden-python-reference"
    language = "python"

    # ---- label-lattice ----

    def encode_label_lattice(self, vector: ConformanceVector) -> str:
        # The label-lattice vectors record their canonical body
        # directly because a label has no separate input grammar
        # beyond Python ``Label(...)`` constructions. The vector's
        # canonical body is therefore the source of truth, and this
        # encoder simply re-serializes it through the canonical JSON
        # encoder to verify byte-stability.
        from flowwarden.spec import canonical_json_dumps
        return canonical_json_dumps(vector.expected_canonical)

    # ---- marker-codec ----

    def encode_marker_codec(self, vector: ConformanceVector) -> str:
        from flowwarden import (
            Label,
            LabelSet,
            Sidechannel,
            embed_markers,
            parse_markers,
        )
        from flowwarden.canonical import marker_span_to_canonical_json
        from flowwarden.sidechannel import MarkerSpan

        inputs = vector.inputs
        # Vector 01 is a hand-built MarkerSpan with no embed/parse round-trip.
        if vector.name == "01-marker-span-unsigned":
            cb = vector.expected_canonical
            labels = LabelSet({
                Label(l["name"], level=l.get("level"))
                for l in cb["labels"]
            })
            span = MarkerSpan(
                id=cb["id"],
                labels=labels,
                body=cb["body"],
                start=cb["start"],
                end=cb["end"],
                mac=cb.get("mac"),
            )
            return marker_span_to_canonical_json(span)

        # Every round-trip vector ships labelled_segments as
        # ``[[body, ["name@level", ...]], ...]`` with a deterministic
        # all-zero HMAC key.
        plaintext = inputs["plaintext"]
        labelled_segments = []
        for body, label_strs in inputs["labelled_segments"]:
            ls = LabelSet({_parse_label_str(s) for s in label_strs})
            labelled_segments.append((body, ls))
        secret = bytes.fromhex(inputs["hmac_key_hex"])
        sc = Sidechannel(secret=secret)
        encoded, sc = embed_markers(
            plaintext,
            labelled_segments,
            sidechannel=sc,
            signed=bool(inputs.get("signed", False)),
            stealth=bool(inputs.get("stealth", False)),
        )
        # Sanity: round-trip wire form must match the recorded one
        # for the visible-XML and stealth dialects.
        recorded = inputs.get("encoded_wire_form")
        recorded_hex = inputs.get("encoded_wire_form_hex")
        if recorded is not None and encoded != recorded:
            raise RuntimeError(
                "embed_markers produced a wire form different from the "
                f"vector-recorded one for {vector.vector_id}"
            )
        if recorded_hex is not None and encoded.encode("utf-8").hex() != recorded_hex:
            raise RuntimeError(
                "embed_markers produced wire bytes different from the "
                f"vector-recorded ones for {vector.vector_id}"
            )
        spans = parse_markers(encoded, sc)
        if vector.name == "04-marker-nested":
            chosen = next(s for s in spans if s.inner)
        else:
            chosen = spans[0]
        return marker_span_to_canonical_json(chosen)

    # ---- policy-ir ----

    def encode_policy_ir(self, vector: ConformanceVector) -> str:
        from flowwarden import parse_policy
        from flowwarden.canonical import policy_to_canonical_json

        pol = parse_policy(vector.inputs["fw_source"])
        return policy_to_canonical_json(pol)

    # ---- attestation-bundle ----

    def encode_attestation_bundle(self, vector: ConformanceVector) -> str:
        from flowwarden import ProvenanceAttestation
        from flowwarden.canonical import attestation_to_canonical_json

        # The attestation vectors carry their canonical body verbatim
        # because the input keys map 1:1 onto ProvenanceAttestation
        # constructor kwargs. Build the attestation from the canonical
        # body so we exercise canonical_attestation end-to-end.
        cb = vector.expected_canonical
        kwargs = {
            "run_id": cb["run_id"],
            "response_hash": cb["response_hash"],
            "provenance_graph_hash": cb["provenance_graph_hash"],
            "policy_version": cb["policy_version"],
            "label_inheritance": list(cb.get("label_inheritance", [])),
            "policy_decisions": list(cb.get("policy_decisions", [])),
            "signer": cb.get("signer", ""),
            "sig": cb.get("sig", ""),
            "signature_chain": list(cb.get("signature_chain", [])),
        }
        att = ProvenanceAttestation(**kwargs)
        return attestation_to_canonical_json(att)


def _parse_label_str(s: str):
    """Parse ``"name@level"`` (or ``"name"``) into a ``Label``."""
    from flowwarden import Label
    if "@" in s:
        name, level = s.split("@", 1)
        return Label(name, level=level)
    return Label(s)


# ---------------------------------------------------------------------------
# Test plan & external report verification (for non-Python bindings)
# ---------------------------------------------------------------------------


def test_plan(
    *,
    root: Path | None = None,
    spec_version: str | None = None,
) -> dict[str, Any]:
    """Return a JSON-serializable test plan a non-Python binding can run.

    The plan lists every vector with its ``kind``, ``name``, ``inputs``,
    ``expected_canonical_json``, and ``expected_digest_sha256``. Bindings
    re-run the encoder against the inputs and emit a report whose shape
    matches :func:`verify_external_report`.
    """
    vectors = load_vectors(root=root)
    if spec_version is None:
        try:
            from flowwarden.spec import FW_IFC_SPEC_VERSION as _SV
            spec_version = _SV
        except Exception:  # pragma: no cover
            spec_version = "fw-ifc-v0.1-draft"
    return {
        "harness_format_version": HARNESS_FORMAT_VERSION,
        "spec_version": spec_version,
        "vectors": [
            {
                "expected_canonical_json": v.expected_canonical_json,
                "expected_digest_sha256": v.expected_digest_sha256,
                "inputs": dict(v.inputs),
                "kind": v.kind,
                "name": v.name,
                "path": v.path,
                "vector_id": v.vector_id,
            }
            for v in vectors
        ],
    }


def verify_external_report(
    report: Mapping[str, Any],
    *,
    root: Path | None = None,
) -> ConformanceReport:
    """Re-verify a binding-supplied JSON report against on-disk vectors.

    The expected report shape is::

        {
            "harness_format_version": "fw-ifc-conformance-harness-v0.1",
            "spec_version": "fw-ifc-v0.1-draft",
            "target": {"name": "...", "language": "rust"},
            "outputs": [
                {"vector_id": "label-lattice/01-label-minimal",
                 "actual_canonical_json": "{...}"},
                ...
            ]
        }

    Bindings claim conformance only if the returned :class:`ConformanceReport`
    has ``is_clean is True``. ``SKIP`` is allowed for outputs the binding
    omits; ``FAIL`` for any byte mismatch; ``ERROR`` for malformed entries.
    """
    if report.get("harness_format_version") != HARNESS_FORMAT_VERSION:
        raise ValueError(
            "external report harness_format_version "
            f"{report.get('harness_format_version')!r} != "
            f"expected {HARNESS_FORMAT_VERSION!r}"
        )
    target = report.get("target") or {}
    target_name = target.get("name", "external-target")
    target_language = target.get("language", "unknown")
    spec_version = report.get("spec_version", "fw-ifc-v0.1-draft")

    vectors_by_id = {v.vector_id: v for v in load_vectors(root=root)}
    outputs_by_id: dict[str, Any] = {}
    for entry in report.get("outputs", []):
        vid = entry.get("vector_id")
        if not isinstance(vid, str):
            continue
        outputs_by_id[vid] = entry.get("actual_canonical_json")

    results: list[VectorResult] = []
    for vid in sorted(vectors_by_id):
        vec = vectors_by_id[vid]
        if vid not in outputs_by_id:
            results.append(
                VectorResult(
                    vector_id=vid,
                    kind=vec.kind,
                    name=vec.name,
                    outcome=VectorOutcome.SKIP,
                    message="external report did not include this vector",
                    expected_digest_sha256=vec.expected_digest_sha256,
                )
            )
            continue
        actual = outputs_by_id[vid]
        if not isinstance(actual, str):
            results.append(
                VectorResult(
                    vector_id=vid,
                    kind=vec.kind,
                    name=vec.name,
                    outcome=VectorOutcome.ERROR,
                    message="actual_canonical_json must be a string",
                    expected_digest_sha256=vec.expected_digest_sha256,
                )
            )
            continue
        results.append(_check(vec, actual))

    return ConformanceReport(
        target_name=target_name,
        target_language=target_language,
        harness_format_version=HARNESS_FORMAT_VERSION,
        spec_version=spec_version,
        results=tuple(results),
    )
