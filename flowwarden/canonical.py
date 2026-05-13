"""flowwarden.canonical — canonical-JSON encoders for runtime objects.

100_STEPS §23: pin the on-the-wire byte form for the runtime types
that the spec descriptors in :mod:`flowwarden.spec` describe.

The :mod:`flowwarden.spec` module ships ``canonical_json_dumps`` (sorted
keys, NFC-normalised strings, ``ensure_ascii=False``, no insignificant
whitespace, ``float`` rejected) and *describes* each FW-IFC wire surface
via a ``*Spec`` dataclass. This module provides the bridge between
those rules and the actual runtime objects an application holds:

* :class:`flowwarden.Label`               → :func:`canonical_label`
* :class:`flowwarden.LabelSet`            → :func:`canonical_label_set`
* :class:`flowwarden.MarkerSpan`          → :func:`canonical_marker_span`
* :class:`flowwarden.Policy` (IR)         → :func:`canonical_policy`
* :class:`flowwarden.ProvenanceAttestation` →
  :func:`canonical_attestation`

Each ``canonical_*`` function returns a JSON-ready ``dict`` / ``list``
with all FW-IFC normalisation already applied:

* keys are stable, sorted lexicographically by the encoder;
* strings are NFC-normalised;
* ``frozenset`` / ``set`` payloads are emitted as lexicographically
  sorted lists;
* ``LabelSet`` payloads are sorted by their canonical Label encoding;
* timestamps are pinned to **integer seconds since the Unix epoch**
  (FW-IFC ``integer_seconds_since_epoch=True``); a parallel
  ``*_rfc3339`` field is emitted for human auditors when a datetime
  is supplied;
* floating-point fields with semantic meaning are pinned to integer
  parts-per-million via :func:`float_to_ppm` so the encoded form is
  byte-stable across language bindings.

Every ``canonical_*`` helper has a sibling ``*_to_json`` that returns
the canonical JSON **string**, and a ``*_digest`` that returns the
hex SHA-256 of those bytes.

These encoders are the source of truth for the golden conformance
vectors that live under ``specs/fw-ifc/v0.1/vectors/`` (100_STEPS §24).
"""
from __future__ import annotations

import datetime as _dt
import hashlib
from typing import Any

from .spec import (
    FW_IFC_SPEC_VERSION,
    canonical_json_dumps,
    canonical_json_loads,
)
from .coverage import LabelCoverage, compute_label_coverage


# ---------------------------------------------------------------------------
# Numeric / timestamp pinning
# ---------------------------------------------------------------------------

#: Pin float-valued fields (e.g. marker confidence) to parts-per-million
#: integers so the wire form is byte-stable across language bindings.
PPM_SCALE: int = 1_000_000


def float_to_ppm(value: float) -> int:
    """Round ``value`` ∈ [0, 1] to a parts-per-million integer.

    Values outside [0, 1] are clamped — the only consumers in the spec
    surface today are similarity / confidence scores.
    """
    if value != value:  # NaN
        raise ValueError("cannot encode NaN as canonical ppm value")
    if value <= 0.0:
        return 0
    if value >= 1.0:
        return PPM_SCALE
    # round-half-to-even for determinism across implementations
    return int(round(value * PPM_SCALE))


def ppm_to_float(ppm: int) -> float:
    """Inverse of :func:`float_to_ppm`."""
    return ppm / PPM_SCALE


def canonical_epoch_seconds(value: _dt.datetime | int | float | None) -> int | None:
    """Encode a timestamp as integer seconds since the Unix epoch (UTC).

    * ``None`` round-trips as ``None``.
    * ``datetime`` is coerced to UTC; naive datetimes are assumed UTC.
    * ``int`` is returned as-is.
    * ``float`` is truncated toward zero (sub-second precision is
      explicitly *not* part of the wire format).
    """
    if value is None:
        return None
    if isinstance(value, bool):  # bool is an int subclass; refuse it
        raise TypeError("bool is not a valid timestamp")
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, _dt.datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=_dt.timezone.utc)
        else:
            value = value.astimezone(_dt.timezone.utc)
        return int(value.timestamp())
    raise TypeError(f"unsupported timestamp type {type(value).__name__!r}")


def canonical_rfc3339(value: _dt.datetime | int | float | None) -> str | None:
    """Encode a timestamp as the FW-IFC RFC-3339 UTC string ``YYYY-MM-DDTHH:MM:SSZ``."""
    secs = canonical_epoch_seconds(value)
    if secs is None:
        return None
    dt = _dt.datetime.fromtimestamp(secs, tz=_dt.timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Label / LabelSet
# ---------------------------------------------------------------------------


def canonical_label(label) -> dict[str, Any]:  # noqa: ANN001 — circular import avoidance
    """Return the canonical JSON-ready dict for a :class:`Label`.

    Shape::

        {"name": str, "level": str, "role": str|None, "attrs": [[k, v], ...]}

    ``attrs`` are emitted as a list of ``[k, v]`` pairs sorted by key
    so the on-wire byte form is independent of insertion order.
    """
    from .labels import Label
    if not isinstance(label, Label):
        raise TypeError(f"expected Label, got {type(label).__name__}")
    attrs_sorted = sorted(label.attrs, key=lambda kv: kv[0])
    return {
        "name": label.name,
        "level": label.level,
        "role": label.role,
        "attrs": [[k, v] for k, v in attrs_sorted],
    }


def canonical_label_set(label_set) -> list[dict[str, Any]]:  # noqa: ANN001
    """Return the canonical JSON-ready list for a :class:`LabelSet`.

    Labels are sorted by their canonical-JSON encoding so equal sets
    encode identically regardless of frozenset iteration order.
    """
    from .labels import LabelSet
    if not isinstance(label_set, (LabelSet, frozenset, set)):
        raise TypeError(
            f"expected LabelSet/frozenset/set, got {type(label_set).__name__}"
        )
    encoded = [canonical_label(lbl) for lbl in label_set]
    encoded.sort(key=lambda d: canonical_json_dumps(d))
    return encoded


def label_to_canonical_json(label) -> str:  # noqa: ANN001
    return canonical_json_dumps(canonical_label(label))


def label_set_to_canonical_json(label_set) -> str:  # noqa: ANN001
    return canonical_json_dumps(canonical_label_set(label_set))


def label_digest(label) -> str:  # noqa: ANN001
    return hashlib.sha256(label_to_canonical_json(label).encode("utf-8")).hexdigest()


def label_set_digest(label_set) -> str:  # noqa: ANN001
    return hashlib.sha256(label_set_to_canonical_json(label_set).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# MarkerSpan
# ---------------------------------------------------------------------------


def canonical_marker_span(span, *, include_inner: bool = True) -> dict[str, Any]:  # noqa: ANN001
    """Return the canonical JSON-ready dict for a :class:`MarkerSpan`.

    Float ``confidence`` is pinned to ``confidence_ppm`` (integer) per
    :func:`float_to_ppm`. Negative ``start`` / ``end`` (the runtime's
    "unknown offset" sentinel) are encoded as ``null`` so the wire
    form does not encode an implementation detail.

    ``include_inner=True`` (the default) recursively encodes nested
    spans; pass ``False`` to emit a flat record (e.g. when the inner
    spans are encoded separately by an outer container).
    """
    from .sidechannel import MarkerSpan
    if not isinstance(span, MarkerSpan):
        raise TypeError(f"expected MarkerSpan, got {type(span).__name__}")
    out: dict[str, Any] = {
        "id": span.id,
        "labels": canonical_label_set(span.labels),
        "body": span.body,
        "start": span.start if span.start >= 0 else None,
        "end": span.end if span.end >= 0 else None,
        "mac": span.mac,
        "confidence_ppm": float_to_ppm(span.confidence),
    }
    if include_inner:
        out["inner"] = [canonical_marker_span(c, include_inner=True) for c in span.inner]
    return out


def marker_span_to_canonical_json(span) -> str:  # noqa: ANN001
    return canonical_json_dumps(canonical_marker_span(span))


def marker_span_digest(span) -> str:  # noqa: ANN001
    return hashlib.sha256(marker_span_to_canonical_json(span).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Policy IR
# ---------------------------------------------------------------------------


def canonical_policy(policy) -> dict[str, Any]:  # noqa: ANN001
    """Return the canonical JSON-ready dict for a :class:`Policy`.

    Wraps :meth:`Policy.to_dict` and stamps the FW-IFC
    ``spec_version`` so cross-binding evaluators can refuse mismatched
    IR versions early. Rules are emitted in source order — the policy
    DSL is order-sensitive (rule precedence inherits from listing
    order for ties), so reordering would silently change semantics.
    """
    from .policy import Policy
    if not isinstance(policy, Policy):
        raise TypeError(f"expected Policy, got {type(policy).__name__}")
    body = policy.to_dict()
    body["spec_version"] = FW_IFC_SPEC_VERSION
    body["spec_kind"] = "fw-ifc/policy-ir"
    return body


def policy_to_canonical_json(policy) -> str:  # noqa: ANN001
    return canonical_json_dumps(canonical_policy(policy))


def policy_digest(policy) -> str:  # noqa: ANN001
    """Stable hex SHA-256 of the canonical Policy IR.

    Suitable for pinning a policy version in an attestation's
    ``policy_version`` field.
    """
    return hashlib.sha256(policy_to_canonical_json(policy).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Attestation bundle
# ---------------------------------------------------------------------------


def canonical_attestation(att) -> dict[str, Any]:  # noqa: ANN001
    """Return the canonical JSON-ready dict for a :class:`ProvenanceAttestation`.

    Mirrors :meth:`ProvenanceAttestation.to_json` but applies the
    FW-IFC normalisation rules end-to-end: NFC-normalised strings,
    sorted keys, sub-objects (``label_inheritance``, ``policy_decisions``,
    ``signature_chain``) recursively normalised. Empty ``signature_chain``
    is emitted as an empty list rather than omitted, so the wire shape
    is deterministic regardless of whether any Ed25519 link was added.

    Floats are *forbidden* by ``canonical_json_dumps`` — callers who
    feed floats into ``label_inheritance`` or ``policy_decisions`` must
    convert them to integers (or ppm via :func:`float_to_ppm`) first.
    """
    from .provenance.attestation import ProvenanceAttestation
    if not isinstance(att, ProvenanceAttestation):
        raise TypeError(
            f"expected ProvenanceAttestation, got {type(att).__name__}"
        )
    body = {
        "schema": att.schema,
        "run_id": att.run_id,
        "response_hash": att.response_hash,
        "provenance_graph_hash": att.provenance_graph_hash,
        "label_inheritance": list(att.label_inheritance),
        "policy_version": att.policy_version,
        "policy_decisions": list(att.policy_decisions),
        "signer": att.signer,
        "sig": att.sig,
        "signature_chain": list(att.signature_chain),
        "spec_version": FW_IFC_SPEC_VERSION,
        "spec_kind": "fw-ifc/attestation-bundle",
    }
    label_coverage = getattr(att, "label_coverage", None)
    if label_coverage:
        body["label_coverage"] = dict(label_coverage)
    return body


def attestation_to_canonical_json(att) -> str:  # noqa: ANN001
    return canonical_json_dumps(canonical_attestation(att))


def attestation_canonical_digest(att) -> str:  # noqa: ANN001
    """Stable hex SHA-256 of the canonical attestation bundle.

    Distinct from :func:`flowwarden.attestation_digest`, which hashes
    only the signed *body* — this digest covers the full bundle
    including the signature chain, suitable for keying a transparency
    log entry against the wire form bindings will exchange.
    """
    return hashlib.sha256(attestation_to_canonical_json(att).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Generic dispatch
# ---------------------------------------------------------------------------


def to_canonical_dict(obj: Any) -> Any:
    """Dispatch to the appropriate ``canonical_*`` encoder for ``obj``.

    Convenience for callers that don't know the runtime type ahead of
    time (e.g. CLI ``flowwarden static --canonical``). Returns the
    JSON-ready value, **not** the canonical JSON string — wrap with
    :func:`flowwarden.spec.canonical_json_dumps` if you need bytes.
    """
    from .labels import Label, LabelSet
    from .sidechannel import MarkerSpan
    from .policy import Policy
    from .provenance.attestation import ProvenanceAttestation

    if isinstance(obj, Label):
        return canonical_label(obj)
    if isinstance(obj, (LabelSet, frozenset, set)):
        return canonical_label_set(obj)
    if isinstance(obj, MarkerSpan):
        return canonical_marker_span(obj)
    if isinstance(obj, Policy):
        return canonical_policy(obj)
    if isinstance(obj, ProvenanceAttestation):
        return canonical_attestation(obj)
    raise TypeError(
        f"no FW-IFC canonical encoder for type {type(obj).__name__!r}"
    )


def to_canonical_json(obj: Any) -> str:
    """Dispatching wrapper that returns canonical JSON bytes."""
    return canonical_json_dumps(to_canonical_dict(obj))


__all__ = [
    "PPM_SCALE",
    "float_to_ppm",
    "ppm_to_float",
    "canonical_epoch_seconds",
    "canonical_rfc3339",
    # Label / LabelSet
    "canonical_label",
    "canonical_label_set",
    "label_to_canonical_json",
    "label_set_to_canonical_json",
    "label_digest",
    "label_set_digest",
    # MarkerSpan
    "canonical_marker_span",
    "marker_span_to_canonical_json",
    "marker_span_digest",
    # Policy IR
    "canonical_policy",
    "policy_to_canonical_json",
    "policy_digest",
    # Attestation bundle
    "canonical_attestation",
    "attestation_to_canonical_json",
    "attestation_canonical_digest",
    # Generic dispatch
    "to_canonical_dict",
    "to_canonical_json",
    # Re-export so callers have a one-stop import
    "canonical_json_dumps",
    "canonical_json_loads",
    "FW_IFC_SPEC_VERSION",
    # Coverage metric
    "LabelCoverage",
    "compute_label_coverage",
]
