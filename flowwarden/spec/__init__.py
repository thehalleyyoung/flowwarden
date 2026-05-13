"""flowwarden.spec — FW-IFC v0.1 wire-format spec descriptors.

This module is the Python-side anchor for the FW-IFC standards-track
specification referenced in 100_STEPS.md §22.

Each ``*Spec`` dataclass is a *self-describing descriptor* of one of
the four FW-IFC wire surfaces:

* :class:`LabelLatticeSpec` — the label algebra and lattice.
* :class:`MarkerCodecSpec` — the marker sidechannel codecs (visible
  XML and zero-width stealth) plus the HMAC tamper-evidence rules.
* :class:`PolicyIRSpec` — the canonical JSON IR emitted by
  ``flowwarden.policy.parse_policy(...).to_dict()``.
* :class:`AttestationBundleSpec` — the on-the-wire shape of a
  :class:`flowwarden.ProvenanceAttestation` (including its Ed25519
  signature chain) as anchored in a transparency log.

The descriptors are deliberately *small dataclasses* rather than
JSON Schema documents: they are meant to be the canonical Python
binding to the spec, used by binding implementations
(``packages/flowwarden-js``, the Rust crates under
``flowwarden-core/``, the Go module under ``go/flowwarden`` …) to
agree on names, version strings, hash algorithms, codec parameters,
and the canonical-JSON encoding rules.

All four descriptors:

* expose ``spec_version`` (string), ``schema`` (string),
  ``schema_url`` (string), and a ``kind`` discriminator;
* serialise via :meth:`Spec.to_canonical_json` /
  :meth:`Spec.from_canonical_json`, which use
  :func:`canonical_json_dumps` (sorted keys, NFC-normalised strings,
  RFC-3339 timestamps, integer floats forbidden);
* round-trip losslessly through canonical JSON;
* are hashable into stable spec digests via :meth:`Spec.digest`.

The descriptor instances exported as module-level constants
(:data:`LABEL_LATTICE_SPEC`, :data:`MARKER_CODEC_SPEC`,
:data:`POLICY_IR_SPEC`, :data:`ATTESTATION_BUNDLE_SPEC`) are the
canonical FW-IFC v0.1 specs the rest of flowwarden conforms to.
"""
from __future__ import annotations

import hashlib
import json
import types
import unicodedata
from dataclasses import asdict, dataclass, field, fields, is_dataclass
from typing import Any, ClassVar, Iterable, Mapping

from flowwarden.errors import IncompatibleSpecVersionError


# ---------------------------------------------------------------------------
# Spec version constants
# ---------------------------------------------------------------------------

#: The FW-IFC spec version this Python build targets. Must stay in
#: lockstep with ``packages/flowwarden-js/src/version.ts`` and the
#: Rust workspace's ``flowwarden-core`` until a shared release script
#: takes over.
FW_IFC_SPEC_VERSION: str = "fw-ifc-v0.1-draft"

#: Base URL fragment for the canonical FW-IFC spec source. Spec
#: descriptors interpolate ``schema_url`` against this prefix.
FW_IFC_SPEC_BASE_URL: str = "https://flowwarden.dev/specs/fw-ifc/v0.1"

#: Ordered tuple of FW-IFC spec versions this build supports, most
#: preferred first. Adding a version here is the canonical way to
#: announce that a new spec generation is implemented locally; the
#: order is the negotiation preference order used by
#: :func:`negotiate`.
SUPPORTED_SPEC_VERSIONS: tuple[str, ...] = (FW_IFC_SPEC_VERSION,)

#: Aliases that map historical / shorthand spec-version identifiers
#: onto a canonical version string in :data:`SUPPORTED_SPEC_VERSIONS`.
#: Aliases are accepted on input (e.g. by :func:`negotiate` and the
#: ``--spec-version`` CLI flag) but never emitted on output.
SPEC_VERSION_ALIASES: dict[str, str] = {
    "v0.1": FW_IFC_SPEC_VERSION,
    "v0.1-draft": FW_IFC_SPEC_VERSION,
    "0.1": FW_IFC_SPEC_VERSION,
    "0.1-draft": FW_IFC_SPEC_VERSION,
    "fw-ifc-v0.1": FW_IFC_SPEC_VERSION,
}


# ---------------------------------------------------------------------------
# Step-14 additions — stable package-level constants
# ---------------------------------------------------------------------------

#: Stable semver string for the flowwarden Python package's public API.
#: Distinct from :data:`FW_IFC_SPEC_VERSION` (the wire-format spec tag):
#: SPEC_VERSION follows normal semver; wire versions use the fw-ifc-vN tag.
SPEC_VERSION: str = "1.0.0"

#: Immutable label-taxonomy descriptor.
#:
#: ``levels`` is the ordered confidentiality scale (lowest → highest).
#: ``default_level`` is the level assigned when a Label omits ``level=``.
#: ``builtin_names`` are the canonical label names shipped with flowwarden;
#:   custom names are permitted, but these are the ones the starter ruleset
#:   and adapters reference.
#: ``wildcard`` is the name token that matches any label in policy predicates.
#: ``attr_separator`` is the delimiter between ``key=value`` attribute pairs
#:   in the compact label string representation.
LABEL_TAXONOMY_SPEC: types.MappingProxyType = types.MappingProxyType({
    "levels": ("public", "internal", "confidential", "restricted", "secret"),
    "default_level": "internal",
    "builtin_names": (
        "pii",
        "phi",
        "pci",
        "secret",
        "credential",
        "untrusted",
        "external",
        "internal_only",
        "restricted",
        "confidential",
        "unverified_model_output",
        "third_party_plugin",
    ),
    "wildcard": "*",
    "attr_separator": ",",
})

#: Versions of each on-the-wire bundle format shipped by this release.
#: Keys are the canonical bundle-kind identifiers; values are semver strings.
#: Downstream verifiers compare the major component against their supported
#: range using the rule in :data:`BUNDLE_COMPAT_RULES`.
BUNDLE_WIRE_VERSIONS: types.MappingProxyType = types.MappingProxyType({
    "provenance_graph": "1.0.0",
    "attestation": "1.0.0",
    "static_report": "1.0.0",
    "runlog": "1.0.0",
    "replay_trace": "1.0.0",
})

#: Compatibility rule per bundle kind.  The only rule defined in v1.0 is
#: ``"major-equal"``: producer and consumer must share the same major
#: version; minor/patch increments are always backward-compatible.
BUNDLE_COMPAT_RULES: types.MappingProxyType = types.MappingProxyType({
    "provenance_graph": "major-equal",
    "attestation": "major-equal",
    "static_report": "major-equal",
    "runlog": "major-equal",
    "replay_trace": "major-equal",
})

#: Mapping from bundle-kind to the filename of its JSON Schema under
#: ``flowwarden/spec/schemas/v1/``.  Access the file at runtime via
#: :func:`get_schema_path` (works from an installed wheel) or
#: :func:`get_schema` to load the parsed object directly.
BUNDLE_SCHEMA_FILES: types.MappingProxyType = types.MappingProxyType({
    "provenance_graph": "provenance_graph.schema.json",
    "attestation": "attestation.schema.json",
    "static_report": "static_report.schema.json",
    "runlog": "runlog.schema.json",
    "replay_trace": "replay_trace.schema.json",
})

#: Path to the proto3 file mirroring all five wire formats.
PROTO_V1_FILE: str = "proto/v1/flowwarden.proto"


def get_schema_path(bundle_kind: str) -> "importlib.resources.abc.Traversable":
    """Return a :class:`~importlib.resources.abc.Traversable` for the JSON
    Schema file of *bundle_kind*.

    Works whether flowwarden is installed as a wheel or run from source.

    Raises :exc:`KeyError` if *bundle_kind* is not a recognised bundle kind.
    """
    import importlib.resources as _ir

    filename = BUNDLE_SCHEMA_FILES[bundle_kind]  # raises KeyError on unknown kind
    return _ir.files("flowwarden.spec").joinpath("schemas").joinpath("v1").joinpath(filename)


def get_schema(bundle_kind: str) -> dict:
    """Return the parsed JSON Schema dict for *bundle_kind*.

    Raises :exc:`KeyError` if *bundle_kind* is not recognised.
    """
    path = get_schema_path(bundle_kind)
    return json.loads(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Canonical JSON
# ---------------------------------------------------------------------------


def _normalize(value: Any) -> Any:
    """Apply FW-IFC canonical-JSON normalisation rules to ``value``.

    * strings are NFC-normalised;
    * tuples become lists (JSON has no tuples);
    * frozensets become lexicographically-sorted lists;
    * mappings keep their keys but sort them at dump time
      (``json.dumps(..., sort_keys=True)``);
    * ``bool`` is preserved (not coerced through ``int``);
    * floats are rejected — all numeric fields in the spec are
      integers or fixed-precision strings;
    * ``None`` is preserved;
    * dataclass instances are recursively normalised via
      :func:`dataclasses.asdict`.
    """
    if value is None or isinstance(value, (bool, int, str)):
        if isinstance(value, str):
            return unicodedata.normalize("NFC", value)
        return value
    if isinstance(value, float):
        raise TypeError(
            "FW-IFC canonical JSON forbids floats; encode fixed-precision "
            "values as integers (e.g. millis) or as strings."
        )
    if isinstance(value, (list, tuple)):
        return [_normalize(v) for v in value]
    if isinstance(value, (set, frozenset)):
        return [_normalize(v) for v in sorted(value, key=lambda x: json.dumps(_normalize(x), sort_keys=True))]
    if isinstance(value, Mapping):
        return {str(_normalize(k)): _normalize(v) for k, v in value.items()}
    if is_dataclass(value):
        return _normalize(asdict(value))
    raise TypeError(
        f"value of type {type(value).__name__!r} is not FW-IFC canonical-JSON serialisable"
    )


def canonical_json_dumps(value: Any) -> str:
    """Return the canonical JSON encoding of ``value``.

    The canonical encoding is deterministic byte-for-byte across all
    FW-IFC binding languages: sorted keys, no insignificant whitespace,
    NFC-normalised strings, ``ensure_ascii=False``.
    """
    normalised = _normalize(value)
    return json.dumps(normalised, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_json_loads(blob: str | bytes) -> Any:
    """Parse a canonical-JSON document back into Python objects.

    The parse is plain ``json.loads`` — canonicality is a property of
    the encoder, not of the parser.
    """
    if isinstance(blob, bytes):
        blob = blob.decode("utf-8")
    return json.loads(blob)


# ---------------------------------------------------------------------------
# Spec base
# ---------------------------------------------------------------------------


@dataclass
class _SpecBase:
    """Shared serialisation behaviour for the four FW-IFC spec dataclasses.

    Subclasses set ``KIND`` (a stable discriminator) and ``SCHEMA_PATH``
    (relative to :data:`FW_IFC_SPEC_BASE_URL`).
    """

    KIND: ClassVar[str] = ""
    SCHEMA_PATH: ClassVar[str] = ""

    spec_version: str = FW_IFC_SPEC_VERSION

    # ------------------------------------------------------------------
    # public surface
    # ------------------------------------------------------------------

    @property
    def kind(self) -> str:
        return self.KIND

    @property
    def schema(self) -> str:
        return f"{self.KIND}/{self.spec_version}"

    @property
    def schema_url(self) -> str:
        return f"{FW_IFC_SPEC_BASE_URL}/{self.SCHEMA_PATH}"

    def to_dict(self) -> dict[str, Any]:
        """Return the canonical dict representation (un-encoded)."""
        body = asdict(self)
        # Inject the implicit discriminator + schema URL so external
        # bindings can self-identify a spec blob without knowing the
        # Python class.
        body["kind"] = self.KIND
        body["schema"] = self.schema
        body["schema_url"] = self.schema_url
        return body

    def to_canonical_json(self) -> str:
        """Return the canonical JSON encoding."""
        return canonical_json_dumps(self.to_dict())

    @classmethod
    def from_canonical_json(cls, blob: str | bytes) -> "_SpecBase":
        body = canonical_json_loads(blob)
        return cls.from_dict(body)

    @classmethod
    def from_dict(cls, body: Mapping[str, Any]) -> "_SpecBase":
        # Drop derived keys before re-constructing — the dataclass
        # ``__init__`` does not take them.
        derived = {"kind", "schema", "schema_url"}
        kwargs = {k: v for k, v in body.items() if k not in derived}
        # Filter to declared fields so unknown keys round-trip-safely
        # raise rather than silently get dropped.
        declared = {f.name for f in fields(cls)}
        unknown = set(kwargs) - declared
        if unknown:
            raise ValueError(
                f"unknown fields in {cls.__name__} canonical JSON: {sorted(unknown)}"
            )
        return cls(**kwargs)  # type: ignore[arg-type]

    def digest(self) -> str:
        """Return the hex SHA-256 digest of the canonical JSON encoding.

        This is the value bindings include in conformance reports to
        prove they evaluated the same spec descriptor that the Python
        reference implementation did.
        """
        return hashlib.sha256(self.to_canonical_json().encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# 1. Label lattice
# ---------------------------------------------------------------------------


@dataclass
class LabelLatticeSpec(_SpecBase):
    """Wire-format descriptor for the FW-IFC label algebra.

    Mirrors the runtime structure in :mod:`flowwarden.labels` (Label,
    LabelSet, Lattice) and pins the on-the-wire surface that bindings
    in Rust / TypeScript / Go / JVM must reproduce.

    Fields:

    levels:
        Ordered list of confidentiality levels, lowest-trust first.
        Position in the list **is** the level value; renumbering is a
        spec-version change.
    default_level:
        The level assigned to a Label whose ``level`` field is omitted.
    label_attr_separator:
        The character that separates ``key=value`` attribute pairs
        when a Label is rendered to its compact string form
        (``Label.__str__``).
    label_wildcard:
        Name token that matches any Label name in
        :meth:`Label.matches`.
    join_kind:
        Name of the lattice join. ``"union"`` matches the current
        :class:`flowwarden.LabelSet` semantics (frozenset union).
    meet_kind:
        Name of the lattice meet. ``"intersection"`` matches
        :meth:`LabelSet.meet`.
    bottom:
        Canonical encoding of the lattice bottom — an empty LabelSet.
    """

    KIND: ClassVar[str] = "fw-ifc/label-lattice"
    SCHEMA_PATH: ClassVar[str] = "label-lattice.md"

    levels: list[str] = field(
        default_factory=lambda: [
            "public", "internal", "confidential", "restricted", "secret",
        ]
    )
    default_level: str = "internal"
    label_attr_separator: str = ","
    label_wildcard: str = "*"
    join_kind: str = "union"
    meet_kind: str = "intersection"
    bottom: list[Any] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.default_level not in self.levels:
            raise ValueError(
                f"default_level {self.default_level!r} not in levels {self.levels!r}"
            )
        if len(set(self.levels)) != len(self.levels):
            raise ValueError("levels must be unique")
        if self.join_kind not in {"union"}:
            raise ValueError(f"unsupported join_kind {self.join_kind!r}")
        if self.meet_kind not in {"intersection"}:
            raise ValueError(f"unsupported meet_kind {self.meet_kind!r}")


# ---------------------------------------------------------------------------
# 2. Marker codecs
# ---------------------------------------------------------------------------


@dataclass
class MarkerCodecSpec(_SpecBase):
    """Wire-format descriptor for the marker sidechannel codecs.

    Pins the byte-level grammar of:

    * the **visible XML** dialect emitted by
      :func:`flowwarden.embed_markers` (default), and
    * the **zero-width stealth** dialect emitted by
      ``embed_markers(..., stealth=True)``.

    The HMAC tamper-evidence rules (``mac="<16-hex>"`` over the
    triple ``(id, sorted_label_names, body)``) are bound by
    :attr:`hmac_algorithm`, :attr:`hmac_truncation_bytes`, and
    :attr:`hmac_message_template`.
    """

    KIND: ClassVar[str] = "fw-ifc/marker-codec"
    SCHEMA_PATH: ClassVar[str] = "marker-codecs.md"

    # visible XML dialect
    visible_open_template: str = '<fw:span id="{id}" labels="{labels}">'
    visible_close: str = "</fw:span>"
    visible_label_separator: str = ","
    visible_mac_attribute: str = 'mac="{mac}"'

    # zero-width stealth dialect
    stealth_open: str = "\u2063\u2063"
    stealth_close: str = "\u2063\u2064"
    stealth_terminator: str = "\u2063"
    stealth_digit_alphabet: str = "\u200b\u200c\u200d\u2060\u2061\u2062\u206a\u206b"
    stealth_radix: int = 8

    # tamper-evidence
    hmac_algorithm: str = "HMAC-SHA-256"
    hmac_truncation_bytes: int = 8
    hmac_message_template: str = "{id}|{sorted_label_names}|{body}"
    hmac_compare: str = "constant-time"

    # parsing rules
    nesting: str = "balanced"
    unicode_normalization: str = "NFC"
    approximate_recovery: bool = True

    def __post_init__(self) -> None:
        if len(self.stealth_digit_alphabet) != self.stealth_radix:
            raise ValueError(
                f"stealth_digit_alphabet length {len(self.stealth_digit_alphabet)} "
                f"!= stealth_radix {self.stealth_radix}"
            )
        if self.hmac_truncation_bytes <= 0 or self.hmac_truncation_bytes > 32:
            raise ValueError("hmac_truncation_bytes must be in (0, 32]")
        if self.unicode_normalization not in {"NFC", "NFD", "NFKC", "NFKD"}:
            raise ValueError(
                f"unsupported unicode_normalization {self.unicode_normalization!r}"
            )


# ---------------------------------------------------------------------------
# 3. Policy IR
# ---------------------------------------------------------------------------


@dataclass
class PolicyIRSpec(_SpecBase):
    """Wire-format descriptor for the canonical ``.fw`` policy IR.

    Mirrors the JSON shape returned by
    :meth:`flowwarden.Policy.to_dict`. The descriptor lists the rule
    kinds, decision tokens, and decision precedence that every FW-IFC
    binding's policy evaluator must agree on.
    """

    KIND: ClassVar[str] = "fw-ifc/policy-ir"
    SCHEMA_PATH: ClassVar[str] = "policy-ir.md"

    policy_dsl_version: str = "v1"
    rule_kinds: list[str] = field(
        default_factory=lambda: ["forbid", "allow", "redact", "audit", "require"]
    )
    decision_tokens: list[str] = field(
        default_factory=lambda: [
            "ALLOW", "FORBID", "REDACT", "REQUIRE_OK", "REQUIRE_FAIL",
        ]
    )
    # high-priority-first
    decision_precedence: list[str] = field(
        default_factory=lambda: [
            "FORBID", "REQUIRE_FAIL", "REDACT", "REQUIRE_OK", "ALLOW",
        ]
    )
    label_expr_ops: list[str] = field(
        default_factory=lambda: ["literal", "and", "or", "not"]
    )
    sink_predicate_keys: list[str] = field(
        default_factory=lambda: ["kind", "name"]
    )
    condition_ops: list[str] = field(
        default_factory=lambda: ["==", "!=", "in", "not_in", "matches"]
    )
    propagate_keys: list[str] = field(
        default_factory=lambda: ["label_name", "to_output"]
    )
    temporal_rule_keys: list[str] = field(
        default_factory=lambda: ["required_event", "sink", "when_preceded"]
    )
    config_keys: list[str] = field(
        default_factory=lambda: ["key", "value"]
    )
    top_level_keys: list[str] = field(
        default_factory=lambda: ["version", "rules", "config", "temporal_rules"]
    )

    def __post_init__(self) -> None:
        if set(self.decision_precedence) != set(self.decision_tokens):
            raise ValueError(
                "decision_precedence must permute decision_tokens"
            )


# ---------------------------------------------------------------------------
# 4. Attestation bundle
# ---------------------------------------------------------------------------


@dataclass
class AttestationBundleSpec(_SpecBase):
    """Wire-format descriptor for a signed provenance attestation bundle.

    Mirrors :meth:`flowwarden.ProvenanceAttestation.to_json` plus the
    transparency-log receipt fields documented in
    :mod:`flowwarden.transparency`.
    """

    KIND: ClassVar[str] = "fw-ifc/attestation-bundle"
    SCHEMA_PATH: ClassVar[str] = "attestation-bundle.md"

    bundle_schema: str = "cyclonedx-ai/1.0-flowwarden"
    body_keys: list[str] = field(
        default_factory=lambda: [
            "schema",
            "run_id",
            "response_hash",
            "provenance_graph_hash",
            "label_inheritance",
            "policy_version",
            "policy_decisions",
            "signer",
        ]
    )
    optional_keys: list[str] = field(
        default_factory=lambda: ["sig", "signature_chain"]
    )
    hash_algorithm: str = "SHA-256"
    signature_algorithms: list[str] = field(
        default_factory=lambda: ["Ed25519", "HMAC-SHA-256"]
    )
    canonical_signature_algorithm: str = "Ed25519"
    timestamp_format: str = "RFC-3339-UTC"
    integer_seconds_since_epoch: bool = True
    signature_chain_link_keys: list[str] = field(
        default_factory=lambda: ["alg", "key_id", "sig", "prev"]
    )
    receipt_keys: list[str] = field(
        default_factory=lambda: [
            "log_id",
            "leaf_index",
            "leaf_hash",
            "tree_size",
            "inclusion_proof",
            "signed_tree_head",
        ]
    )

    def __post_init__(self) -> None:
        if self.canonical_signature_algorithm not in self.signature_algorithms:
            raise ValueError(
                "canonical_signature_algorithm must appear in signature_algorithms"
            )


# ---------------------------------------------------------------------------
# Module-level canonical descriptors
# ---------------------------------------------------------------------------


LABEL_LATTICE_SPEC: LabelLatticeSpec = LabelLatticeSpec()
MARKER_CODEC_SPEC: MarkerCodecSpec = MarkerCodecSpec()
POLICY_IR_SPEC: PolicyIRSpec = PolicyIRSpec()
ATTESTATION_BUNDLE_SPEC: AttestationBundleSpec = AttestationBundleSpec()


# ---------------------------------------------------------------------------
# Spec-version negotiation (100_STEPS §29)
# ---------------------------------------------------------------------------


class SpecVersionNegotiationError(ValueError):
    """Raised when no FW-IFC spec version is mutually supported.

    Carries the local and peer version sets so a proxy / adapter can
    surface a precise error to the operator (e.g. *"my build supports
    fw-ifc-v0.1-draft, peer offered fw-ifc-v0.2-draft, fw-ifc-v0.3"*).
    """

    def __init__(
        self,
        peer_versions: tuple[str, ...],
        local_versions: tuple[str, ...],
    ) -> None:
        self.peer_versions = peer_versions
        self.local_versions = local_versions
        super().__init__(
            "no mutually supported FW-IFC spec version: "
            f"local={list(local_versions)} peer={list(peer_versions)}"
        )


@dataclass(frozen=True)
class NegotiationResult:
    """Outcome of :func:`negotiate`.

    Attributes:
        version:
            The canonical version string both sides agreed on. This
            is always a member of :data:`SUPPORTED_SPEC_VERSIONS`
            (aliases are resolved before the comparison).
        local_versions:
            The local supported set, in preference order.
        peer_versions:
            The peer-offered set, in the order it was supplied.
        intersection:
            All mutually-supported canonical versions, in *local*
            preference order. The first element equals ``version``.
        used_aliases:
            Mapping ``raw_input -> canonical`` for every peer entry
            that resolved through :data:`SPEC_VERSION_ALIASES`. Useful
            for logs.
    """

    version: str
    local_versions: tuple[str, ...]
    peer_versions: tuple[str, ...]
    intersection: tuple[str, ...]
    used_aliases: Mapping[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "local_versions": list(self.local_versions),
            "peer_versions": list(self.peer_versions),
            "intersection": list(self.intersection),
            "used_aliases": dict(self.used_aliases),
        }


def resolve_spec_version(version: str) -> str:
    """Return the canonical version string for ``version``.

    Accepts any value in :data:`SUPPORTED_SPEC_VERSIONS` or any key
    in :data:`SPEC_VERSION_ALIASES`. Raises :class:`ValueError` if
    ``version`` is not recognised by this build.
    """
    if not isinstance(version, str):
        raise TypeError(
            f"spec version must be str, got {type(version).__name__}"
        )
    if version in SUPPORTED_SPEC_VERSIONS:
        return version
    if version in SPEC_VERSION_ALIASES:
        return SPEC_VERSION_ALIASES[version]
    raise ValueError(
        f"unsupported FW-IFC spec version {version!r}; this build "
        f"supports {list(SUPPORTED_SPEC_VERSIONS)} (aliases: "
        f"{sorted(SPEC_VERSION_ALIASES)})"
    )


def negotiate(
    peer_versions: "Iterable[str]",
    *,
    local_versions: "Iterable[str] | None" = None,
) -> NegotiationResult:
    """Negotiate a mutually supported FW-IFC spec version.

    Used by the proxy and framework adapters when establishing a
    session: the peer advertises the spec versions it can speak, and
    this function returns the highest-preference local version that
    appears in the peer set. Aliases (see
    :data:`SPEC_VERSION_ALIASES`) are resolved to canonical version
    strings before the intersection is computed, so callers may pass
    short forms like ``"v0.1"``.

    Args:
        peer_versions: iterable of version strings the peer supports.
            Empty / falsy iterables are an error.
        local_versions: override the local supported set. Defaults to
            :data:`SUPPORTED_SPEC_VERSIONS`. Mostly useful for tests
            and conformance harnesses that want to simulate an older
            or newer build.

    Returns:
        A :class:`NegotiationResult` whose ``version`` field is the
        chosen canonical version string.

    Raises:
        SpecVersionNegotiationError: if no version is mutually
            supported.
        ValueError: if ``peer_versions`` is empty or any local
            version is not a recognised canonical version.
    """
    local_tuple: tuple[str, ...] = (
        tuple(local_versions) if local_versions is not None else SUPPORTED_SPEC_VERSIONS
    )
    if not local_tuple:
        raise ValueError("local_versions must not be empty")
    # Validate local entries are canonical (no aliases on the local side).
    for v in local_tuple:
        if v not in SUPPORTED_SPEC_VERSIONS and v not in SPEC_VERSION_ALIASES.values():
            raise ValueError(
                f"local_versions entry {v!r} is not a known canonical "
                f"FW-IFC spec version"
            )

    peer_raw: tuple[str, ...] = tuple(peer_versions)
    if not peer_raw:
        raise ValueError("peer_versions must not be empty")

    used_aliases: dict[str, str] = {}
    peer_canonical: list[str] = []
    seen: set[str] = set()
    for raw in peer_raw:
        if not isinstance(raw, str):
            raise TypeError(
                f"peer_versions entries must be str, got {type(raw).__name__}"
            )
        if raw in SUPPORTED_SPEC_VERSIONS or raw in SPEC_VERSION_ALIASES.values():
            canonical = raw if raw in SUPPORTED_SPEC_VERSIONS else raw
            # Raw was already a canonical string; no alias used.
        elif raw in SPEC_VERSION_ALIASES:
            canonical = SPEC_VERSION_ALIASES[raw]
            used_aliases[raw] = canonical
        else:
            # Peer offered a version we do not recognise at all; skip
            # silently — that is the whole point of negotiation.
            continue
        if canonical not in seen:
            peer_canonical.append(canonical)
            seen.add(canonical)

    intersection = tuple(v for v in local_tuple if v in seen)
    if not intersection:
        raise SpecVersionNegotiationError(
            peer_versions=peer_raw, local_versions=local_tuple
        )
    return NegotiationResult(
        version=intersection[0],
        local_versions=local_tuple,
        peer_versions=peer_raw,
        intersection=intersection,
        used_aliases=used_aliases,
    )


def all_specs() -> dict[str, _SpecBase]:
    """Return the four canonical FW-IFC v0.1 spec descriptors keyed by ``KIND``."""
    return {
        LABEL_LATTICE_SPEC.kind: LABEL_LATTICE_SPEC,
        MARKER_CODEC_SPEC.kind: MARKER_CODEC_SPEC,
        POLICY_IR_SPEC.kind: POLICY_IR_SPEC,
        ATTESTATION_BUNDLE_SPEC.kind: ATTESTATION_BUNDLE_SPEC,
    }


def list_schema_versions() -> list[dict[str, str]]:
    """Return all registered bundle types and their version strings.

    Returns a list of dicts, each with keys:
    - ``kind``: the bundle-kind discriminator string
    - ``schema``: the schema identifier string
    - ``spec_version``: the FW-IFC spec version string
    - ``schema_url``: the URL of the JSON Schema document

    Example::

        >>> from flowwarden.spec import list_schema_versions
        >>> for entry in list_schema_versions():
        ...     print(entry['kind'], entry['spec_version'])
        label_lattice fw-ifc/v0.1.0
        ...

    CLI: ``flowwarden spec list``
    """
    rows: list[dict[str, str]] = []
    for kind, spec in sorted(all_specs().items()):
        rows.append({
            "kind": kind,
            "schema": getattr(spec, "schema", ""),
            "spec_version": getattr(spec, "spec_version", ""),
            "schema_url": getattr(spec, "schema_url", ""),
        })
    return rows


def check_bundle_version(bundle_kind: str, found_version: str) -> None:
    """Verify that *found_version* is compatible with the locally supported
    version for *bundle_kind*.

    Uses the rule from :data:`BUNDLE_COMPAT_RULES` and the locally supported
    version from :data:`BUNDLE_WIRE_VERSIONS` to decide compatibility.

    Currently the only defined rule is ``"major-equal"``: the major component
    of *found_version* must equal the major component of the supported version.

    Args:
        bundle_kind:   One of the keys in :data:`BUNDLE_WIRE_VERSIONS`
                       (e.g. ``"provenance_graph"``).
        found_version: The semver string emitted by the producer
                       (e.g. the version embedded in an incoming bundle file).

    Raises:
        KeyError: if *bundle_kind* is not a recognised bundle kind.
        IncompatibleSpecVersionError: if *found_version* is not compatible
            with the locally supported version under the bundle's compat rule.
    """
    supported = BUNDLE_WIRE_VERSIONS[bundle_kind]   # KeyError on unknown kind
    rule = BUNDLE_COMPAT_RULES[bundle_kind]

    if rule == "major-equal":
        try:
            found_major = int(found_version.split(".")[0])
            supported_major = int(supported.split(".")[0])
        except (ValueError, IndexError) as exc:
            raise IncompatibleSpecVersionError(
                bundle=bundle_kind,
                found=found_version,
                supported=supported,
                rule=rule,
            ) from exc
        if found_major != supported_major:
            raise IncompatibleSpecVersionError(
                bundle=bundle_kind,
                found=found_version,
                supported=supported,
                rule=rule,
            )
    else:
        raise ValueError(f"unknown compat rule {rule!r} for bundle {bundle_kind!r}")


# ---------------------------------------------------------------------------
# Step-155 addition — validate_bundle convenience function
# ---------------------------------------------------------------------------


class BundleValidationError(Exception):
    """Raised by :func:`validate_bundle` when *data* is not valid.

    Attributes
    ----------
    bundle_type:
        The bundle kind that failed validation (e.g. ``"provenance_graph"``).
    errors:
        List of human-readable error strings from the schema validator.
    """

    def __init__(self, bundle_type: str, errors: list[str]) -> None:
        bullet_list = "\n".join(f"  - {e}" for e in errors)
        super().__init__(
            f"Bundle {bundle_type!r} failed validation with "
            f"{len(errors)} error(s):\n{bullet_list}"
        )
        self.bundle_type = bundle_type
        self.errors = errors


def validate_bundle(
    bundle_type: str,
    data: Any,
    *,
    raise_on_error: bool = True,
) -> list[str]:
    """Validate *data* against the JSON Schema for *bundle_type*.

    This is the single-call entry point for wire-format validation.
    All five wire-format bundle types are supported:

    * ``"provenance_graph"``
    * ``"attestation"``
    * ``"static_report"``
    * ``"runlog"``
    * ``"replay_trace"``

    Parameters
    ----------
    bundle_type:
        One of the keys in :data:`BUNDLE_SCHEMA_FILES`.
    data:
        The Python dict (already parsed from JSON) to validate.
    raise_on_error:
        If ``True`` (default) raise :exc:`BundleValidationError` when
        the data does not conform to the schema.  If ``False``, return
        the list of errors without raising.

    Returns
    -------
    list[str]
        Empty list on success.  On failure, a list of human-readable
        error strings — or, if *raise_on_error* is ``True``, a
        :exc:`BundleValidationError` is raised instead.

    Raises
    ------
    KeyError
        If *bundle_type* is not a recognised bundle kind.
    BundleValidationError
        If *raise_on_error* is ``True`` and *data* fails validation.
    """
    from flowwarden.spec.validator import try_jsonschema

    if bundle_type not in BUNDLE_SCHEMA_FILES:
        raise KeyError(
            f"Unknown bundle type {bundle_type!r}. "
            f"Choose from: {', '.join(sorted(BUNDLE_SCHEMA_FILES))}"
        )

    schema = get_schema(bundle_type)

    # Special-case: runlog schemas describe individual *events*, not the
    # wrapper object.  If the caller passes {"events": [...]}, validate
    # each event individually.
    if bundle_type == "runlog" and isinstance(data, dict) and "events" in data:
        events = data["events"]
        if not isinstance(events, list):
            errs = ["'events' field must be an array"]
        else:
            errs = []
            for i, event in enumerate(events):
                event_errs = try_jsonschema(event, schema)
                errs.extend(f"events[{i}]: {e}" for e in event_errs)
    else:
        errs = try_jsonschema(data, schema)

    if errs and raise_on_error:
        raise BundleValidationError(bundle_type, errs)
    return errs


__all__ = [
    "FW_IFC_SPEC_VERSION",
    "FW_IFC_SPEC_BASE_URL",
    "SUPPORTED_SPEC_VERSIONS",
    "SPEC_VERSION_ALIASES",
    # Step-14 additions
    "SPEC_VERSION",
    "LABEL_TAXONOMY_SPEC",
    "BUNDLE_WIRE_VERSIONS",
    "BUNDLE_COMPAT_RULES",
    # ----
    "canonical_json_dumps",
    "canonical_json_loads",
    "LabelLatticeSpec",
    "MarkerCodecSpec",
    "PolicyIRSpec",
    "AttestationBundleSpec",
    "LABEL_LATTICE_SPEC",
    "MARKER_CODEC_SPEC",
    "POLICY_IR_SPEC",
    "ATTESTATION_BUNDLE_SPEC",
    "all_specs",
    "list_schema_versions",
    "NegotiationResult",
    "SpecVersionNegotiationError",
    "negotiate",
    "resolve_spec_version",
    # Step-17 addition
    "IncompatibleSpecVersionError",
    "check_bundle_version",
    # Step-155 addition
    "BundleValidationError",
    "validate_bundle",
    "BUNDLE_SCHEMA_FILES",
    "get_schema",
    "get_schema_path",
]
