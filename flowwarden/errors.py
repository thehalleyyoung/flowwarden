"""Public exception hierarchy for flowwarden.

These classes are part of the stable public surface (``STABLE_API``).
Existing internal exceptions remain for backwards compatibility:
``PolicySyntaxError`` (in :mod:`flowwarden.policy`) is a subclass of
:class:`PolicyParseError` exported here, and code that catches
``SyntaxError`` against the old API continues to work because
``PolicyParseError`` is itself a ``SyntaxError`` subclass.

Every concrete exception class exposes three class-level attributes that
form the machine-readable contract (see ``docs/errors.md``):

* ``error_code``       – a stable, never-renamed ``"FW-Xnn"`` string.
* ``message_template`` – an ``str.format``-compatible template whose
  ``{placeholders}`` match common instance attributes.
* ``remediation``      – a short human-readable action the caller can take.

Hierarchy::

    FlowwardenError                       (root)
    ├── PolicyError
    │   ├── PolicyParseError    (also: SyntaxError)
    │   └── PolicyDeniedError
    ├── LabelError
    │   └── InvalidLabelName
    ├── MarkerVerificationError
    ├── AttestationVerificationError
    ├── ConformanceMismatchError
    └── IncompatibleSpecVersionError
"""
from __future__ import annotations

from typing import Any


class FlowwardenError(Exception):
    """Root of the flowwarden public exception hierarchy.

    Every concrete subclass must declare :attr:`error_code`,
    :attr:`message_template`, and :attr:`remediation` at the class level.
    """

    error_code: str = "FW-000"
    message_template: str = "An unexpected flowwarden error occurred: {message}"
    remediation: str = (
        "Check the inner exception and the flowwarden documentation at "
        "https://github.com/your-org/flowwarden/blob/main/docs/errors.md"
    )

    def as_dict(self) -> dict[str, Any]:
        """Serialize this error to a plain dict suitable for JSON serialization."""
        return {
            "error_code": self.error_code,
            "type": type(self).__name__,
            "message": str(self),
            "remediation": self.remediation,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "FlowwardenError":
        """Reconstruct a :class:`FlowwardenError` (or best-matching subclass) from a dict.

        The dict must have been produced by :meth:`as_dict`.  If a matching
        subclass can be found by the ``"type"`` key it is used; otherwise the
        base :class:`FlowwardenError` is returned with the message intact.
        """
        import flowwarden.errors as _mod, inspect as _inspect

        error_code = d.get("error_code", "")
        message = d.get("message", "")
        type_name = d.get("type", "")

        # Try to locate the concrete subclass by name.
        target_cls = None
        for _name, _obj in _inspect.getmembers(_mod, _inspect.isclass):
            if issubclass(_obj, cls) and _name == type_name:
                target_cls = _obj
                break

        if target_cls is None:
            target_cls = cls

        # Try a best-effort instantiation; fall back to bare construction.
        try:
            instance = target_cls.__new__(target_cls)
            Exception.__init__(instance, message)
        except Exception:
            instance = FlowwardenError(message)

        # Restore class-level attributes if they were serialised.
        if error_code:
            instance.error_code = error_code
        return instance


class LabelError(FlowwardenError):
    """Base class for all label-related errors.

    Stable error code prefix: ``FW-L``.
    """

    error_code: str = "FW-L00"
    message_template: str = "A label error occurred: {message}"
    remediation: str = "Inspect the label name and attribute values."


class InvalidLabelName(LabelError):
    """Raised when a label name is empty, whitespace-only, or otherwise invalid.

    Stable error code: ``FW-L01``.

    Attributes:
        name:             The offending name string (before stripping).
        error_code:       ``"FW-L01"``
        message_template: ``"Label name {name!r} is invalid."``
        remediation:      Actionable hint to provide a valid identifier.
    """

    error_code: str = "FW-L01"
    message_template: str = "Label name {name!r} is invalid."
    remediation: str = (
        "Provide a non-empty, non-whitespace identifier that matches "
        "the pattern ``[A-Za-z][A-Za-z0-9_-]*``."
    )
    # Legacy alias kept for code that reads `.code` directly.
    code: str = "INVALID_LABEL_NAME"

    def __init__(self, name: str, message: str | None = None) -> None:
        self.name = name
        if message is None:
            if not name:
                message = (
                    "Label name must not be empty. "
                    "Provide a non-empty, non-whitespace identifier."
                )
            else:
                message = (
                    f"Label name {name!r} is invalid: must be a non-empty, "
                    f"non-whitespace string. "
                    f"(error code: {self.error_code}; code: {self.code})"
                )
        super().__init__(message)


class PolicyError(FlowwardenError):
    """Base class for all policy-related errors.

    Stable error code prefix: ``FW-P``.
    """

    error_code: str = "FW-P00"
    message_template: str = "A policy error occurred: {message}"
    remediation: str = "Review the policy definition and consult docs/policy-dsl.md."


class PolicyParseError(PolicyError, SyntaxError):
    """Raised when ``.fw`` source cannot be parsed.

    Inherits from :class:`SyntaxError` for backwards compatibility with
    callers that previously caught ``SyntaxError`` from
    :func:`flowwarden.policy.parse_policy`.

    Stable error code: ``FW-P01``.

    Attributes:
        source_id:        The source identifier (e.g. ``"<inline>"`` or file path).
        line:             1-based line number where the error occurred.
        col:              1-based column number where the error occurred.
        source_line:      The source text of the offending line (for caret rendering).
        error_code:       ``"FW-P01"``
        message_template: ``"Policy parse error at {source_id}:{line}:{col}: {message}"``
        remediation:      Hint pointing at the syntax error location.
    """

    error_code: str = "FW-P01"
    message_template: str = (
        "Policy parse error at {source_id}:{line}:{col}: {message}"
    )
    remediation: str = (
        "Fix the syntax error at the indicated position in the .fw file. "
        "Run ``flowwarden policy lint`` for a detailed explanation."
    )

    def __init__(
        self,
        message: str,
        *,
        source_id: str | None = None,
        line: int | None = None,
        col: int | None = None,
        source_line: str | None = None,
    ) -> None:
        self.source_id = source_id
        self.line = line
        self.col = col
        self.source_line = source_line
        super().__init__(message)


class PolicyDeniedError(PolicyError):
    """Raised when an operation is forbidden by the active policy.

    Carries machine-readable context useful for sink-side enforcement
    and adapter integration.

    Stable error code: ``FW-P02``.

    Attributes:
        rule:             The :class:`flowwarden.policy.Rule` that fired.
        labels:           The :class:`~flowwarden.labels.LabelSet` on the flow.
        sink_kind:        The sink category (``"tool"``, ``"llm"``, ``"output"``…).
        sink_name:        The human-readable sink identifier.
        error_code:       ``"FW-P02"``
        message_template: ``"Policy denied: {message} (rule={rule})"``
        remediation:      How to adjust the policy or label annotations.
    """

    error_code: str = "FW-P02"
    message_template: str = "Policy denied: {message} (rule={rule})"
    remediation: str = (
        "Adjust the policy rule to permit this flow, or add/remove label "
        "annotations on the affected data source or sink."
    )

    def __init__(
        self,
        message: str,
        *,
        rule: Any | None = None,
        labels: Any | None = None,
        sink_kind: str | None = None,
        sink_name: str | None = None,
    ) -> None:
        super().__init__(message)
        self.rule = rule
        self.labels = labels
        self.sink_kind = sink_kind
        self.sink_name = sink_name


class MarkerVerificationError(FlowwardenError):
    """Raised when marker integrity / MAC verification fails.

    Distinguishes "no key configured" from "MAC mismatch" via the
    :attr:`reason` attribute (``"missing_key"``, ``"bad_mac"``,
    ``"malformed"``, ``"unknown_key_id"``).

    Stable error code: ``FW-M01``.

    Attributes:
        reason:           One of ``"missing_key"``, ``"bad_mac"``,
                          ``"malformed"``, ``"unknown_key_id"``.
        error_code:       ``"FW-M01"``
        message_template: ``"Marker verification failed ({reason}): {message}"``
        remediation:      Reason-specific remediation hint.
    """

    error_code: str = "FW-M01"
    message_template: str = "Marker verification failed ({reason}): {message}"
    remediation: str = (
        "For 'missing_key': configure a signing key via "
        "``flowwarden.runtime.install(marker_key=…)``. "
        "For 'bad_mac': ensure the signing key matches the producer's key. "
        "For 'malformed': verify the <fw:span> tag is well-formed. "
        "For 'unknown_key_id': add the key to the active key registry."
    )

    def __init__(self, message: str, *, reason: str = "bad_mac") -> None:
        super().__init__(message)
        self.reason = reason


class AttestationVerificationError(FlowwardenError):
    """Raised when an attestation bundle fails signature, log-inclusion,
    or canonicalisation verification.

    Stable error code: ``FW-A01``.

    Attributes:
        reason:           Optional machine-readable failure reason.
        error_code:       ``"FW-A01"``
        message_template: ``"Attestation verification failed ({reason}): {message}"``
        remediation:      How to diagnose and resolve the failure.
    """

    error_code: str = "FW-A01"
    message_template: str = "Attestation verification failed ({reason}): {message}"
    remediation: str = (
        "Ensure the attestation was produced by a trusted flowwarden instance, "
        "signed with a key in the active key registry, and has not been tampered "
        "with. Re-run ``flowwarden verify --verbose`` for a detailed failure trace."
    )

    def __init__(self, message: str, *, reason: str | None = None) -> None:
        super().__init__(message)
        self.reason = reason


class ConformanceMismatchError(FlowwardenError):
    """Raised when an FW-IFC conformance vector does not match the
    expected wire form (e.g. cross-binding interop test failure).

    Stable error code: ``FW-C01``.

    Attributes:
        vector_id:        The conformance vector identifier.
        expected:         The expected wire-format value.
        actual:           The actual wire-format value produced.
        error_code:       ``"FW-C01"``
        message_template: ``"Conformance mismatch for vector {vector_id}: …"``
        remediation:      How to update the adapter or conformance vector.
    """

    error_code: str = "FW-C01"
    message_template: str = (
        "Conformance mismatch for vector {vector_id}: "
        "expected {expected!r}, got {actual!r}."
    )
    remediation: str = (
        "Update the adapter implementation or the conformance vector to match "
        "the current specification. Run the full conformance suite with "
        "``pytest tests/conformance/`` to identify all divergences."
    )

    def __init__(
        self,
        message: str,
        *,
        vector_id: str | None = None,
        expected: Any | None = None,
        actual: Any | None = None,
    ) -> None:
        super().__init__(message)
        self.vector_id = vector_id
        self.expected = expected
        self.actual = actual


class IncompatibleSpecVersionError(FlowwardenError):
    """Raised when a bundle's wire-format version is incompatible with this
    build's supported version, given the bundle's compatibility rule.

    Carries machine-readable context so callers can surface a precise,
    actionable remediation message rather than a bare version mismatch.

    Stable error code: ``FW-S01``.

    Attributes:
        bundle:           The bundle kind (e.g. ``"provenance_graph"``).
        found:            The version string present in the incoming bundle.
        supported:        The version string this build supports for *bundle*.
        rule:             The compatibility rule that was violated
                          (e.g. ``"major-equal"``).
        error_code:       ``"FW-S01"``
        message_template: ``"Bundle {bundle!r}: version {found!r} is incompatible …"``
        remediation:      Upgrade/downgrade instructions.
    """

    error_code: str = "FW-S01"
    message_template: str = (
        "Bundle {bundle!r}: version {found!r} is incompatible with "
        "supported {supported!r} (rule: {rule!r})."
    )
    remediation: str = (
        "Upgrade flowwarden to >= {found} to read this bundle, or downgrade "
        "the producer to emit a version <= {supported}."
    )

    def __init__(
        self,
        message: str | None = None,
        *,
        bundle: str,
        found: str,
        supported: str,
        rule: str,
    ) -> None:
        self.bundle = bundle
        self.found = found
        self.supported = supported
        self.rule = rule
        if message is None:
            message = self._default_message()
        super().__init__(message)

    def _default_message(self) -> str:
        try:
            found_major = int(self.found.split(".")[0])
            supported_major = int(self.supported.split(".")[0])
        except (ValueError, IndexError):
            return (
                f"bundle {self.bundle!r} version {self.found!r} is incompatible "
                f"with supported version {self.supported!r} (rule: {self.rule!r}). "
                f"Upgrade flowwarden or use a compatible producer."
            )
        if found_major > supported_major:
            return (
                f"bundle {self.bundle!r}: found version {self.found!r} but this "
                f"build supports up to major {supported_major} "
                f"(rule: {self.rule!r}). "
                f"Upgrade flowwarden to \u2265 {self.found} or downgrade the "
                f"producer to \u2264 {supported_major}.x."
            )
        return (
            f"bundle {self.bundle!r}: found version {self.found!r} but this "
            f"build requires major {supported_major} "
            f"(rule: {self.rule!r}). "
            f"Downgrade flowwarden to \u2264 {found_major}.x or upgrade the "
            f"producer to \u2265 {self.supported}."
        )


__all__ = [
    "FlowwardenError",
    "LabelError",
    "InvalidLabelName",
    "PolicyError",
    "PolicyParseError",
    "PolicyDeniedError",
    "MarkerVerificationError",
    "AttestationVerificationError",
    "ConformanceMismatchError",
    "IncompatibleSpecVersionError",
    # Warning hierarchy
    "FlowwardenWarning",
    "DeprecationFlowwardenWarning",
    "CalibrationDriftWarning",
    "MarkerPreservationWarning",
]


# ---------------------------------------------------------------------------
# Warning hierarchy
# ---------------------------------------------------------------------------


class FlowwardenWarning(UserWarning):
    """Base class for all flowwarden-issued :mod:`warnings`-module warnings.

    Sub-class this to define a new flowwarden warning category so callers
    can use ``warnings.filterwarnings("error", category=FlowwardenWarning)``
    to turn all flowwarden warnings into errors, or target a specific
    sub-class for more granular control.

    Example::

        import warnings
        from flowwarden.errors import FlowwardenWarning

        with warnings.catch_warnings():
            warnings.filterwarnings("error", category=FlowwardenWarning)
            flowwarden_operation()  # raises on any FW warning

    Stable warning code: ``FW-W00``.
    """

    warning_code: str = "FW-W00"
    error_code: str = "FW-W00"
    message_template: str = "flowwarden issued a warning"
    remediation: str = "Inspect the warning message for details and address the root cause."


class DeprecationFlowwardenWarning(FlowwardenWarning, DeprecationWarning):
    """Issued when a deprecated flowwarden API or feature is used.

    Inherits from both :class:`FlowwardenWarning` (so it can be caught by
    flowwarden-specific filters) and :class:`DeprecationWarning` (so it
    respects Python's standard deprecation-warning filters, including the
    default ``ignore`` filter in non-``-Wd`` runs).

    Stable warning code: ``FW-W01``.
    """

    warning_code: str = "FW-W01"
    error_code: str = "FW-W01"
    message_template: str = "Deprecated flowwarden API or feature used: {feature}"
    remediation: str = "Migrate to the replacement API documented in the deprecation notice."


class CalibrationDriftWarning(FlowwardenWarning):
    """Issued when a comet-sigma calibration metric drifts outside its bounds.

    Callers monitoring ML-pipeline health can filter specifically on this
    class to detect calibration drift without capturing other flowwarden
    warnings.

    Stable warning code: ``FW-W02``.
    """

    warning_code: str = "FW-W02"
    error_code: str = "FW-W02"
    message_template: str = "Calibration metric {metric!r} drifted to {value} (bounds: {lower}, {upper})"
    remediation: str = "Re-calibrate the model or widen the acceptable drift bounds in your policy."


class MarkerPreservationWarning(FlowwardenWarning):
    """Issued when a label marker is not preserved across a transformation.

    Raised (as a warning rather than an error) when
    :mod:`flowwarden.bench.marker` detects that a model output does not
    carry forward all expected taint markers, but the policy does not
    classify this as a hard violation.

    Stable warning code: ``FW-W03``.
    """

    warning_code: str = "FW-W03"
    error_code: str = "FW-W03"
    message_template: str = "Label marker {marker!r} not preserved in output of {tool!r}"
    remediation: str = "Check that the transformation passes taint markers through or update the policy threshold."
