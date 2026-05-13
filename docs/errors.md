# flowwarden Error Reference

Every exception raised by flowwarden derives from `FlowwardenError` and
exposes three machine-readable class attributes:

| Attribute | Type | Purpose |
|---|---|---|
| `error_code` | `str` | Stable, never-renamed `"FW-Xnn"` code suitable for log correlation and docs deep-links. |
| `message_template` | `str` | `str.format`-compatible template whose `{placeholders}` map to the exception's instance attributes. |
| `remediation` | `str` | Short, actionable guidance for the operator or developer. |

---

## Class hierarchy

```
FlowwardenError                         FW-000  (root)
├── PolicyError                         FW-P00
│   ├── PolicyParseError                FW-P01  (also: SyntaxError)
│   └── PolicyDeniedError               FW-P02
├── LabelError                          FW-L00
│   └── InvalidLabelName                FW-L01
├── MarkerVerificationError             FW-M01
├── AttestationVerificationError        FW-A01
├── ConformanceMismatchError            FW-C01
└── IncompatibleSpecVersionError        FW-S01
```

Additional exceptions used within specific subsystems (not part of `STABLE_API`
but documented here for completeness) are listed in the [subsystem exceptions](#subsystem-exceptions)
section at the bottom of this page.

---

## Public exceptions (`flowwarden.errors`)

All of the classes below are importable from `flowwarden` directly as well as
from `flowwarden.errors`.

---

### `FlowwardenError` — `FW-000`

Root of the public exception hierarchy.  All flowwarden exceptions are
instances of this class.

```python
from flowwarden.errors import FlowwardenError
```

| Field | Value |
|---|---|
| `error_code` | `"FW-000"` |
| `message_template` | `"An unexpected flowwarden error occurred: {message}"` |
| `remediation` | Check the inner exception and the flowwarden documentation. |

---

### `LabelError` — `FW-L00`

Base class for label-related errors.  Catch this to handle any label
subsystem failure without knowing the concrete subclass.

| Field | Value |
|---|---|
| `error_code` | `"FW-L00"` |
| `message_template` | `"A label error occurred: {message}"` |
| `remediation` | Inspect the label name and attribute values. |

---

### `InvalidLabelName` — `FW-L01`

Raised when a label name is empty, whitespace-only, or otherwise fails
validation.

```python
from flowwarden.errors import InvalidLabelName

try:
    label = Label("")
except InvalidLabelName as exc:
    print(exc.error_code)   # "FW-L01"
    print(exc.name)         # ""
```

| Field | Value |
|---|---|
| `error_code` | `"FW-L01"` |
| `message_template` | `"Label name {name!r} is invalid."` |
| `remediation` | Provide a non-empty, non-whitespace identifier that matches `[A-Za-z][A-Za-z0-9_-]*`. |

**Instance attributes**

| Name | Type | Description |
|---|---|---|
| `name` | `str` | The offending label name (before any stripping). |

---

### `PolicyError` — `FW-P00`

Base class for all policy-related errors.  Catch this to handle any policy
subsystem failure without knowing the concrete subclass.

| Field | Value |
|---|---|
| `error_code` | `"FW-P00"` |
| `message_template` | `"A policy error occurred: {message}"` |
| `remediation` | Review the policy definition and consult `docs/policy-dsl.md`. |

---

### `PolicyParseError` — `FW-P01`

Raised when `.fw` source text cannot be parsed.  Inherits from both
`PolicyError` and the built-in `SyntaxError`, so existing code that catches
`SyntaxError` continues to work.

```python
from flowwarden import parse_policy
from flowwarden.errors import PolicyParseError

try:
    parse_policy("forbid label(x) flow_to")  # truncated
except PolicyParseError as exc:
    print(exc.error_code)   # "FW-P01"
    print(exc.line)         # 1
    print(exc.col)          # 27 (approximately)
```

| Field | Value |
|---|---|
| `error_code` | `"FW-P01"` |
| `message_template` | `"Policy parse error at {source_id}:{line}:{col}: {message}"` |
| `remediation` | Fix the syntax error at the indicated position. Run `flowwarden policy lint` for a detailed explanation. |

**Instance attributes**

| Name | Type | Description |
|---|---|---|
| `source_id` | `str \| None` | The source identifier, e.g. `"<inline>"` or a file path. |
| `line` | `int \| None` | 1-based line number of the error. |
| `col` | `int \| None` | 1-based column number of the error. |
| `source_line` | `str \| None` | The raw source line, for caret rendering. |

---

### `PolicyDeniedError` — `FW-P02`

Raised at runtime when a data flow is forbidden by the active policy.

```python
from flowwarden.errors import PolicyDeniedError

try:
    guard(output, policy=policy)
except PolicyDeniedError as exc:
    print(exc.error_code)   # "FW-P02"
    print(exc.sink_name)    # "send_email"
    print(exc.rule)         # Rule object that fired
```

| Field | Value |
|---|---|
| `error_code` | `"FW-P02"` |
| `message_template` | `"Policy denied: {message} (rule={rule})"` |
| `remediation` | Adjust the policy rule to permit this flow, or add/remove label annotations on the affected data source or sink. |

**Instance attributes**

| Name | Type | Description |
|---|---|---|
| `rule` | `Any \| None` | The `Rule` object that fired (or `None` for programmatic raises). |
| `labels` | `Any \| None` | The `LabelSet` on the data flow. |
| `sink_kind` | `str \| None` | Category of the sink: `"tool"`, `"llm"`, `"output"`, … |
| `sink_name` | `str \| None` | Human-readable sink identifier. |

---

### `MarkerVerificationError` — `FW-M01`

Raised when `<fw:span>` marker integrity or MAC verification fails.

| Field | Value |
|---|---|
| `error_code` | `"FW-M01"` |
| `message_template` | `"Marker verification failed ({reason}): {message}"` |
| `remediation` | See reason-specific guidance below. |

**Instance attributes**

| Name | Type | Description |
|---|---|---|
| `reason` | `str` | One of `"missing_key"`, `"bad_mac"`, `"malformed"`, `"unknown_key_id"`. |

**Reason codes**

| `reason` | Meaning | Remediation |
|---|---|---|
| `"missing_key"` | No signing key is configured. | Configure a key via `flowwarden.runtime.install(marker_key=…)`. |
| `"bad_mac"` | HMAC mismatch — possible tampering. | Ensure the signing key matches the producer's key. |
| `"malformed"` | The `<fw:span>` tag is structurally invalid. | Validate the marker with `flowwarden.marker_grammar.validate_marker`. |
| `"unknown_key_id"` | The key referenced by `kid=` is not in the registry. | Add the key to the active key registry. |

---

### `AttestationVerificationError` — `FW-A01`

Raised when an attestation bundle fails signature, log-inclusion, or
canonicalisation verification.

```python
from flowwarden.errors import AttestationVerificationError
```

| Field | Value |
|---|---|
| `error_code` | `"FW-A01"` |
| `message_template` | `"Attestation verification failed ({reason}): {message}"` |
| `remediation` | Ensure the attestation was produced by a trusted flowwarden instance, signed with a key in the active key registry, and has not been tampered with. Re-run `flowwarden verify --verbose` for a detailed failure trace. |

**Instance attributes**

| Name | Type | Description |
|---|---|---|
| `reason` | `str \| None` | Optional machine-readable failure reason. |

---

### `ConformanceMismatchError` — `FW-C01`

Raised when an FW-IFC conformance vector does not match the expected wire form.
Typically surfaces during cross-binding interop tests.

| Field | Value |
|---|---|
| `error_code` | `"FW-C01"` |
| `message_template` | `"Conformance mismatch for vector {vector_id}: expected {expected!r}, got {actual!r}."` |
| `remediation` | Update the adapter implementation or conformance vector. Run `pytest tests/conformance/` to find all divergences. |

**Instance attributes**

| Name | Type | Description |
|---|---|---|
| `vector_id` | `str \| None` | The conformance vector identifier. |
| `expected` | `Any \| None` | The expected wire-format value. |
| `actual` | `Any \| None` | The actual value produced. |

---

### `IncompatibleSpecVersionError` — `FW-S01`

Raised when a bundle's wire-format version is incompatible with the version
this build supports, given the bundle's compatibility rule.

```python
from flowwarden.errors import IncompatibleSpecVersionError

try:
    load_provenance_graph(bundle)
except IncompatibleSpecVersionError as exc:
    print(exc.error_code)   # "FW-S01"
    print(exc.bundle)       # "provenance_graph"
    print(exc.found)        # "2.0.0"
    print(exc.supported)    # "1.3.0"
    print(exc.rule)         # "major-equal"
```

| Field | Value |
|---|---|
| `error_code` | `"FW-S01"` |
| `message_template` | `"Bundle {bundle!r}: version {found!r} is incompatible with supported {supported!r} (rule: {rule!r})."` |
| `remediation` | Upgrade flowwarden to >= `{found}` to read this bundle, or downgrade the producer to emit a version <= `{supported}`. |

**Instance attributes**

| Name | Type | Description |
|---|---|---|
| `bundle` | `str` | The bundle kind (e.g. `"provenance_graph"`). |
| `found` | `str` | Version string present in the incoming bundle. |
| `supported` | `str` | Version string this build supports. |
| `rule` | `str` | Compatibility rule that was violated (e.g. `"major-equal"`). |

---

## Subsystem exceptions

These classes are **not** part of `STABLE_API` but are documented here for
completeness.  They do not guarantee a stable `error_code` across minor
versions.

| Class | Module | Notes |
|---|---|---|
| `FlowViolation` | `flowwarden.runtime` | Also a `RuntimeError`. Subclass of `FlowwardenError`. |
| `PolicySyntaxError` | `flowwarden.policy` | Legacy alias; subclass of `PolicyParseError`. |
| `MarkerSyntaxError` | `flowwarden.marker_grammar` | Subclass of `FlowwardenError`. |
| `StoreError` | `flowwarden.provenance.store` | Base for store errors. |
| `ObjectNotFoundError` | `flowwarden.provenance.store` | Also a `KeyError`. |
| `SchemaValidationError` | `flowwarden.provenance.store` | Also a `ValueError`. |
| `ContentMismatchError` | `flowwarden.provenance.store` | Also a `ValueError`. |
| `DAGInvariantError` | `flowwarden.provenance.store` | Also a `ValueError`. |
| `SchemaMigrationError` | `flowwarden.provenance.store` | Also a `RuntimeError`. |
| `CBORDecodeError` | `flowwarden.provenance.cbor_encoding` | Also a `ValueError`. |
| `IncompleteStreamError` | `flowwarden.provenance.streaming` | Also a `ValueError`. |
| `ValidationError` | `flowwarden.spec.validator` | Wire-format validation failure. |
| `MissingAttestationError` | `flowwarden.audit_pack` | Also a `ValueError`. |
| `UnsupportedFormatVersionError` | `flowwarden.custody` | Also a `ValueError`. |

---

## Catching errors

Use the narrowest class that makes sense for your use case:

```python
from flowwarden.errors import (
    FlowwardenError,
    PolicyDeniedError,
    AttestationVerificationError,
)

try:
    result = guarded_agent_call(...)
except PolicyDeniedError as exc:
    # Structured handling: log the rule and sink
    logger.warning("Flow denied by rule %s at sink %s", exc.rule, exc.sink_name)
    raise
except AttestationVerificationError as exc:
    # Alert on potential tampering
    alert_security_team(exc.reason, str(exc))
    raise
except FlowwardenError:
    # Catch-all for unexpected flowwarden internals
    raise
```

## Error codes quick-reference

| Code | Class | Summary |
|---|---|---|
| `FW-000` | `FlowwardenError` | Unexpected root error |
| `FW-L00` | `LabelError` | Generic label error |
| `FW-L01` | `InvalidLabelName` | Empty or invalid label name |
| `FW-P00` | `PolicyError` | Generic policy error |
| `FW-P01` | `PolicyParseError` | `.fw` syntax error |
| `FW-P02` | `PolicyDeniedError` | Forbidden data flow at runtime |
| `FW-M01` | `MarkerVerificationError` | `<fw:span>` MAC/integrity failure |
| `FW-A01` | `AttestationVerificationError` | Attestation signature/log failure |
| `FW-C01` | `ConformanceMismatchError` | Cross-binding conformance failure |
| `FW-S01` | `IncompatibleSpecVersionError` | Wire-format version mismatch |
| `FW-W00` | `FlowwardenWarning` | Generic flowwarden warning |
| `FW-W01` | `DeprecationFlowwardenWarning` | Deprecated API or feature used |
| `FW-W02` | `CalibrationDriftWarning` | Calibration metric out of bounds |
| `FW-W03` | `MarkerPreservationWarning` | Label marker not preserved in output |
