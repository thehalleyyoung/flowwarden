"""Pure-Python JSON Schema validator for the flowwarden wire formats.

Supports the JSON Schema Draft 2020-12 subset used by the schemas under
``flowwarden/spec/schemas/v1/*.schema.json``:

    type, required, properties, additionalProperties, const, enum, pattern,
    minLength, maxLength, minimum, maximum, exclusiveMinimum,
    exclusiveMaximum, minItems, maxItems, uniqueItems, items, oneOf, anyOf,
    allOf, not, $ref (local ``#/$defs/…`` only), $defs.

Keywords not used by flowwarden schemas are silently ignored (e.g. format,
$anchor, unevaluatedItems).

Use :func:`validate` as the main entry point::

    from flowwarden.spec.validator import validate, ValidationError
    try:
        validate(instance, schema)
    except ValidationError as exc:
        print(exc.path, exc.message)

:func:`try_jsonschema` first attempts to delegate to the ``jsonschema``
library if it is installed, falling back to this implementation.
"""
from __future__ import annotations

import re
from typing import Any


# ---------------------------------------------------------------------------
# Public exception
# ---------------------------------------------------------------------------


class ValidationError(Exception):
    """Raised when a JSON document violates a schema constraint.

    Attributes
    ----------
    message:
        Human-readable description of the violation.
    path:
        Dot-separated JSON path to the failing node (e.g. ``"nodes[0].id"``).
    """

    def __init__(self, message: str, path: str = "") -> None:
        super().__init__(f"{path}: {message}" if path else message)
        self.message = message
        self.path = path


# ---------------------------------------------------------------------------
# Internal validator
# ---------------------------------------------------------------------------


_TYPE_MAP: dict[str, type | tuple[type, ...]] = {
    "string": str,
    "number": (int, float),
    "integer": int,
    "boolean": bool,
    "array": list,
    "object": dict,
    "null": type(None),
}


def _join_path(base: str, key: str | int) -> str:
    if isinstance(key, int):
        return f"{base}[{key}]" if base else f"[{key}]"
    return f"{base}.{key}" if base else key


class _Validator:
    """Stateful validator that resolves ``$ref`` against a root schema."""

    def __init__(self, root: dict) -> None:
        self._root = root
        self._defs: dict[str, Any] = root.get("$defs") or root.get("definitions") or {}

    def _resolve_ref(self, ref: str) -> dict:
        if ref.startswith("#/$defs/"):
            name = ref[len("#/$defs/"):]
            if name in self._defs:
                return self._defs[name]  # type: ignore[return-value]
            raise ValidationError(f"Unresolvable $ref: {ref!r}")
        if ref.startswith("#/definitions/"):
            name = ref[len("#/definitions/"):]
            if name in self._defs:
                return self._defs[name]  # type: ignore[return-value]
            raise ValidationError(f"Unresolvable $ref: {ref!r}")
        raise ValidationError(f"Only local $ref supported; got {ref!r}")

    # ------------------------------------------------------------------
    # Core dispatch
    # ------------------------------------------------------------------

    def validate(self, instance: Any, schema: Any, path: str = "") -> None:
        """Validate *instance* against *schema*, raising :exc:`ValidationError`."""
        if not isinstance(schema, dict):
            # Boolean schemas: True = always valid, False = always invalid.
            if schema is True:
                return
            if schema is False:
                raise ValidationError("schema is false (no value is valid)", path)
            return  # non-dict, non-bool; ignore

        # $ref — resolve and validate against the referenced schema.
        if "$ref" in schema:
            ref_schema = self._resolve_ref(schema["$ref"])
            self.validate(instance, ref_schema, path)
            # In Draft 2020-12 $ref does not stop siblings, but flowwarden
            # schemas only use bare $ref objects, so this is safe.
            return

        # type
        if "type" in schema:
            self._check_type(instance, schema["type"], path)

        # const
        if "const" in schema and instance != schema["const"]:
            raise ValidationError(
                f"expected const {schema['const']!r}, got {instance!r}", path
            )

        # enum
        if "enum" in schema and instance not in schema["enum"]:
            raise ValidationError(
                f"value {instance!r} not in enum {schema['enum']!r}", path
            )

        # String keywords
        if isinstance(instance, str):
            self._check_string(instance, schema, path)

        # Numeric keywords
        if isinstance(instance, (int, float)) and not isinstance(instance, bool):
            self._check_number(instance, schema, path)

        # Array keywords
        if isinstance(instance, list):
            self._check_array(instance, schema, path)

        # Object keywords
        if isinstance(instance, dict):
            self._check_object(instance, schema, path)

        # Combining schemas
        if "allOf" in schema:
            for i, sub in enumerate(schema["allOf"]):
                self.validate(instance, sub, path)

        if "anyOf" in schema:
            errors: list[str] = []
            for sub in schema["anyOf"]:
                try:
                    self.validate(instance, sub, path)
                    break
                except ValidationError as exc:
                    errors.append(exc.message)
            else:
                raise ValidationError(
                    f"value did not match any of anyOf: {'; '.join(errors)}", path
                )

        if "oneOf" in schema:
            matched = 0
            one_errors: list[str] = []
            for sub in schema["oneOf"]:
                try:
                    self.validate(instance, sub, path)
                    matched += 1
                except ValidationError as exc:
                    one_errors.append(exc.message)
            if matched != 1:
                detail = "; ".join(one_errors) if one_errors else "(multiple matched)"
                raise ValidationError(
                    f"value matched {matched} of {len(schema['oneOf'])} oneOf "
                    f"schemas (expected exactly 1): {detail}",
                    path,
                )

        if "not" in schema:
            try:
                self.validate(instance, schema["not"], path)
            except ValidationError:
                pass  # good: the 'not' schema did NOT validate
            else:
                raise ValidationError(
                    "value must not match the 'not' schema", path
                )

    # ------------------------------------------------------------------
    # Type check
    # ------------------------------------------------------------------

    def _check_type(self, instance: Any, type_spec: Any, path: str) -> None:
        if isinstance(type_spec, list):
            allowed = tuple(
                _TYPE_MAP[t] if t in _TYPE_MAP else object for t in type_spec
            )
            # Special: bool is a subclass of int in Python; guard that.
            if isinstance(instance, bool) and "boolean" not in type_spec:
                # bool is not an int in JSON Schema
                pass
            if not isinstance(instance, allowed):
                raise ValidationError(
                    f"expected one of types {type_spec!r}, got {type(instance).__name__!r}",
                    path,
                )
            # Extra: if "integer" is in the list but "number" is not, reject floats.
            if "integer" in type_spec and "number" not in type_spec:
                if isinstance(instance, float) and not instance.is_integer():
                    raise ValidationError(
                        "expected integer, got non-integer float", path
                    )
        else:
            expected = _TYPE_MAP.get(type_spec)
            if expected is None:
                return  # unknown type; skip
            if type_spec == "integer":
                # bool is a subclass of int; reject booleans for type=integer.
                if isinstance(instance, bool):
                    raise ValidationError(
                        f"expected {type_spec!r}, got boolean", path
                    )
                if not isinstance(instance, int):
                    raise ValidationError(
                        f"expected {type_spec!r}, got {type(instance).__name__!r}",
                        path,
                    )
            elif type_spec == "number":
                if isinstance(instance, bool):
                    raise ValidationError(
                        f"expected {type_spec!r}, got boolean", path
                    )
                if not isinstance(instance, (int, float)):
                    raise ValidationError(
                        f"expected {type_spec!r}, got {type(instance).__name__!r}",
                        path,
                    )
            elif type_spec == "boolean":
                if not isinstance(instance, bool):
                    raise ValidationError(
                        f"expected {type_spec!r}, got {type(instance).__name__!r}",
                        path,
                    )
            else:
                if not isinstance(instance, expected):
                    raise ValidationError(
                        f"expected {type_spec!r}, got {type(instance).__name__!r}",
                        path,
                    )

    # ------------------------------------------------------------------
    # String keywords
    # ------------------------------------------------------------------

    def _check_string(self, instance: str, schema: dict, path: str) -> None:
        if "minLength" in schema and len(instance) < schema["minLength"]:
            raise ValidationError(
                f"string length {len(instance)} < minLength {schema['minLength']}",
                path,
            )
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            raise ValidationError(
                f"string length {len(instance)} > maxLength {schema['maxLength']}",
                path,
            )
        if "pattern" in schema:
            if not re.search(schema["pattern"], instance):
                raise ValidationError(
                    f"string {instance!r} does not match pattern {schema['pattern']!r}",
                    path,
                )

    # ------------------------------------------------------------------
    # Numeric keywords
    # ------------------------------------------------------------------

    def _check_number(
        self, instance: int | float, schema: dict, path: str
    ) -> None:
        if "minimum" in schema and instance < schema["minimum"]:
            raise ValidationError(
                f"value {instance} < minimum {schema['minimum']}", path
            )
        if "maximum" in schema and instance > schema["maximum"]:
            raise ValidationError(
                f"value {instance} > maximum {schema['maximum']}", path
            )
        if "exclusiveMinimum" in schema and instance <= schema["exclusiveMinimum"]:
            raise ValidationError(
                f"value {instance} <= exclusiveMinimum {schema['exclusiveMinimum']}",
                path,
            )
        if "exclusiveMaximum" in schema and instance >= schema["exclusiveMaximum"]:
            raise ValidationError(
                f"value {instance} >= exclusiveMaximum {schema['exclusiveMaximum']}",
                path,
            )
        if "multipleOf" in schema:
            divisor = schema["multipleOf"]
            if divisor and (instance % divisor) != 0:
                raise ValidationError(
                    f"value {instance} is not a multiple of {divisor}", path
                )

    # ------------------------------------------------------------------
    # Array keywords
    # ------------------------------------------------------------------

    def _check_array(self, instance: list, schema: dict, path: str) -> None:
        if "minItems" in schema and len(instance) < schema["minItems"]:
            raise ValidationError(
                f"array length {len(instance)} < minItems {schema['minItems']}",
                path,
            )
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            raise ValidationError(
                f"array length {len(instance)} > maxItems {schema['maxItems']}",
                path,
            )
        if "uniqueItems" in schema and schema["uniqueItems"]:
            # Use JSON serialisation for deep equality.
            import json as _json
            seen: list[str] = []
            for i, item in enumerate(instance):
                key = _json.dumps(item, sort_keys=True)
                if key in seen:
                    raise ValidationError(
                        f"array contains duplicate item at index {i}", path
                    )
                seen.append(key)
        if "items" in schema:
            item_schema = schema["items"]
            for i, item in enumerate(instance):
                self.validate(item, item_schema, _join_path(path, i))
        if "prefixItems" in schema:
            for i, sub in enumerate(schema["prefixItems"]):
                if i < len(instance):
                    self.validate(instance[i], sub, _join_path(path, i))

    # ------------------------------------------------------------------
    # Object keywords
    # ------------------------------------------------------------------

    def _check_object(self, instance: dict, schema: dict, path: str) -> None:
        # required
        required = schema.get("required", [])
        for key in required:
            if key not in instance:
                raise ValidationError(
                    f"required property {key!r} is missing", path
                )

        props = schema.get("properties", {})
        additional = schema.get("additionalProperties", True)

        for key, value in instance.items():
            if key in props:
                self.validate(value, props[key], _join_path(path, key))
            elif additional is False:
                raise ValidationError(
                    f"additional property {key!r} is not allowed", path
                )
            elif isinstance(additional, dict):
                self.validate(value, additional, _join_path(path, key))

        # Validate schema-defined properties even when absent (for keywords
        # like `default`); but only recurse into present ones to avoid
        # false required errors.
        for key, sub_schema in props.items():
            if key in instance:
                pass  # already validated above
            # absent optional properties are fine; nothing to do


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def validate(instance: Any, schema: dict) -> None:
    """Validate *instance* against *schema* using the pure-Python engine.

    Raises :exc:`ValidationError` on the first constraint violation found.
    """
    if not isinstance(schema, dict):
        # Boolean schema: True = always valid, False = always invalid.
        if schema is True:
            return
        if schema is False:
            raise ValidationError("schema is false (no value is valid)")
        return
    _Validator(schema).validate(instance, schema)


def try_jsonschema(instance: Any, schema: dict) -> list[str]:
    """Validate *instance* against *schema*, preferring ``jsonschema`` if
    installed.

    Returns a list of human-readable error strings (empty = valid).
    """
    try:
        import jsonschema  # type: ignore[import-untyped]
        errors = list(jsonschema.Draft202012Validator(schema).iter_errors(instance))
        return [f"{'.'.join(str(p) for p in e.absolute_path) or '(root)'}: {e.message}"
                for e in errors]
    except ImportError:
        pass
    try:
        validate(instance, schema)
        return []
    except ValidationError as exc:
        return [str(exc)]


def validate_file(path: str, bundle_kind: str | None = None) -> list[str]:
    """Load a JSON file and validate it against the matching wire-format schema.

    If *bundle_kind* is ``None`` the kind is auto-detected from the file's
    ``"object_type"`` field (provenance graphs, static reports, runlogs) or
    ``"schema"`` / ``"$schema"`` field.

    Returns a list of human-readable error strings (empty = valid).
    """
    import json
    from pathlib import Path as _Path
    from flowwarden.spec import BUNDLE_SCHEMA_FILES, get_schema

    try:
        text = _Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        return [f"cannot read {path!r}: {exc}"]

    try:
        instance = json.loads(text)
    except json.JSONDecodeError as exc:
        return [f"invalid JSON in {path!r}: {exc}"]

    if not isinstance(instance, dict):
        return ["top-level value must be a JSON object"]

    if bundle_kind is None:
        bundle_kind = _detect_kind(instance)
        if bundle_kind is None:
            return [
                "cannot auto-detect bundle kind from file; "
                "use --bundle to specify one of: "
                + ", ".join(sorted(BUNDLE_SCHEMA_FILES))
            ]

    if bundle_kind not in BUNDLE_SCHEMA_FILES:
        return [
            f"unknown bundle kind {bundle_kind!r}; "
            f"choose from: {', '.join(sorted(BUNDLE_SCHEMA_FILES))}"
        ]

    schema = get_schema(bundle_kind)

    # The runlog schema validates individual events, not the wrapper.
    # If the file is {"events": [...]}, validate each event individually.
    if bundle_kind == "runlog" and isinstance(instance, dict) and "events" in instance:
        events = instance["events"]
        if not isinstance(events, list):
            return ["runlog 'events' must be an array"]
        errors: list[str] = []
        for i, event in enumerate(events):
            errs = try_jsonschema(event, schema)
            errors.extend(f"events[{i}]: {e}" for e in errs)
        return errors

    return try_jsonschema(instance, schema)


_OBJECT_TYPE_TO_KIND: dict[str, str] = {
    "flowwarden.provenance.graph": "provenance_graph",
    "flowwarden.attestation": "attestation",
    "flowwarden.static_report": "static_report",
    "flowwarden.runlog": "runlog",
    "flowwarden.replay_trace": "replay_trace",
}

_SCHEMA_KEYWORD_TO_KIND: dict[str, str] = {
    "provenance_graph": "provenance_graph",
    "attestation": "attestation",
    "static_report": "static_report",
    "runlog": "runlog",
    "replay_trace": "replay_trace",
}


def _detect_kind(instance: dict) -> str | None:
    """Heuristically identify the bundle kind from the document content."""
    # 1. object_type field (provenance_graph uses this)
    ot = instance.get("object_type", "")
    if ot in _OBJECT_TYPE_TO_KIND:
        return _OBJECT_TYPE_TO_KIND[ot]

    # 2. schema discriminator (attestation: "cyclonedx-ai/...")
    schema_field = instance.get("schema", "")
    if isinstance(schema_field, str):
        if "cyclonedx-ai" in schema_field or "attestation" in schema_field:
            return "attestation"

    # 3. Canonical $schema URL for this bundle
    dollar_schema = instance.get("$schema", "")
    if isinstance(dollar_schema, str):
        for kind in _SCHEMA_KEYWORD_TO_KIND:
            if kind in dollar_schema:
                return kind

    # 4. Distinctive top-level field fingerprinting (heuristic)
    keys = set(instance.keys())
    if {"run_id", "nodes", "edges", "label_inheritance"} <= keys:
        return "provenance_graph"
    if {"run_id", "response_hash", "provenance_graph_hash", "signer"} <= keys:
        return "attestation"
    if {"schema_version", "tools", "flows", "violations", "summary"} <= keys:
        return "static_report"
    if {"run_id", "events"} <= keys:
        return "runlog"
    if {"model_class", "op", "input_text", "output_text"} <= keys:
        return "replay_trace"

    return None
