"""Tests for Step 18: ``flowwarden spec`` CLI subcommand group.

Covers:
    - ``flowwarden spec list`` (table and JSON output)
    - ``flowwarden spec schema BUNDLE`` (prints schema JSON, --compact flag)
    - ``flowwarden spec validate PATH ...`` (valid/invalid files, auto-detect
      and --bundle override, --json output, exit codes)
    - Pure-Python validator unit tests (type checking, required, pattern,
      minLength, enum, const, oneOf, $ref, additionalProperties, etc.)
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowwarden.cli import main
from flowwarden.spec.validator import ValidationError, validate, validate_file


# ---------------------------------------------------------------------------
# Constants / helpers
# ---------------------------------------------------------------------------

GOLDEN_DIR = Path(__file__).parent / "fixtures" / "spec" / "v1"

BUNDLE_KINDS = [
    "provenance_graph",
    "attestation",
    "static_report",
    "runlog",
    "replay_trace",
]


def _golden(kind: str) -> dict:
    return json.loads((GOLDEN_DIR / f"{kind}.golden.json").read_text())


# ---------------------------------------------------------------------------
# ``flowwarden spec list``
# ---------------------------------------------------------------------------


class TestSpecList:
    def test_table_output(self, capsys):
        rc = main(["spec", "list"])
        assert rc == 0
        out = capsys.readouterr().out
        for kind in BUNDLE_KINDS:
            assert kind in out

    def test_table_contains_header(self, capsys):
        rc = main(["spec", "list"])
        assert rc == 0
        out = capsys.readouterr().out
        assert "BUNDLE KIND" in out
        assert "VERSION" in out
        assert "COMPAT RULE" in out

    def test_json_output(self, capsys):
        rc = main(["spec", "list", "--json"])
        assert rc == 0
        rows = json.loads(capsys.readouterr().out)
        assert isinstance(rows, list)
        assert len(rows) == len(BUNDLE_KINDS)
        kinds_found = {r["kind"] for r in rows}
        assert kinds_found == set(BUNDLE_KINDS)

    def test_json_schema_has_expected_fields(self, capsys):
        main(["spec", "list", "--json"])
        rows = json.loads(capsys.readouterr().out)
        for row in rows:
            assert "kind" in row
            assert "version" in row
            assert "compat_rule" in row
            assert "schema_file" in row
            assert row["version"].count(".") >= 1  # semver-ish


# ---------------------------------------------------------------------------
# ``flowwarden spec schema BUNDLE``
# ---------------------------------------------------------------------------


class TestSpecSchema:
    @pytest.mark.parametrize("kind", BUNDLE_KINDS)
    def test_prints_valid_json(self, kind, capsys):
        rc = main(["spec", "schema", kind])
        assert rc == 0
        obj = json.loads(capsys.readouterr().out)
        assert isinstance(obj, dict)
        assert "$schema" in obj or "title" in obj

    def test_unknown_bundle_exits_2(self, capsys):
        rc = main(["spec", "schema", "not_a_real_bundle"])
        assert rc == 2
        err = capsys.readouterr().err
        assert "not_a_real_bundle" in err

    def test_compact_flag_produces_single_line(self, capsys):
        rc = main(["spec", "schema", "runlog", "--compact"])
        assert rc == 0
        out = capsys.readouterr().out.strip()
        assert "\n" not in out  # compact → no newlines in the JSON body

    def test_schema_has_required_field(self, capsys):
        main(["spec", "schema", "provenance_graph"])
        schema = json.loads(capsys.readouterr().out)
        # The provenance_graph schema requires these fields
        assert "required" in schema
        assert "run_id" in schema["required"]


# ---------------------------------------------------------------------------
# ``flowwarden spec validate``
# ---------------------------------------------------------------------------


class TestSpecValidate:
    @pytest.mark.parametrize("kind", BUNDLE_KINDS)
    def test_valid_golden_file(self, kind, tmp_path: Path, capsys):
        """Each golden fixture should validate green against its schema."""
        golden = _golden(kind)
        p = tmp_path / f"{kind}.json"
        p.write_text(json.dumps(golden))
        rc = main(["spec", "validate", str(p), "--bundle", kind])
        assert rc == 0, capsys.readouterr().err
        out = capsys.readouterr().out
        assert "OK" in out

    @pytest.mark.parametrize("kind", BUNDLE_KINDS)
    def test_valid_golden_json_output(self, kind, tmp_path: Path, capsys):
        golden = _golden(kind)
        p = tmp_path / f"{kind}.json"
        p.write_text(json.dumps(golden))
        rc = main(["spec", "validate", str(p), "--bundle", kind, "--json"])
        assert rc == 0
        results = json.loads(capsys.readouterr().out)
        assert len(results) == 1
        assert results[0]["valid"] is True
        assert results[0]["errors"] == []

    def test_invalid_file_exits_1(self, tmp_path: Path, capsys):
        bad = {"run_id": "x"}  # missing required fields for provenance_graph
        p = tmp_path / "bad.json"
        p.write_text(json.dumps(bad))
        rc = main(["spec", "validate", str(p), "--bundle", "provenance_graph"])
        assert rc == 1
        out = capsys.readouterr().out
        assert "FAIL" in out

    def test_invalid_file_json_output(self, tmp_path: Path, capsys):
        bad = {"run_id": "x"}
        p = tmp_path / "bad.json"
        p.write_text(json.dumps(bad))
        rc = main(
            ["spec", "validate", str(p), "--bundle", "provenance_graph", "--json"]
        )
        assert rc == 1
        results = json.loads(capsys.readouterr().out)
        assert results[0]["valid"] is False
        assert len(results[0]["errors"]) > 0

    def test_non_json_file_exits_1(self, tmp_path: Path, capsys):
        p = tmp_path / "garbage.json"
        p.write_text("this is not json }{")
        rc = main(["spec", "validate", str(p), "--bundle", "attestation"])
        assert rc == 1

    def test_missing_file_exits_1(self, tmp_path: Path, capsys):
        rc = main(
            ["spec", "validate", str(tmp_path / "no_such_file.json"),
             "--bundle", "attestation"]
        )
        assert rc == 1

    def test_multiple_files_all_ok(self, tmp_path: Path, capsys):
        paths = []
        for kind in ["provenance_graph", "attestation"]:
            golden = _golden(kind)
            p = tmp_path / f"{kind}.json"
            p.write_text(json.dumps(golden))
            paths.append(str(p))
        rc = main(["spec", "validate"] + paths + [
            "--bundle", "provenance_graph",
        ])
        # attestation validated as provenance_graph will likely fail, so
        # test with two provenance_graph files instead.
        p2 = tmp_path / "copy.json"
        p2.write_text(json.dumps(_golden("provenance_graph")))
        p1 = tmp_path / "orig.json"
        p1.write_text(json.dumps(_golden("provenance_graph")))
        rc2 = main(
            ["spec", "validate", str(p1), str(p2),
             "--bundle", "provenance_graph"]
        )
        assert rc2 == 0

    def test_multiple_files_one_bad_exits_1(self, tmp_path: Path, capsys):
        good = tmp_path / "good.json"
        good.write_text(json.dumps(_golden("provenance_graph")))
        bad = tmp_path / "bad.json"
        bad.write_text(json.dumps({"run_id": "x"}))
        rc = main(
            ["spec", "validate", str(good), str(bad),
             "--bundle", "provenance_graph"]
        )
        assert rc == 1
        out = capsys.readouterr().out
        assert "OK" in out
        assert "FAIL" in out

    def test_auto_detect_provenance_graph(self, tmp_path: Path, capsys):
        golden = _golden("provenance_graph")
        p = tmp_path / "g.json"
        p.write_text(json.dumps(golden))
        rc = main(["spec", "validate", str(p)])
        assert rc == 0

    def test_unknown_bundle_exits_1(self, tmp_path: Path, capsys):
        p = tmp_path / "x.json"
        p.write_text(json.dumps({"foo": "bar"}))
        rc = main(
            ["spec", "validate", str(p), "--bundle", "not_real"]
        )
        assert rc == 1


# ---------------------------------------------------------------------------
# Pure-Python validator unit tests
# ---------------------------------------------------------------------------


class TestPurePythonValidator:

    # ── type ──────────────────────────────────────────────────────────────

    def test_type_string_ok(self):
        validate("hello", {"type": "string"})

    def test_type_string_fail(self):
        with pytest.raises(ValidationError):
            validate(42, {"type": "string"})

    def test_type_integer_ok(self):
        validate(7, {"type": "integer"})

    def test_type_integer_rejects_float(self):
        with pytest.raises(ValidationError):
            validate(7.5, {"type": "integer"})

    def test_type_integer_rejects_bool(self):
        with pytest.raises(ValidationError):
            validate(True, {"type": "integer"})

    def test_type_boolean_ok(self):
        validate(True, {"type": "boolean"})

    def test_type_number_rejects_bool(self):
        with pytest.raises(ValidationError):
            validate(True, {"type": "number"})

    def test_type_null_ok(self):
        validate(None, {"type": "null"})

    def test_type_null_fail(self):
        with pytest.raises(ValidationError):
            validate(0, {"type": "null"})

    def test_type_array_ok(self):
        validate([1, 2], {"type": "array"})

    def test_type_object_ok(self):
        validate({"a": 1}, {"type": "object"})

    def test_type_list_string_or_null_ok(self):
        validate("hi", {"type": ["string", "null"]})
        validate(None, {"type": ["string", "null"]})

    def test_type_list_rejects_int(self):
        with pytest.raises(ValidationError):
            validate(5, {"type": ["string", "null"]})

    # ── const ─────────────────────────────────────────────────────────────

    def test_const_ok(self):
        validate("1.0", {"const": "1.0"})

    def test_const_fail(self):
        with pytest.raises(ValidationError):
            validate("2.0", {"const": "1.0"})

    # ── enum ──────────────────────────────────────────────────────────────

    def test_enum_ok(self):
        validate("tool_call", {"enum": ["tool_call", "llm_call"]})

    def test_enum_fail(self):
        with pytest.raises(ValidationError):
            validate("bad", {"enum": ["tool_call", "llm_call"]})

    # ── string keywords ───────────────────────────────────────────────────

    def test_minLength_ok(self):
        validate("ab", {"minLength": 2})

    def test_minLength_fail(self):
        with pytest.raises(ValidationError):
            validate("a", {"minLength": 2})

    def test_maxLength_fail(self):
        with pytest.raises(ValidationError):
            validate("abc", {"maxLength": 2})

    def test_pattern_ok(self):
        validate("sha256:abc123", {"pattern": r"^sha256:[0-9a-f]+$"})

    def test_pattern_fail(self):
        with pytest.raises(ValidationError):
            validate("md5:abc", {"pattern": r"^sha256:[0-9a-f]+$"})

    # ── numeric keywords ──────────────────────────────────────────────────

    def test_minimum_ok(self):
        validate(0, {"type": "integer", "minimum": 0})

    def test_minimum_fail(self):
        with pytest.raises(ValidationError):
            validate(-1, {"type": "integer", "minimum": 0})

    def test_maximum_fail(self):
        with pytest.raises(ValidationError):
            validate(10, {"type": "integer", "maximum": 5})

    def test_exclusiveMinimum_fail(self):
        with pytest.raises(ValidationError):
            validate(0, {"exclusiveMinimum": 0})

    # ── required ──────────────────────────────────────────────────────────

    def test_required_ok(self):
        validate({"a": 1, "b": 2}, {"required": ["a", "b"]})

    def test_required_fail(self):
        with pytest.raises(ValidationError):
            validate({"a": 1}, {"required": ["a", "b"]})

    # ── additionalProperties ──────────────────────────────────────────────

    def test_additional_false_ok(self):
        validate({"a": 1}, {"properties": {"a": {}}, "additionalProperties": False})

    def test_additional_false_fail(self):
        with pytest.raises(ValidationError):
            validate(
                {"a": 1, "x": 2},
                {"properties": {"a": {}}, "additionalProperties": False},
            )

    def test_additional_true_ok(self):
        validate({"a": 1, "x": 2}, {"additionalProperties": True})

    # ── items ─────────────────────────────────────────────────────────────

    def test_items_ok(self):
        validate([1, 2, 3], {"type": "array", "items": {"type": "integer"}})

    def test_items_fail(self):
        with pytest.raises(ValidationError):
            validate([1, "oops"], {"type": "array", "items": {"type": "integer"}})

    # ── uniqueItems ───────────────────────────────────────────────────────

    def test_uniqueItems_ok(self):
        validate(["a", "b"], {"uniqueItems": True})

    def test_uniqueItems_fail(self):
        with pytest.raises(ValidationError):
            validate(["a", "a"], {"uniqueItems": True})

    # ── minItems / maxItems ───────────────────────────────────────────────

    def test_minItems_fail(self):
        with pytest.raises(ValidationError):
            validate([1], {"minItems": 2})

    def test_maxItems_fail(self):
        with pytest.raises(ValidationError):
            validate([1, 2, 3], {"maxItems": 2})

    # ── oneOf ─────────────────────────────────────────────────────────────

    def test_oneOf_ok(self):
        validate(None, {"oneOf": [{"type": "null"}, {"type": "string"}]})

    def test_oneOf_fail_none_match(self):
        with pytest.raises(ValidationError):
            validate(42, {"oneOf": [{"type": "null"}, {"type": "string"}]})

    def test_oneOf_fail_multiple_match(self):
        with pytest.raises(ValidationError):
            validate(
                1,
                {"oneOf": [{"type": "integer"}, {"type": "number"}]},
            )

    # ── allOf ─────────────────────────────────────────────────────────────

    def test_allOf_ok(self):
        validate("ab", {"allOf": [{"type": "string"}, {"minLength": 2}]})

    def test_allOf_fail(self):
        with pytest.raises(ValidationError):
            validate("a", {"allOf": [{"type": "string"}, {"minLength": 2}]})

    # ── anyOf ─────────────────────────────────────────────────────────────

    def test_anyOf_ok(self):
        validate(1, {"anyOf": [{"type": "string"}, {"type": "integer"}]})

    def test_anyOf_fail(self):
        with pytest.raises(ValidationError):
            validate(None, {"anyOf": [{"type": "string"}, {"type": "integer"}]})

    # ── not ───────────────────────────────────────────────────────────────

    def test_not_ok(self):
        validate("hello", {"not": {"type": "integer"}})

    def test_not_fail(self):
        with pytest.raises(ValidationError):
            validate(1, {"not": {"type": "integer"}})

    # ── $ref ──────────────────────────────────────────────────────────────

    def test_ref_ok(self):
        schema = {
            "$defs": {"my_str": {"type": "string"}},
            "$ref": "#/$defs/my_str",
        }
        validate("hello", schema)

    def test_ref_fail(self):
        schema = {
            "$defs": {"my_str": {"type": "string"}},
            "$ref": "#/$defs/my_str",
        }
        with pytest.raises(ValidationError):
            validate(42, schema)

    def test_ref_in_items(self):
        schema = {
            "$defs": {"pos_int": {"type": "integer", "minimum": 0}},
            "type": "array",
            "items": {"$ref": "#/$defs/pos_int"},
        }
        validate([0, 1, 2], schema)
        with pytest.raises(ValidationError):
            validate([0, -1], schema)

    # ── boolean schemas ───────────────────────────────────────────────────

    def test_true_schema_always_ok(self):
        validate(42, True)
        validate(None, True)

    def test_false_schema_always_fails(self):
        with pytest.raises(ValidationError):
            validate(42, False)

    # ── nested object ─────────────────────────────────────────────────────

    def test_nested_object_ok(self):
        schema = {
            "type": "object",
            "required": ["id", "kind"],
            "properties": {
                "id": {"type": "string", "minLength": 1},
                "kind": {"enum": ["tool_call", "llm_call"]},
            },
        }
        validate({"id": "n1", "kind": "tool_call"}, schema)

    def test_nested_object_missing_required(self):
        schema = {
            "type": "object",
            "required": ["id", "kind"],
            "properties": {
                "id": {"type": "string"},
                "kind": {"type": "string"},
            },
        }
        with pytest.raises(ValidationError) as exc_info:
            validate({"id": "n1"}, schema)
        assert "kind" in str(exc_info.value)

    # ── validate_file helper ──────────────────────────────────────────────

    def test_validate_file_valid(self, tmp_path: Path):
        golden = _golden("provenance_graph")
        p = tmp_path / "g.json"
        p.write_text(json.dumps(golden))
        errors = validate_file(str(p), bundle_kind="provenance_graph")
        assert errors == []

    def test_validate_file_invalid(self, tmp_path: Path):
        p = tmp_path / "bad.json"
        p.write_text(json.dumps({"run_id": "only"}))
        errors = validate_file(str(p), bundle_kind="provenance_graph")
        assert len(errors) > 0

    def test_validate_file_missing_file(self, tmp_path: Path):
        errors = validate_file(str(tmp_path / "nope.json"), bundle_kind="attestation")
        assert len(errors) == 1
        assert "cannot read" in errors[0]

    def test_validate_file_bad_json(self, tmp_path: Path):
        p = tmp_path / "bad.json"
        p.write_text("{ bad json }")
        errors = validate_file(str(p), bundle_kind="attestation")
        assert len(errors) == 1
        assert "invalid JSON" in errors[0]

    def test_validate_file_unknown_kind(self, tmp_path: Path):
        p = tmp_path / "x.json"
        p.write_text("{}")
        errors = validate_file(str(p), bundle_kind="not_a_kind")
        assert len(errors) == 1
        assert "not_a_kind" in errors[0]

    def test_validate_file_auto_detect_provenance_graph(self, tmp_path: Path):
        golden = _golden("provenance_graph")
        p = tmp_path / "g.json"
        p.write_text(json.dumps(golden))
        errors = validate_file(str(p))
        assert errors == []

    def test_validate_file_no_detect_exits_with_hint(self, tmp_path: Path):
        p = tmp_path / "mystery.json"
        p.write_text(json.dumps({"completely": "unknown"}))
        errors = validate_file(str(p))
        assert len(errors) == 1
        assert "--bundle" in errors[0]
