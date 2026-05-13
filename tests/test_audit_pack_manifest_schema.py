"""Tests for the audit-pack manifest JSON Schema (Step 135).

Validates that every ``create_audit_pack()`` call produces a manifest
that conforms to the v1 JSON Schema at
``flowwarden/spec/schemas/v1/audit_pack_manifest.schema.json``.
"""
from __future__ import annotations

import json
import tarfile
from pathlib import Path

import pytest

try:
    import jsonschema
    from jsonschema import validate as _jsonschema_validate
    _HAS_JSONSCHEMA = True
except ImportError:
    _HAS_JSONSCHEMA = False

pytestmark = pytest.mark.skipif(
    not _HAS_JSONSCHEMA,
    reason="jsonschema not installed",
)

from flowwarden.audit_pack import create_audit_pack


# ---------------------------------------------------------------------------
# Schema loading
# ---------------------------------------------------------------------------

_SCHEMA_PATH = (
    Path(__file__).parent.parent
    / "flowwarden" / "spec" / "schemas" / "v1" / "audit_pack_manifest.schema.json"
)


def _load_schema() -> dict:
    return json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _write_runlog(path: Path, run_id: str) -> None:
    events = [
        {"event": "run_start", "run_id": run_id, "policy_version": "test@v1", "ts": 1000.0},
        {"event": "run_end", "run_id": run_id, "graph_hash": "sha256:abc", "ts": 1001.0},
    ]
    with path.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")


def _write_attestation(path: Path, run_id: str) -> None:
    body = {
        "schema": "cyclonedx-ai/1.0-flowwarden",
        "run_id": run_id,
        "response_hash": "sha256:dead",
        "provenance_graph_hash": "sha256:beef",
        "policy_version": "test@v1",
        "label_inheritance": [],
        "policy_decisions": [],
        "signer": "did:key:flowwarden-test",
        "sig": "",
    }
    path.write_text(json.dumps(body, indent=2), encoding="utf-8")


def _read_manifest(pack_path: Path) -> dict:
    """Extract and parse manifest.json from the audit-pack tarball."""
    with tarfile.open(pack_path, "r:gz") as tf:
        member = tf.getmember("manifest.json")
        data = tf.extractfile(member).read()
    return json.loads(data)


def _validate(manifest: dict) -> None:
    schema = _load_schema()
    _jsonschema_validate(instance=manifest, schema=schema)


# ---------------------------------------------------------------------------
# Schema file itself
# ---------------------------------------------------------------------------

def test_schema_file_exists():
    assert _SCHEMA_PATH.exists(), f"Schema not found at {_SCHEMA_PATH}"


def test_schema_file_is_valid_json():
    schema = json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema.get("$schema") is not None


def test_schema_requires_manifest_key():
    schema = _load_schema()
    assert "manifest" in schema.get("required", [])


# ---------------------------------------------------------------------------
# create_audit_pack — manifest conforms to schema
# ---------------------------------------------------------------------------

def test_basic_audit_pack_manifest_validates(tmp_path: Path) -> None:
    run_id = "run-schema-01"
    _write_runlog(tmp_path / "run.runlog.jsonl", run_id)
    _write_attestation(tmp_path / "run.attestation.json", run_id)
    out = tmp_path / "pack.tar.gz"
    create_audit_pack(tmp_path, out)
    manifest = _read_manifest(out)
    _validate(manifest)  # must not raise


def test_manifest_schema_field_value(tmp_path: Path) -> None:
    run_id = "run-schema-02"
    _write_runlog(tmp_path / "r.runlog.jsonl", run_id)
    _write_attestation(tmp_path / "r.attestation.json", run_id)
    out = tmp_path / "pack.tar.gz"
    create_audit_pack(tmp_path, out)
    manifest = _read_manifest(out)
    assert manifest["manifest"]["schema"] == "flowwarden.audit_pack.v1"


def test_manifest_pack_id_is_uuid(tmp_path: Path) -> None:
    import re
    run_id = "run-schema-03"
    _write_runlog(tmp_path / "r.runlog.jsonl", run_id)
    _write_attestation(tmp_path / "r.attestation.json", run_id)
    out = tmp_path / "pack.tar.gz"
    create_audit_pack(tmp_path, out)
    manifest = _read_manifest(out)
    pack_id = manifest["manifest"]["pack_id"]
    uuid_re = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
    assert uuid_re.match(pack_id), f"pack_id {pack_id!r} is not a UUID"


def test_manifest_contents_have_sha256(tmp_path: Path) -> None:
    run_id = "run-schema-04"
    _write_runlog(tmp_path / "r.runlog.jsonl", run_id)
    _write_attestation(tmp_path / "r.attestation.json", run_id)
    out = tmp_path / "pack.tar.gz"
    create_audit_pack(tmp_path, out)
    manifest = _read_manifest(out)
    for entry in manifest["manifest"]["contents"]:
        assert "sha256" in entry, f"content entry missing sha256: {entry}"
        sha = entry["sha256"]
        # Accept both "sha256:<hex64>" and bare "<hex64>" formats
        hex_part = sha.replace("sha256:", "")
        assert len(hex_part) == 64, f"unexpected sha256 format: {sha!r}"


def test_manifest_runs_list(tmp_path: Path) -> None:
    run_id = "run-schema-05"
    _write_runlog(tmp_path / "r.runlog.jsonl", run_id)
    _write_attestation(tmp_path / "r.attestation.json", run_id)
    out = tmp_path / "pack.tar.gz"
    create_audit_pack(tmp_path, out)
    manifest = _read_manifest(out)
    runs = manifest["manifest"]["runs"]
    assert len(runs) == 1
    assert runs[0]["run_id"] == run_id
    # 'attestation' field is present (and non-null) when bundled
    assert runs[0].get("attestation") is not None


def test_manifest_without_attestation_validates(tmp_path: Path) -> None:
    run_id = "run-schema-06"
    _write_runlog(tmp_path / "r.runlog.jsonl", run_id)
    out = tmp_path / "pack.tar.gz"
    create_audit_pack(tmp_path, out, allow_missing_attestations=True)
    manifest = _read_manifest(out)
    _validate(manifest)


def test_schema_file_has_correct_schema_id():
    schema = _load_schema()
    assert "audit_pack_manifest" in schema.get("$id", "")


def test_schema_required_manifest_fields():
    schema = _load_schema()
    manifest_body = schema["$defs"]["manifest_body"]
    required = manifest_body.get("required", [])
    for field in ["schema", "pack_id", "created_at", "flowwarden_version", "runs", "contents"]:
        assert field in required, f"required field {field!r} missing from schema"
