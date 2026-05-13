"""Tests for flowwarden.audit_pack (step 90).

All tests run offline and use only tmp_path (no network calls).
"""
from __future__ import annotations

import hashlib
import json
import tarfile
from pathlib import Path

import pytest

from flowwarden.audit_pack import (
    MANIFEST_SCHEMA,
    AuditPackResult,
    MissingAttestationError,
    create_audit_pack,
    open_audit_pack,
    verify_audit_pack,
)
from flowwarden.provenance.signing import SignerKey, verify_chain


# ── helpers ───────────────────────────────────────────────────────────────────


def _write_runlog(path: Path, run_id: str) -> None:
    """Write a minimal run log JSONL file."""
    events = [
        {"event": "run_start", "run_id": run_id, "policy_version": "test@v1", "ts": 1000.0},
        {"event": "run_end", "run_id": run_id, "graph_hash": "sha256:abc", "ts": 1001.0},
    ]
    with path.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")


def _write_attestation(path: Path, run_id: str) -> None:
    """Write a minimal attestation JSON file."""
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


def _write_policy(path: Path, content: str = 'forbid label(pii) flow_to sink(email);\n') -> None:
    path.write_text(content, encoding="utf-8")


def _write_calibration(path: Path) -> None:
    body = {"backend": "hashed-ngram", "threshold": 0.78, "recall": 0.95, "precision": 0.92}
    path.write_text(json.dumps(body), encoding="utf-8")


def _sha256_hex(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


# ── basic happy path ──────────────────────────────────────────────────────────


def test_create_audit_pack_basic(tmp_path: Path) -> None:
    """A directory with one run + attestation + policy + calibration round-trips correctly."""
    run_id = "run-abc-001"
    _write_runlog(tmp_path / "run-001.runlog.jsonl", run_id)
    _write_attestation(tmp_path / "run-001.attestation.json", run_id)
    _write_policy(tmp_path / "starter.fw")
    _write_calibration(tmp_path / "calibration.json")

    out = tmp_path / "pack.tar.gz"
    result = create_audit_pack(tmp_path, out)

    assert isinstance(result, AuditPackResult)
    assert result.pack_path == out
    assert out.exists()
    assert result.run_count == 1
    assert result.policy_count == 1
    assert result.calibration_count == 1
    assert result.orphan_attestation_count == 0
    assert result.signed is False


def test_tarball_contains_expected_files(tmp_path: Path) -> None:
    run_id = "run-xyz-002"
    _write_runlog(tmp_path / "run-002.runlog.jsonl", run_id)
    _write_attestation(tmp_path / "run-002.attestation.json", run_id)
    _write_policy(tmp_path / "policy.fw")

    out = tmp_path / "pack.tar.gz"
    create_audit_pack(tmp_path, out)

    with tarfile.open(out, "r:gz") as tf:
        names = tf.getnames()

    assert "manifest.json" in names
    assert any("run-002.runlog.jsonl" in n for n in names)
    assert any("run-002.attestation.json" in n for n in names)
    assert any("policy.fw" in n for n in names)


def test_manifest_schema_and_fields(tmp_path: Path) -> None:
    run_id = "run-meta-003"
    _write_runlog(tmp_path / "run-003.runlog.jsonl", run_id)
    _write_attestation(tmp_path / "run-003.attestation.json", run_id)

    out = tmp_path / "pack.tar.gz"
    create_audit_pack(tmp_path, out)

    manifest_doc = open_audit_pack(out)
    assert "manifest" in manifest_doc
    body = manifest_doc["manifest"]
    assert body["schema"] == MANIFEST_SCHEMA
    assert "pack_id" in body
    assert "created_at" in body
    assert "flowwarden_version" in body
    assert isinstance(body["runs"], list)
    assert len(body["runs"]) == 1
    assert body["runs"][0]["run_id"] == run_id
    assert body["runs"][0]["runlog"] is not None
    assert body["runs"][0]["attestation"] is not None


# ── sha256 integrity ──────────────────────────────────────────────────────────


def test_manifest_content_hashes_match(tmp_path: Path) -> None:
    """SHA-256 digests in the manifest must match actual file bytes in the tarball."""
    run_id = "run-hash-004"
    rl_path = tmp_path / "run-004.runlog.jsonl"
    _write_runlog(rl_path, run_id)
    att_path = tmp_path / "run-004.attestation.json"
    _write_attestation(att_path, run_id)

    out = tmp_path / "pack.tar.gz"
    create_audit_pack(tmp_path, out)

    manifest_doc = open_audit_pack(out)
    contents = {item["archive_path"]: item for item in manifest_doc["manifest"]["contents"]}

    with tarfile.open(out, "r:gz") as tf:
        for archive_path, meta in contents.items():
            member = tf.getmember(archive_path)
            data = tf.extractfile(member).read()  # type: ignore[union-attr]
            assert _sha256_hex(data) == meta["sha256"], (
                f"Hash mismatch for {archive_path}"
            )
            assert len(data) == meta["size_bytes"]


# ── signing & verification ────────────────────────────────────────────────────


def test_signed_pack_verifies(tmp_path: Path) -> None:
    run_id = "run-sign-005"
    _write_runlog(tmp_path / "run-005.runlog.jsonl", run_id)
    _write_attestation(tmp_path / "run-005.attestation.json", run_id)

    key = SignerKey.generate(seed=bytes(range(32)))
    out = tmp_path / "pack-signed.tar.gz"
    result = create_audit_pack(tmp_path, out, key=key)

    assert result.signed is True
    assert verify_audit_pack(out) is True


def test_unsigned_pack_fails_verification(tmp_path: Path) -> None:
    run_id = "run-nosign-006"
    _write_runlog(tmp_path / "run-006.runlog.jsonl", run_id)
    _write_attestation(tmp_path / "run-006.attestation.json", run_id)

    out = tmp_path / "pack-unsigned.tar.gz"
    create_audit_pack(tmp_path, out, key=None)

    assert verify_audit_pack(out) is False


def test_signature_chain_structure(tmp_path: Path) -> None:
    run_id = "run-chain-007"
    _write_runlog(tmp_path / "run-007.runlog.jsonl", run_id)
    _write_attestation(tmp_path / "run-007.attestation.json", run_id)

    key = SignerKey.generate(seed=b"\x42" * 32)
    out = tmp_path / "pack-chain.tar.gz"
    create_audit_pack(tmp_path, out, key=key)

    manifest_doc = open_audit_pack(out)
    chain = manifest_doc["signature_chain"]
    assert len(chain) == 1
    assert chain[0]["alg"] == "ed25519"
    assert chain[0]["signer"] == key.did
    assert chain[0]["sig"].startswith("ed25519:")
    assert chain[0]["prev"] is None

    # verify_chain from signing module must also pass
    assert verify_chain(manifest_doc["manifest"], chain) is True


# ── multiple runs ─────────────────────────────────────────────────────────────


def test_multiple_runs(tmp_path: Path) -> None:
    for i in range(3):
        rid = f"run-multi-{i:03d}"
        _write_runlog(tmp_path / f"run-{i:03d}.runlog.jsonl", rid)
        _write_attestation(tmp_path / f"run-{i:03d}.attestation.json", rid)

    out = tmp_path / "pack-multi.tar.gz"
    result = create_audit_pack(tmp_path, out)

    assert result.run_count == 3
    manifest_doc = open_audit_pack(out)
    assert len(manifest_doc["manifest"]["runs"]) == 3


# ── missing attestation ───────────────────────────────────────────────────────


def test_missing_attestation_raises_by_default(tmp_path: Path) -> None:
    _write_runlog(tmp_path / "run-noatt.runlog.jsonl", "run-no-att-008")

    out = tmp_path / "pack-noatt.tar.gz"
    with pytest.raises(MissingAttestationError, match="run-no-att-008"):
        create_audit_pack(tmp_path, out)


def test_missing_attestation_allowed(tmp_path: Path) -> None:
    _write_runlog(tmp_path / "run-noatt2.runlog.jsonl", "run-no-att-009")

    out = tmp_path / "pack-noatt2.tar.gz"
    result = create_audit_pack(tmp_path, out, allow_missing_attestations=True)
    assert result.run_count == 1

    manifest_doc = open_audit_pack(out)
    run_entry = manifest_doc["manifest"]["runs"][0]
    assert run_entry["run_id"] == "run-no-att-009"
    assert run_entry["attestation"] is None


# ── orphan attestations ───────────────────────────────────────────────────────


def test_orphan_attestation_included(tmp_path: Path) -> None:
    """An attestation with no matching run log is included as an orphan."""
    _write_attestation(tmp_path / "orphan.attestation.json", "run-orphan-010")

    out = tmp_path / "pack-orphan.tar.gz"
    # allow_missing_attestations doesn't gate orphan attestations
    result = create_audit_pack(tmp_path, out, allow_missing_attestations=True)

    assert result.orphan_attestation_count == 1
    manifest_doc = open_audit_pack(out)
    assert len(manifest_doc["manifest"]["orphan_attestations"]) == 1
    assert manifest_doc["manifest"]["orphan_attestations"][0]["run_id"] == "run-orphan-010"


# ── edge cases ────────────────────────────────────────────────────────────────


def test_empty_dir_raises(tmp_path: Path) -> None:
    out = tmp_path / "pack-empty.tar.gz"
    with pytest.raises(ValueError, match="No run logs or attestations"):
        create_audit_pack(tmp_path, out)


def test_not_a_directory_raises(tmp_path: Path) -> None:
    fake = tmp_path / "not_a_dir.txt"
    fake.write_text("hello")
    out = tmp_path / "pack-notdir.tar.gz"
    with pytest.raises(ValueError, match="is not a directory"):
        create_audit_pack(fake, out)


def test_symlinks_are_ignored(tmp_path: Path) -> None:
    """Symlinks in log_dir must not be included in the pack."""
    run_id = "run-sym-011"
    _write_runlog(tmp_path / "run-011.runlog.jsonl", run_id)
    _write_attestation(tmp_path / "run-011.attestation.json", run_id)

    # Create a symlink to the runlog (should be ignored)
    link = tmp_path / "run-011-link.runlog.jsonl"
    try:
        link.symlink_to(tmp_path / "run-011.runlog.jsonl")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not supported on this filesystem")

    out = tmp_path / "pack-sym.tar.gz"
    result = create_audit_pack(tmp_path, out)

    with tarfile.open(out, "r:gz") as tf:
        names = tf.getnames()
    # link should not appear in the tarball
    assert not any("run-011-link" in n for n in names)
    # but the real file should
    assert any("run-011.runlog.jsonl" in n for n in names)


def test_manifest_contents_sorted(tmp_path: Path) -> None:
    """The contents list in the manifest is sorted by archive_path."""
    for i in range(4):
        rid = f"run-sort-{i:03d}"
        _write_runlog(tmp_path / f"run-{i:03d}.runlog.jsonl", rid)
        _write_attestation(tmp_path / f"run-{i:03d}.attestation.json", rid)

    out = tmp_path / "pack-sort.tar.gz"
    create_audit_pack(tmp_path, out)

    manifest_doc = open_audit_pack(out)
    paths = [c["archive_path"] for c in manifest_doc["manifest"]["contents"]]
    assert paths == sorted(paths)


def test_archive_paths_are_relative(tmp_path: Path) -> None:
    """No archive path in the tarball should be absolute or contain '..'."""
    run_id = "run-paths-012"
    _write_runlog(tmp_path / "run-012.runlog.jsonl", run_id)
    _write_attestation(tmp_path / "run-012.attestation.json", run_id)

    out = tmp_path / "pack-paths.tar.gz"
    create_audit_pack(tmp_path, out)

    with tarfile.open(out, "r:gz") as tf:
        for member in tf.getmembers():
            assert not member.name.startswith("/"), f"Absolute path: {member.name}"
            assert ".." not in member.name.split("/"), f"'..' in path: {member.name}"


# ── calibration & policy only ─────────────────────────────────────────────────


def test_calibration_and_policy_included(tmp_path: Path) -> None:
    run_id = "run-cal-013"
    _write_runlog(tmp_path / "run-013.runlog.jsonl", run_id)
    _write_attestation(tmp_path / "run-013.attestation.json", run_id)
    _write_calibration(tmp_path / "calibration.json")
    _write_calibration(tmp_path / "calibration.jsonl")
    _write_policy(tmp_path / "starter.fw")
    _write_policy(tmp_path / "hipaa.fw")

    out = tmp_path / "pack-calipol.tar.gz"
    result = create_audit_pack(tmp_path, out)

    assert result.calibration_count == 2
    assert result.policy_count == 2

    with tarfile.open(out, "r:gz") as tf:
        names = tf.getnames()

    assert any("calibration" in n and n.startswith("calibration/") for n in names)
    assert any("starter.fw" in n for n in names)
    assert any("hipaa.fw" in n for n in names)


# ── CLI integration ───────────────────────────────────────────────────────────


def test_cli_audit_pack_basic(tmp_path: Path) -> None:
    """Smoke test the CLI create path via main()."""
    from flowwarden.cli import main

    run_id = "run-cli-014"
    _write_runlog(tmp_path / "run-014.runlog.jsonl", run_id)
    _write_attestation(tmp_path / "run-014.attestation.json", run_id)

    out = tmp_path / "cli-pack.tar.gz"
    rc = main([
        "audit-pack",
        str(tmp_path),
        "--output", str(out),
    ])
    assert rc == 0
    assert out.exists()


def test_cli_audit_pack_missing_attestation_error(tmp_path: Path) -> None:
    """CLI exits 1 when attestation is missing and flag not set."""
    from flowwarden.cli import main

    _write_runlog(tmp_path / "run-noatt.runlog.jsonl", "run-cli-noatt-015")
    out = tmp_path / "cli-noatt.tar.gz"
    rc = main([
        "audit-pack",
        str(tmp_path),
        "--output", str(out),
    ])
    assert rc == 1


def test_cli_audit_pack_signed_and_verify(tmp_path: Path) -> None:
    """CLI creates a signed pack then verifies it."""
    import json
    from flowwarden.cli import main
    from flowwarden.provenance.signing import SignerKey

    run_id = "run-cli-sign-016"
    _write_runlog(tmp_path / "run-016.runlog.jsonl", run_id)
    _write_attestation(tmp_path / "run-016.attestation.json", run_id)

    # Write a key file
    key = SignerKey.generate(seed=b"\x99" * 32)
    key_path = tmp_path / "test.key.json"
    key.to_keyfile(key_path)

    out = tmp_path / "signed.tar.gz"
    rc = main([
        "audit-pack",
        str(tmp_path),
        "--output", str(out),
        "--key", str(key_path),
        "--verify",
    ])
    assert rc == 0

    # Also test the verify subcommand
    rc2 = main(["audit-pack-verify", str(out)])
    assert rc2 == 0


def test_cli_audit_pack_open(tmp_path: Path) -> None:
    """audit-pack-open pretty-prints the manifest JSON to stdout."""
    import io
    from unittest.mock import patch
    from flowwarden.cli import main

    run_id = "run-cli-open-017"
    _write_runlog(tmp_path / "run-017.runlog.jsonl", run_id)
    _write_attestation(tmp_path / "run-017.attestation.json", run_id)

    out = tmp_path / "open-pack.tar.gz"
    rc = main(["audit-pack", str(tmp_path), "--output", str(out)])
    assert rc == 0
    assert out.exists()

    # Capture stdout
    captured = io.StringIO()
    with patch("sys.stdout", captured):
        rc2 = main(["audit-pack-open", str(out)])
    assert rc2 == 0

    text = captured.getvalue()
    doc = json.loads(text)
    assert "manifest" in doc
    manifest = doc["manifest"]
    assert manifest["schema"] == "flowwarden.audit_pack.v1"
    assert len(manifest["runs"]) == 1


def test_cli_audit_pack_open_missing_file(tmp_path: Path) -> None:
    """audit-pack-open exits 1 when the pack does not exist."""
    from flowwarden.cli import main

    rc = main(["audit-pack-open", str(tmp_path / "nonexistent.tar.gz")])
    assert rc == 1



# ── diff_audit_packs ──────────────────────────────────────────────────────────


def _make_pack(tmp_path: Path, run_ids: list, subdir: str) -> Path:
    """Create a pack directory and return the tar.gz path."""
    d = tmp_path / subdir
    d.mkdir()
    for run_id in run_ids:
        _write_runlog(d / f"{run_id}.runlog.jsonl", run_id)
        _write_attestation(d / f"{run_id}.attestation.json", run_id)
    out = tmp_path / f"{subdir}.tar.gz"
    create_audit_pack(d, out)
    return out


def test_diff_audit_packs_no_changes(tmp_path: Path) -> None:
    """Identical packs produce an empty diff."""
    from flowwarden.audit_pack import diff_audit_packs

    pack_a = _make_pack(tmp_path, ["run-001", "run-002"], "pack_a")
    pack_b = _make_pack(tmp_path, ["run-001", "run-002"], "pack_b")

    diff = diff_audit_packs(pack_a, pack_b)

    assert diff.added_runs == []
    assert diff.removed_runs == []
    assert diff.re_attested_runs == []
    assert diff.unchanged_runs == ["run-001", "run-002"]
    assert diff.is_empty()


def test_diff_audit_packs_added_and_removed(tmp_path: Path) -> None:
    """Runs present in only one pack are correctly classified."""
    from flowwarden.audit_pack import diff_audit_packs

    pack_a = _make_pack(tmp_path, ["run-001", "run-002"], "pack_a")
    pack_b = _make_pack(tmp_path, ["run-002", "run-003"], "pack_b")

    diff = diff_audit_packs(pack_a, pack_b)

    assert diff.added_runs == ["run-003"]
    assert diff.removed_runs == ["run-001"]
    assert diff.re_attested_runs == []
    assert diff.unchanged_runs == ["run-002"]
    assert not diff.is_empty()


def test_diff_audit_packs_re_attested(tmp_path: Path) -> None:
    """A run whose attestation digest changes is reported as re-attested."""
    from flowwarden.audit_pack import diff_audit_packs

    pack_a = _make_pack(tmp_path, ["run-001"], "pack_a")

    # Pack B has the same run_id but a different attestation body.
    d_b = tmp_path / "pack_b"
    d_b.mkdir()
    _write_runlog(d_b / "run-001.runlog.jsonl", "run-001")
    # Write an attestation with a slightly different field.
    body = {
        "schema": "cyclonedx-ai/1.0-flowwarden",
        "run_id": "run-001",
        "response_hash": "sha256:AAAA",
        "provenance_graph_hash": "sha256:BBBB",
        "policy_version": "test@v2",  # different from _write_attestation default
        "label_inheritance": [],
        "policy_decisions": [],
        "signer": "did:key:flowwarden-test",
        "sig": "",
    }
    (d_b / "run-001.attestation.json").write_text(json.dumps(body), encoding="utf-8")
    pack_b = tmp_path / "pack_b.tar.gz"
    create_audit_pack(d_b, pack_b)

    diff = diff_audit_packs(pack_a, pack_b)

    assert diff.added_runs == []
    assert diff.removed_runs == []
    assert len(diff.re_attested_runs) == 1
    entry = diff.re_attested_runs[0]
    assert entry["run_id"] == "run-001"
    assert entry["old_sha256"] != entry["new_sha256"]
    assert not diff.is_empty()


def test_diff_as_text_no_changes(tmp_path: Path) -> None:
    """as_text() says 'No differences.' for empty diff."""
    from flowwarden.audit_pack import diff_audit_packs

    pack_a = _make_pack(tmp_path, ["run-001"], "pack_a")
    pack_b = _make_pack(tmp_path, ["run-001"], "pack_b")

    diff = diff_audit_packs(pack_a, pack_b)
    text = diff.as_text()
    assert "No differences." in text


def test_diff_as_text_shows_added_removed(tmp_path: Path) -> None:
    """as_text() shows added/removed run labels."""
    from flowwarden.audit_pack import diff_audit_packs

    pack_a = _make_pack(tmp_path, ["run-001", "run-002"], "pack_a")
    pack_b = _make_pack(tmp_path, ["run-002", "run-003"], "pack_b")

    diff = diff_audit_packs(pack_a, pack_b)
    text = diff.as_text()
    assert "run-003" in text
    assert "run-001" in text
    assert "+" in text
    assert "-" in text


def test_cli_audit_pack_diff_no_changes(tmp_path: Path) -> None:
    """CLI audit-pack-diff exits 0 when packs are identical."""
    import io
    from unittest.mock import patch
    from flowwarden.cli import main

    pack_a = _make_pack(tmp_path, ["run-001", "run-002"], "pack_a")
    pack_b = _make_pack(tmp_path, ["run-001", "run-002"], "pack_b")

    captured = io.StringIO()
    with patch("sys.stdout", captured):
        rc = main(["audit-pack-diff", str(pack_a), str(pack_b)])
    assert rc == 0
    assert "No differences." in captured.getvalue()


def test_cli_audit_pack_diff_with_changes(tmp_path: Path) -> None:
    """CLI audit-pack-diff exits 1 when packs differ."""
    from flowwarden.cli import main

    pack_a = _make_pack(tmp_path, ["run-001", "run-002"], "pack_a")
    pack_b = _make_pack(tmp_path, ["run-002", "run-003"], "pack_b")

    rc = main(["audit-pack-diff", str(pack_a), str(pack_b)])
    assert rc == 1


def test_cli_audit_pack_diff_json_mode(tmp_path: Path) -> None:
    """CLI audit-pack-diff --json emits valid JSON."""
    import io
    from unittest.mock import patch
    from flowwarden.cli import main

    pack_a = _make_pack(tmp_path, ["run-001", "run-002"], "pack_a")
    pack_b = _make_pack(tmp_path, ["run-002", "run-003"], "pack_b")

    captured = io.StringIO()
    with patch("sys.stdout", captured):
        rc = main(["audit-pack-diff", str(pack_a), str(pack_b), "--json"])
    assert rc == 1  # differences found

    doc = json.loads(captured.getvalue())
    assert "added_runs" in doc
    assert "removed_runs" in doc
    assert "re_attested_runs" in doc
    assert "unchanged_runs" in doc
    assert doc["added_runs"] == ["run-003"]
    assert doc["removed_runs"] == ["run-001"]
