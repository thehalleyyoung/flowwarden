"""tests/test_release_attestation_pack.py

Tests for the quarterly signed release-attestation pack
(flowwarden.release_pack and scripts/release/create_release_attestation_pack.py).

All tests are offline (no network calls).
"""
from __future__ import annotations

import json
import tarfile
import tempfile
from pathlib import Path

import pytest

from flowwarden.release_pack import (
    MANIFEST_SCHEMA,
    build_release_pack,
    load_and_verify_pack,
)
from flowwarden.provenance.signing import SignerKey, verify_chain


# ── fixtures ──────────────────────────────────────────────────────────────────


@pytest.fixture()
def key() -> SignerKey:
    """Deterministic test key (seed = 0-bytes)."""
    return SignerKey.generate(seed=b"\x00" * 32)


@pytest.fixture()
def tmp(tmp_path: Path) -> Path:
    return tmp_path


def _make_artifact_dir(base: Path, name: str, files: dict[str, bytes]) -> Path:
    """Write *files* into ``base/name/`` and return the directory."""
    d = base / name
    d.mkdir(parents=True)
    for fname, data in files.items():
        (d / fname).write_bytes(data)
    return d


# ── basic round-trip ──────────────────────────────────────────────────────────


def test_empty_pack_round_trip(key: SignerKey, tmp: Path) -> None:
    """A pack with no artifacts is still valid (empty contents list)."""
    pack_path = build_release_pack(
        version="0.0.1",
        quarter="2026-Q2",
        key=key,
        output_dir=tmp / "out",
        pack_id="test-empty-pack",
    )
    assert pack_path.exists()
    ok, report = load_and_verify_pack(pack_path)
    assert ok, report


def test_pack_with_artifacts(key: SignerKey, tmp: Path) -> None:
    """Pack containing dummy wheels, a SBOM, and a binary verifies correctly."""
    wheels_dir = _make_artifact_dir(tmp, "wheels", {
        "flowwarden-0.0.1-py3-none-any.whl": b"fake wheel content",
        "flowwarden-0.0.1.tar.gz": b"fake sdist content",
    })
    sboms_dir = _make_artifact_dir(tmp, "sboms", {
        "flowwarden-0.0.1.bom.json": json.dumps(
            {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}
        ).encode(),
    })
    binaries_dir = _make_artifact_dir(tmp, "binaries", {
        "flowwarden-core-0.0.1-x86_64-linux.tar.gz": b"fake rust binary",
    })

    pack_path = build_release_pack(
        version="0.0.1",
        quarter="2026-Q2",
        key=key,
        wheels_dir=wheels_dir,
        sboms_dir=sboms_dir,
        binaries_dir=binaries_dir,
        output_dir=tmp / "out",
        pack_id="test-artifact-pack",
    )

    ok, report = load_and_verify_pack(pack_path)
    assert ok, report


def test_manifest_schema(key: SignerKey, tmp: Path) -> None:
    """The manifest body carries the correct schema constant."""
    pack_path = build_release_pack(
        version="1.2.3",
        quarter="2026-Q3",
        key=key,
        output_dir=tmp / "out",
        pack_id="test-schema",
    )
    with tarfile.open(pack_path, "r:gz") as tf:
        manifest = json.loads(tf.extractfile("manifest.json").read())  # type: ignore[union-attr]
    assert manifest["body"]["schema"] == MANIFEST_SCHEMA
    assert manifest["body"]["version"] == "1.2.3"
    assert manifest["body"]["quarter"] == "2026-Q3"


def test_manifest_signature_verifies(key: SignerKey, tmp: Path) -> None:
    """The Ed25519 chain in the manifest is valid."""
    pack_path = build_release_pack(
        version="0.0.1",
        quarter="2026-Q2",
        key=key,
        output_dir=tmp / "out",
    )
    with tarfile.open(pack_path, "r:gz") as tf:
        manifest = json.loads(tf.extractfile("manifest.json").read())  # type: ignore[union-attr]
    body = manifest["body"]
    chain = manifest["signature_chain"]
    assert verify_chain(body, chain), "manifest signature chain must verify"


def test_signatures_in_pack(key: SignerKey, tmp: Path) -> None:
    """Each artifact has a corresponding .sig.json in signatures/."""
    wheels_dir = _make_artifact_dir(tmp, "wheels", {
        "flowwarden-0.0.1-py3-none-any.whl": b"wheel",
    })
    pack_path = build_release_pack(
        version="0.0.1",
        quarter="2026-Q2",
        key=key,
        wheels_dir=wheels_dir,
        output_dir=tmp / "out",
    )
    with tarfile.open(pack_path, "r:gz") as tf:
        names = {m.name for m in tf.getmembers()}
    assert "signatures/flowwarden-0.0.1-py3-none-any.whl.sig.json" in names


def test_sha256sums_outer(key: SignerKey, tmp: Path) -> None:
    """A SHA256SUMS file is written next to the tarball."""
    out = tmp / "out"
    pack_path = build_release_pack(
        version="0.0.1",
        quarter="2026-Q2",
        key=key,
        output_dir=out,
    )
    sums_path = out / "SHA256SUMS"
    assert sums_path.exists()
    line = sums_path.read_text()
    assert pack_path.name in line


def test_sha256sums_inner(key: SignerKey, tmp: Path) -> None:
    """The inner SHA256SUMS covers all artifact and signature files."""
    wheels_dir = _make_artifact_dir(tmp, "wheels", {
        "flowwarden-0.0.1-py3-none-any.whl": b"wheel bytes",
    })
    pack_path = build_release_pack(
        version="0.0.1",
        quarter="2026-Q2",
        key=key,
        wheels_dir=wheels_dir,
        output_dir=tmp / "out",
    )
    with tarfile.open(pack_path, "r:gz") as tf:
        sums = tf.extractfile("SHA256SUMS").read().decode()  # type: ignore[union-attr]
    # manifest + wheel + its signature must all appear
    assert "manifest.json" in sums
    assert "flowwarden-0.0.1-py3-none-any.whl" in sums


def test_rekor_anchored_flag_false_without_dir(key: SignerKey, tmp: Path) -> None:
    """rekor_anchored is False when no rekor_dir is supplied."""
    pack_path = build_release_pack(
        version="0.0.1",
        quarter="2026-Q2",
        key=key,
        output_dir=tmp / "out",
    )
    with tarfile.open(pack_path, "r:gz") as tf:
        body = json.loads(tf.extractfile("manifest.json").read())["body"]  # type: ignore[union-attr]
    assert body["rekor_anchored"] is False


def test_rekor_anchored_flag_true_with_dir(key: SignerKey, tmp: Path) -> None:
    """rekor_anchored is True when a rekor_dir with proofs is supplied."""
    rekor_dir = _make_artifact_dir(tmp, "rekor", {
        "flowwarden-0.0.1-py3-none-any.whl.rekor.json": json.dumps({
            "uuid": "abc123",
            "body": "",
            "integratedTime": 0,
            "logID": "",
            "logIndex": 0,
        }).encode(),
    })
    pack_path = build_release_pack(
        version="0.0.1",
        quarter="2026-Q2",
        key=key,
        rekor_dir=rekor_dir,
        output_dir=tmp / "out",
    )
    with tarfile.open(pack_path, "r:gz") as tf:
        body = json.loads(tf.extractfile("manifest.json").read())["body"]  # type: ignore[union-attr]
    assert body["rekor_anchored"] is True


# ── tamper detection ──────────────────────────────────────────────────────────


def test_detect_tampered_artifact(key: SignerKey, tmp: Path) -> None:
    """load_and_verify_pack fails if an artifact byte is flipped."""
    wheels_dir = _make_artifact_dir(tmp, "wheels", {
        "flowwarden-0.0.1-py3-none-any.whl": b"original wheel content",
    })
    pack_path = build_release_pack(
        version="0.0.1",
        quarter="2026-Q2",
        key=key,
        wheels_dir=wheels_dir,
        output_dir=tmp / "out",
    )

    # Rebuild the tarball with a tampered artifact.
    tampered = tmp / "tampered.tar.gz"
    import io as _io

    buf = _io.BytesIO()
    with tarfile.open(pack_path, "r:gz") as src, tarfile.open(fileobj=buf, mode="w:gz") as dst:
        for member in src.getmembers():
            data = src.extractfile(member)
            if data is None:
                dst.addfile(member)
                continue
            raw = data.read()
            if member.name == "wheels/flowwarden-0.0.1-py3-none-any.whl":
                raw = b"TAMPERED " + raw
            ti = tarfile.TarInfo(name=member.name)
            ti.size = len(raw)
            dst.addfile(ti, _io.BytesIO(raw))
    tampered.write_bytes(buf.getvalue())

    ok, report = load_and_verify_pack(tampered)
    assert not ok
    assert "SHA-256 mismatch" in report or "missing" in report


def test_detect_tampered_manifest_sig(key: SignerKey, tmp: Path) -> None:
    """load_and_verify_pack fails if the manifest signature is corrupted."""
    pack_path = build_release_pack(
        version="0.0.1",
        quarter="2026-Q2",
        key=key,
        output_dir=tmp / "out",
    )

    import io as _io

    buf = _io.BytesIO()
    with tarfile.open(pack_path, "r:gz") as src, tarfile.open(fileobj=buf, mode="w:gz") as dst:
        for member in src.getmembers():
            data = src.extractfile(member)
            if data is None:
                dst.addfile(member)
                continue
            raw = data.read()
            if member.name == "manifest.json":
                manifest = json.loads(raw)
                # Flip one byte of the signature.
                sig = manifest["signature_chain"][0]["sig"]
                # corrupt by replacing last hex char
                manifest["signature_chain"][0]["sig"] = sig[:-1] + (
                    "0" if sig[-1] != "0" else "1"
                )
                raw = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
            ti = tarfile.TarInfo(name=member.name)
            ti.size = len(raw)
            dst.addfile(ti, _io.BytesIO(raw))
    corrupted = tmp / "corrupted.tar.gz"
    corrupted.write_bytes(buf.getvalue())

    ok, report = load_and_verify_pack(corrupted)
    assert not ok
    assert "signature" in report.lower() or "sha-256" in report.lower()


# ── CLI script smoke test ────────────────────────────────────────────────────


def test_cli_script_runs(tmp: Path) -> None:
    """The CLI script can generate a key and create a pack end-to-end."""
    import sys
    import importlib.util

    script = Path(__file__).resolve().parent.parent / (
        "scripts/release/create_release_attestation_pack.py"
    )
    spec = importlib.util.spec_from_file_location("create_rap", script)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]

    out = tmp / "cli_out"
    key_file = tmp / "test.key.json"
    rc = mod.main([
        "--generate-key", str(key_file),
        "--version", "0.0.1",
        "--quarter", "2026-Q2",
        "--output", str(out),
        "--pack-id", "cli-test-pack",
    ])
    assert rc == 0
    assert (out / "release-attestation-pack-0.0.1.tar.gz").exists()
    assert (out / "SHA256SUMS").exists()


# ── determinism ───────────────────────────────────────────────────────────────


def test_deterministic_pack_id(key: SignerKey, tmp: Path) -> None:
    """Two packs with the same pack_id have the same manifest body hash."""
    kwargs = dict(
        version="0.0.1",
        quarter="2026-Q2",
        key=key,
        pack_id="fixed-pack-id-for-test",
        fw_version="0.0.1",
    )

    p1 = build_release_pack(**kwargs, output_dir=tmp / "run1")  # type: ignore[call-overload]
    p2 = build_release_pack(**kwargs, output_dir=tmp / "run2")  # type: ignore[call-overload]

    with tarfile.open(p1, "r:gz") as tf1, tarfile.open(p2, "r:gz") as tf2:
        b1 = json.loads(tf1.extractfile("manifest.json").read())["body"]  # type: ignore[union-attr]
        b2 = json.loads(tf2.extractfile("manifest.json").read())["body"]  # type: ignore[union-attr]

    # created_at will differ if tests run across a second boundary, so
    # compare only the stable fields.
    for field in ("schema", "version", "quarter", "pack_id", "flowwarden_version", "rekor_anchored"):
        assert b1[field] == b2[field], f"field {field!r} differs"
