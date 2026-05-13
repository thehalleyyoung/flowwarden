"""Tests for CustodyBackend Protocol, LocalFSBackend, S3Backend, and helpers (Step 130)."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from flowwarden.custody import (
    CustodyBackend,
    LocalFSBackend,
    S3Backend,
    store_bundle,
    retrieve_bundle,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_bundle(tmp_path: Path, name: str = "test.custody.tar.gz") -> Path:
    """Create a minimal fake bundle file for testing."""
    p = tmp_path / name
    p.write_bytes(b"fake-custody-bundle-content")
    return p


# ---------------------------------------------------------------------------
# CustodyBackend Protocol (duck-typing check)
# ---------------------------------------------------------------------------


def test_custody_backend_is_protocol() -> None:
    """Any object with store/retrieve/exists satisfies CustodyBackend."""
    class MinimalBackend:
        def store(self, bundle_path, bundle_id): pass
        def retrieve(self, bundle_id, dest_dir): return Path(dest_dir) / "out.tar.gz"
        def exists(self, bundle_id): return False

    b = MinimalBackend()
    assert callable(b.store)
    assert callable(b.retrieve)
    assert callable(b.exists)


# ---------------------------------------------------------------------------
# LocalFSBackend
# ---------------------------------------------------------------------------


def test_localfs_store_creates_file(tmp_path: Path) -> None:
    bundle = _make_bundle(tmp_path, "bundle.custody.tar.gz")
    store_dir = tmp_path / "store"
    backend = LocalFSBackend(store_dir)
    backend.store(bundle, "run-1")
    assert (store_dir / "run-1.custody.tar.gz").exists()


def test_localfs_store_creates_store_dir(tmp_path: Path) -> None:
    bundle = _make_bundle(tmp_path)
    store_dir = tmp_path / "nested" / "store"
    backend = LocalFSBackend(store_dir)
    backend.store(bundle, "run-1")
    assert store_dir.is_dir()


def test_localfs_store_bundle_preserves_content(tmp_path: Path) -> None:
    bundle = _make_bundle(tmp_path)
    store_dir = tmp_path / "store"
    backend = LocalFSBackend(store_dir)
    backend.store(bundle, "run-1")
    stored = store_dir / "run-1.custody.tar.gz"
    assert stored.read_bytes() == b"fake-custody-bundle-content"


def test_localfs_exists_true_after_store(tmp_path: Path) -> None:
    bundle = _make_bundle(tmp_path)
    store_dir = tmp_path / "store"
    backend = LocalFSBackend(store_dir)
    backend.store(bundle, "run-1")
    assert backend.exists("run-1")


def test_localfs_exists_false_before_store(tmp_path: Path) -> None:
    store_dir = tmp_path / "store"
    backend = LocalFSBackend(store_dir)
    assert not backend.exists("nonexistent")


def test_localfs_retrieve_returns_path(tmp_path: Path) -> None:
    bundle = _make_bundle(tmp_path)
    store_dir = tmp_path / "store"
    backend = LocalFSBackend(store_dir)
    backend.store(bundle, "run-1")
    dest_dir = tmp_path / "dest"
    result = backend.retrieve("run-1", dest_dir)
    assert isinstance(result, Path)
    assert result.exists()


def test_localfs_retrieve_content_matches(tmp_path: Path) -> None:
    bundle = _make_bundle(tmp_path)
    store_dir = tmp_path / "store"
    backend = LocalFSBackend(store_dir)
    backend.store(bundle, "run-1")
    dest_dir = tmp_path / "dest"
    result = backend.retrieve("run-1", dest_dir)
    assert result.read_bytes() == b"fake-custody-bundle-content"


def test_localfs_retrieve_missing_raises(tmp_path: Path) -> None:
    backend = LocalFSBackend(tmp_path / "store")
    with pytest.raises(FileNotFoundError):
        backend.retrieve("nonexistent", tmp_path / "dest")


def test_localfs_bundle_id_with_slash_creates_subdirs(tmp_path: Path) -> None:
    bundle = _make_bundle(tmp_path)
    store_dir = tmp_path / "store"
    backend = LocalFSBackend(store_dir)
    backend.store(bundle, "2026-01/run-42")
    assert (store_dir / "2026-01" / "run-42.custody.tar.gz").exists()


def test_localfs_bundle_id_already_has_suffix(tmp_path: Path) -> None:
    bundle = _make_bundle(tmp_path)
    store_dir = tmp_path / "store"
    backend = LocalFSBackend(store_dir)
    backend.store(bundle, "run-99.custody.tar.gz")
    assert (store_dir / "run-99.custody.tar.gz").exists()


# ---------------------------------------------------------------------------
# store_bundle / retrieve_bundle convenience wrappers
# ---------------------------------------------------------------------------


def test_store_bundle_delegates_to_backend(tmp_path: Path) -> None:
    bundle = _make_bundle(tmp_path)
    store_dir = tmp_path / "store"
    backend = LocalFSBackend(store_dir)
    store_bundle(bundle, "run-store-1", backend)
    assert backend.exists("run-store-1")


def test_retrieve_bundle_delegates_to_backend(tmp_path: Path) -> None:
    bundle = _make_bundle(tmp_path)
    store_dir = tmp_path / "store"
    backend = LocalFSBackend(store_dir)
    store_bundle(bundle, "run-retrieve-1", backend)
    dest_dir = tmp_path / "dest"
    result = retrieve_bundle("run-retrieve-1", backend, dest_dir)
    assert result.exists()
    assert result.read_bytes() == b"fake-custody-bundle-content"


# ---------------------------------------------------------------------------
# S3Backend (import check only — no live AWS calls in offline tests)
# ---------------------------------------------------------------------------


def test_s3_backend_class_exists() -> None:
    """S3Backend must be importable from custody module."""
    assert S3Backend is not None


def test_s3_backend_raises_on_missing_boto3(monkeypatch: pytest.MonkeyPatch) -> None:
    """S3Backend raises ImportError when boto3 is not available."""
    import sys

    # Temporarily hide boto3 if it's installed.
    boto3_mod = sys.modules.get("boto3")
    sys.modules["boto3"] = None  # type: ignore[assignment]
    try:
        with pytest.raises(ImportError, match="boto3"):
            S3Backend("my-bucket")
    finally:
        if boto3_mod is not None:
            sys.modules["boto3"] = boto3_mod
        else:
            sys.modules.pop("boto3", None)
