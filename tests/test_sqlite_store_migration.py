"""Tests for SqliteStore.migrate() — upgrading v0 → v1 schema.

All tests are fully offline (no network, no filesystem outside tmp_path).
"""
from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from flowwarden.provenance.store import (
    PROVENANCE_GRAPH_SCHEMA_VERSION,
    SQLITE_STORE_SCHEMA_VERSION,
    ContentMismatchError,
    ObjectNotFoundError,
    ProvenanceStore,
    SchemaMigrationError,
    SqliteStore,
)
from flowwarden.provenance.graph import ProvenanceGraph, ProvenanceNode, ProvenanceEdge
from flowwarden.labels import Label, LabelSet


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_v0_db(path: Path) -> None:
    """Create a v0 (no metadata table, no blob_format column) SQLite database."""
    conn = sqlite3.connect(str(path))
    conn.execute(
        "CREATE TABLE objects (cid TEXT PRIMARY KEY, data BLOB NOT NULL)"
    )
    conn.commit()
    conn.close()


def _make_v0_db_with_data(path: Path) -> list[tuple[str, bytes]]:
    """Create a v0 db pre-populated with one serialised provenance-graph blob."""
    import hashlib, json

    blob = json.dumps(
        {
            "schema_version": "1.0",
            "object_type": "flowwarden.provenance.graph",
            "run_id": "run-v0-test",
            "nodes": [],
            "edges": [],
            "label_inheritance": [],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    cid = "sha256:" + hashlib.sha256(blob).hexdigest()

    conn = sqlite3.connect(str(path))
    conn.execute(
        "CREATE TABLE objects (cid TEXT PRIMARY KEY, data BLOB NOT NULL)"
    )
    conn.execute("INSERT INTO objects (cid, data) VALUES (?, ?)", (cid, blob))
    conn.commit()
    conn.close()
    return [(cid, blob)]


def _simple_graph(run_id: str = "test-run") -> ProvenanceGraph:
    g = ProvenanceGraph(run_id=run_id)
    n = ProvenanceNode(
        id="n1",
        kind="input",
        name="source",
        labels_in=LabelSet(),
        labels_out=LabelSet({Label("pii")}),
    )
    g.add_node(n)
    return g


# ---------------------------------------------------------------------------
# Schema version detection
# ---------------------------------------------------------------------------

class TestSchemaVersion:
    def test_fresh_in_memory_is_v1(self):
        store = SqliteStore(":memory:")
        assert store.schema_version() == SQLITE_STORE_SCHEMA_VERSION

    def test_v0_db_detected(self, tmp_path):
        db_path = tmp_path / "store.db"
        _make_v0_db(db_path)
        store = SqliteStore(db_path, auto_migrate=False)
        assert store.schema_version() == 0
        store.close()

    def test_v1_db_detected(self, tmp_path):
        db_path = tmp_path / "store.db"
        store = SqliteStore(db_path, auto_migrate=True)
        assert store.schema_version() == SQLITE_STORE_SCHEMA_VERSION
        store.close()


# ---------------------------------------------------------------------------
# migrate() correctness
# ---------------------------------------------------------------------------

class TestMigrate:
    def test_migrate_v0_to_v1_creates_metadata_table(self, tmp_path):
        db_path = tmp_path / "store.db"
        _make_v0_db(db_path)

        store = SqliteStore(db_path, auto_migrate=False)
        assert store.schema_version() == 0

        store.migrate()
        assert store.schema_version() == SQLITE_STORE_SCHEMA_VERSION
        store.close()

    def test_migrate_adds_blob_format_column(self, tmp_path):
        db_path = tmp_path / "store.db"
        _make_v0_db(db_path)

        store = SqliteStore(db_path, auto_migrate=False)
        store.migrate()

        cols = {
            row[1]
            for row in store._conn.execute("PRAGMA table_info(objects)")
        }
        assert "blob_format" in cols
        store.close()

    def test_migrate_records_provenance_schema_version(self, tmp_path):
        db_path = tmp_path / "store.db"
        _make_v0_db(db_path)

        store = SqliteStore(db_path, auto_migrate=False)
        store.migrate()

        row = store._conn.execute(
            "SELECT value FROM store_metadata WHERE key='provenance_graph_schema_version'"
        ).fetchone()
        assert row is not None
        assert row[0] == PROVENANCE_GRAPH_SCHEMA_VERSION
        store.close()

    def test_migrate_preserves_existing_objects(self, tmp_path):
        db_path = tmp_path / "store.db"
        pre_existing = _make_v0_db_with_data(db_path)
        cid, blob = pre_existing[0]

        store = SqliteStore(db_path, auto_migrate=False)
        store.migrate()

        # The pre-existing row should still be readable.
        assert store.has(cid)
        assert store.read(cid) == blob
        store.close()

    def test_migrate_is_idempotent(self, tmp_path):
        db_path = tmp_path / "store.db"
        _make_v0_db(db_path)

        store = SqliteStore(db_path, auto_migrate=False)
        store.migrate()
        store.migrate()  # second call must be a no-op
        assert store.schema_version() == SQLITE_STORE_SCHEMA_VERSION
        store.close()

    def test_auto_migrate_on_open(self, tmp_path):
        db_path = tmp_path / "store.db"
        _make_v0_db(db_path)

        # auto_migrate=True (default) should silently upgrade.
        store = SqliteStore(db_path, auto_migrate=True)
        assert store.schema_version() == SQLITE_STORE_SCHEMA_VERSION
        store.close()

    def test_migrate_raises_on_future_version(self, tmp_path):
        """A db with schema_version > current must raise SchemaMigrationError."""
        db_path = tmp_path / "store.db"

        # Build a v1 db, then manually bump the version to something future.
        store = SqliteStore(db_path, auto_migrate=True)
        future_version = SQLITE_STORE_SCHEMA_VERSION + 1
        store._conn.execute(
            "INSERT OR REPLACE INTO store_metadata (key, value) VALUES "
            "('schema_version', ?)",
            (str(future_version),),
        )
        store._conn.commit()
        store.close()

        # Opening without auto_migrate then calling migrate should raise.
        store2 = SqliteStore.__new__(SqliteStore)
        store2.path = str(db_path)
        store2._conn = sqlite3.connect(str(db_path), isolation_level=None)
        # Don't call migrate in __init__; reproduce the open logic manually.
        with pytest.raises(SchemaMigrationError, match="newer than"):
            store2.migrate()
        store2._conn.close()


# ---------------------------------------------------------------------------
# Full round-trip through ProvenanceStore.open_sqlite
# ---------------------------------------------------------------------------

class TestSqliteStoreRoundTrip:
    def test_put_and_get_in_memory(self):
        pstore = ProvenanceStore.open_sqlite(":memory:")
        g = _simple_graph()
        cid = pstore.put(g)
        g2 = pstore.get(cid)
        assert g2.run_id == g.run_id
        assert len(g2.nodes) == 1

    def test_put_and_get_on_disk(self, tmp_path):
        db_path = tmp_path / "store.db"
        pstore = ProvenanceStore.open_sqlite(db_path)
        g = _simple_graph("disk-run")
        cid = pstore.put(g)

        # Re-open and verify persistence.
        pstore2 = ProvenanceStore.open_sqlite(db_path)
        assert pstore2.has(cid)
        g2 = pstore2.get(cid)
        assert g2.run_id == "disk-run"

    def test_put_is_idempotent(self):
        pstore = ProvenanceStore.open_sqlite(":memory:")
        g = _simple_graph()
        cid1 = pstore.put(g)
        cid2 = pstore.put(g)
        assert cid1 == cid2
        assert len(pstore) == 1

    def test_v0_db_auto_migrated_on_open_sqlite(self, tmp_path):
        db_path = tmp_path / "store.db"
        _make_v0_db(db_path)

        pstore = ProvenanceStore.open_sqlite(db_path, auto_migrate=True)
        # After migration we can write new objects.
        g = _simple_graph("post-migration")
        cid = pstore.put(g)
        assert pstore.has(cid)

    def test_not_found_raises(self):
        pstore = ProvenanceStore.open_sqlite(":memory:")
        fake_cid = "sha256:" + "a" * 64
        with pytest.raises(ObjectNotFoundError):
            pstore.get(fake_cid)

    def test_context_manager(self, tmp_path):
        db_path = tmp_path / "ctx.db"
        with SqliteStore(db_path) as store:
            assert store.schema_version() == SQLITE_STORE_SCHEMA_VERSION
        # After __exit__ the connection is closed; further use should raise.
        with pytest.raises(Exception):
            store.has("sha256:" + "0" * 64)


# ---------------------------------------------------------------------------
# Metadata table contents
# ---------------------------------------------------------------------------

class TestMetadataTable:
    def test_object_type_recorded(self, tmp_path):
        store = SqliteStore(tmp_path / "s.db")
        row = store._conn.execute(
            "SELECT value FROM store_metadata WHERE key='object_type'"
        ).fetchone()
        assert row is not None
        assert row[0] == "flowwarden.provenance.graph"
        store.close()

    def test_schema_version_recorded(self, tmp_path):
        store = SqliteStore(tmp_path / "s.db")
        row = store._conn.execute(
            "SELECT value FROM store_metadata WHERE key='schema_version'"
        ).fetchone()
        assert row is not None
        assert int(row[0]) == SQLITE_STORE_SCHEMA_VERSION
        store.close()
