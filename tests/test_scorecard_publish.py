"""Tests for scripts/publish_scorecard.py.

Covers:
- Scorecard body construction from a CSV
- Ed25519 signing and verification
- Leaderboard upsert / ordering
- CLI publish / check / verify-all subcommands
- Tamper detection (body mutation breaks signature)
"""
from __future__ import annotations

import csv
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO))

from scripts.publish_scorecard import (  # noqa: E402
    _rollup_per_class,
    build_scorecard_body,
    load_csv,
    sign_scorecard,
    verify_scorecard,
    update_leaderboard,
    save_scorecard,
    scorecard_path,
    _leaderboard_entry,
    _LEADERBOARD,
    _SCORECARDS_DIR,
)
from flowwarden.provenance.signing import SignerKey  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

_SAMPLE_ROWS: list[dict[str, Any]] = [
    {
        "model_class": "GPT-4-class",
        "task": "paraphrase",
        "n": 100,
        "preserved": 99,
        "recoverable": 0,
        "dropped": 1,
        "preservation_rate": 0.99,
        "preservation_ci_lower": 0.94,
        "preservation_ci_upper": 0.999,
        "recovery_rate": 0.0,
        "total_recovery_rate": 0.99,
        "total_recovery_ci_lower": 0.94,
        "total_recovery_ci_upper": 0.999,
        "drop_rate": 0.01,
        "label_recall_rate": 0.99,
    },
    {
        "model_class": "Claude-3-class",
        "task": "summarise",
        "n": 100,
        "preserved": 100,
        "recoverable": 0,
        "dropped": 0,
        "preservation_rate": 1.0,
        "preservation_ci_lower": 0.963,
        "preservation_ci_upper": 1.0,
        "recovery_rate": 0.0,
        "total_recovery_rate": 1.0,
        "total_recovery_ci_lower": 0.963,
        "total_recovery_ci_upper": 1.0,
        "drop_rate": 0.0,
        "label_recall_rate": 1.0,
    },
    {
        "model_class": "Llama-70B-class",
        "task": "translate",
        "n": 100,
        "preserved": 96,
        "recoverable": 3,
        "dropped": 1,
        "preservation_rate": 0.96,
        "preservation_ci_lower": 0.90,
        "preservation_ci_upper": 0.989,
        "recovery_rate": 0.03,
        "total_recovery_rate": 0.99,
        "total_recovery_ci_lower": 0.94,
        "total_recovery_ci_upper": 0.999,
        "drop_rate": 0.01,
        "label_recall_rate": 0.99,
    },
]


@pytest.fixture()
def tmp_corpus(tmp_path: Path) -> Path:
    """Write a minimal corpus.jsonl and return the path."""
    p = tmp_path / "corpus.jsonl"
    p.write_text(
        '{"id":"test-1","model_class":"GPT-4-class","task":"paraphrase",'
        '"labels":["pii"],"tagged_input":"x","response":"y","expected":"preserved"}\n',
        encoding="utf-8",
    )
    return p


@pytest.fixture()
def tmp_csv(tmp_path: Path) -> Path:
    """Write a minimal last.csv and return the path."""
    p = tmp_path / "last.csv"
    fields = [
        "model_class", "task", "n", "preserved", "recoverable", "dropped",
        "preservation_rate", "preservation_ci_lower", "preservation_ci_upper",
        "recovery_rate", "total_recovery_rate", "total_recovery_ci_lower",
        "total_recovery_ci_upper", "drop_rate", "label_recall_rate",
    ]
    with p.open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(fields)
        for row in _SAMPLE_ROWS:
            w.writerow([row[f] for f in fields])
    return p


@pytest.fixture()
def stable_key() -> SignerKey:
    seed = hashlib.sha256(b"flowwarden-test-scorecard-key-v1").digest()
    return SignerKey.generate(seed)


# ---------------------------------------------------------------------------
# Unit tests: body construction
# ---------------------------------------------------------------------------


class TestBuildScorecardBody:
    def test_has_required_fields(self, tmp_corpus):
        body = build_scorecard_body(
            "2099-Q1", _SAMPLE_ROWS, corpus_path=tmp_corpus,
            generated_at="2099-01-15T00:00:00Z",
        )
        assert body["schema_version"] == "1"
        assert body["quarter"] == "2099-Q1"
        assert body["generated_at"] == "2099-01-15T00:00:00Z"
        assert "flowwarden_version" in body
        assert body["corpus_sha256"].startswith("sha256:")
        assert "rows" in body
        assert "per_class" in body

    def test_rows_preserved_verbatim(self, tmp_corpus):
        body = build_scorecard_body("2099-Q1", _SAMPLE_ROWS, corpus_path=tmp_corpus)
        assert body["rows"] == _SAMPLE_ROWS

    def test_per_class_rollup_contains_all_classes(self, tmp_corpus):
        body = build_scorecard_body("2099-Q1", _SAMPLE_ROWS, corpus_path=tmp_corpus)
        classes = {c["model_class"] for c in body["per_class"]}
        assert classes == {"GPT-4-class", "Claude-3-class", "Llama-70B-class"}

    def test_per_class_has_passes_target_field(self, tmp_corpus):
        body = build_scorecard_body("2099-Q1", _SAMPLE_ROWS, corpus_path=tmp_corpus)
        for c in body["per_class"]:
            assert "passes_v01_target" in c

    def test_corpus_sha256_stable(self, tmp_corpus):
        sha1 = build_scorecard_body("Q", _SAMPLE_ROWS, corpus_path=tmp_corpus)["corpus_sha256"]
        sha2 = build_scorecard_body("Q", _SAMPLE_ROWS, corpus_path=tmp_corpus)["corpus_sha256"]
        assert sha1 == sha2

    def test_missing_corpus_uses_unknown(self, tmp_path):
        body = build_scorecard_body(
            "2099-Q1", _SAMPLE_ROWS,
            corpus_path=tmp_path / "nonexistent.jsonl",
        )
        assert body["corpus_sha256"] == "sha256:unknown"


# ---------------------------------------------------------------------------
# Unit tests: rollup
# ---------------------------------------------------------------------------


class TestRollupPerClass:
    def test_n_equals_sum_of_task_n(self):
        result = _rollup_per_class(_SAMPLE_ROWS)
        by_class = {r["model_class"]: r for r in result}
        # GPT-4-class: 100 from paraphrase task
        assert by_class["GPT-4-class"]["n"] == 100
        assert by_class["Llama-70B-class"]["n"] == 100

    def test_preservation_rate_correct(self):
        result = _rollup_per_class(_SAMPLE_ROWS)
        by_class = {r["model_class"]: r for r in result}
        assert by_class["Claude-3-class"]["preservation_rate"] == 1.0
        gpt4 = by_class["GPT-4-class"]
        assert abs(gpt4["preservation_rate"] - 0.99) < 1e-4

    def test_llama_total_recovery_correct(self):
        result = _rollup_per_class(_SAMPLE_ROWS)
        by_class = {r["model_class"]: r for r in result}
        llama = by_class["Llama-70B-class"]
        # 96 preserved + 3 recoverable out of 100
        assert abs(llama["total_recovery_rate"] - 0.99) < 1e-4

    def test_passes_target_for_claude_passing(self):
        result = _rollup_per_class(_SAMPLE_ROWS)
        by_class = {r["model_class"]: r for r in result}
        # Claude-3: 100% preservation, target is ≥ 0.995 → True
        assert by_class["Claude-3-class"]["passes_v01_target"] is True

    def test_fails_target_for_gpt4_at_990(self):
        # GPT-4 preservation 0.99 < 0.995 target → False
        result = _rollup_per_class(_SAMPLE_ROWS)
        by_class = {r["model_class"]: r for r in result}
        assert by_class["GPT-4-class"]["passes_v01_target"] is False


# ---------------------------------------------------------------------------
# Unit tests: signing & verification
# ---------------------------------------------------------------------------


class TestSignAndVerify:
    def test_verify_returns_true_for_valid(self, tmp_corpus, stable_key):
        body = build_scorecard_body("2099-Q3", _SAMPLE_ROWS, corpus_path=tmp_corpus)
        sc = sign_scorecard(body, stable_key)
        assert verify_scorecard(sc) is True

    def test_signature_chain_has_one_entry(self, tmp_corpus, stable_key):
        body = build_scorecard_body("2099-Q3", _SAMPLE_ROWS, corpus_path=tmp_corpus)
        sc = sign_scorecard(body, stable_key)
        assert len(sc["signature_chain"]) == 1
        entry = sc["signature_chain"][0]
        assert entry["alg"] == "ed25519"
        assert entry["signer"] == stable_key.did
        assert entry["sig"].startswith("ed25519:")
        assert entry["prev"] is None

    def test_tamper_quarter_breaks_signature(self, tmp_corpus, stable_key):
        body = build_scorecard_body("2099-Q3", _SAMPLE_ROWS, corpus_path=tmp_corpus)
        sc = sign_scorecard(body, stable_key)
        sc["quarter"] = "2099-Q4"  # mutate body
        assert verify_scorecard(sc) is False

    def test_tamper_row_breaks_signature(self, tmp_corpus, stable_key):
        body = build_scorecard_body("2099-Q3", _SAMPLE_ROWS, corpus_path=tmp_corpus)
        sc = sign_scorecard(body, stable_key)
        sc["rows"][0]["dropped"] = 99  # mutate a row
        assert verify_scorecard(sc) is False

    def test_empty_chain_returns_false(self, tmp_corpus):
        body = build_scorecard_body("2099-Q3", _SAMPLE_ROWS, corpus_path=tmp_corpus)
        sc = {**body, "signature_chain": []}
        assert verify_scorecard(sc) is False

    def test_missing_chain_returns_false(self, tmp_corpus):
        body = build_scorecard_body("2099-Q3", _SAMPLE_ROWS, corpus_path=tmp_corpus)
        assert verify_scorecard(body) is False

    def test_two_different_keys_produce_different_signatures(self, tmp_corpus):
        body = build_scorecard_body("2099-Q3", _SAMPLE_ROWS, corpus_path=tmp_corpus)
        key_a = SignerKey.generate(hashlib.sha256(b"a").digest())
        key_b = SignerKey.generate(hashlib.sha256(b"b").digest())
        sc_a = sign_scorecard(body, key_a)
        sc_b = sign_scorecard(body, key_b)
        assert sc_a["signature_chain"][0]["sig"] != sc_b["signature_chain"][0]["sig"]


# ---------------------------------------------------------------------------
# Unit tests: load_csv
# ---------------------------------------------------------------------------


class TestLoadCsv:
    def test_loads_sample_rows(self, tmp_csv):
        rows = load_csv(tmp_csv)
        assert len(rows) == 3
        models = {r["model_class"] for r in rows}
        assert models == {"GPT-4-class", "Claude-3-class", "Llama-70B-class"}

    def test_numeric_types(self, tmp_csv):
        rows = load_csv(tmp_csv)
        for r in rows:
            assert isinstance(r["n"], int)
            assert isinstance(r["preservation_rate"], float)

    def test_loads_real_last_csv(self):
        real_csv = _REPO / "benchmarks" / "llm-marker-preservation" / "last.csv"
        if not real_csv.exists():
            pytest.skip("last.csv not present")
        rows = load_csv(real_csv)
        assert len(rows) > 0
        for r in rows:
            assert r["n"] > 0


# ---------------------------------------------------------------------------
# Unit tests: leaderboard
# ---------------------------------------------------------------------------


class TestLeaderboard:
    def test_entry_has_all_pass_field(self, tmp_corpus, stable_key):
        body = build_scorecard_body("2099-Q1", _SAMPLE_ROWS, corpus_path=tmp_corpus)
        sc = sign_scorecard(body, stable_key)
        entry = _leaderboard_entry(sc)
        assert "all_pass" in entry
        assert isinstance(entry["all_pass"], bool)

    def test_entry_signer_matches_key(self, tmp_corpus, stable_key):
        body = build_scorecard_body("2099-Q1", _SAMPLE_ROWS, corpus_path=tmp_corpus)
        sc = sign_scorecard(body, stable_key)
        entry = _leaderboard_entry(sc)
        assert entry["signer"] == stable_key.did

    def test_upsert_replaces_same_quarter(self, tmp_path, monkeypatch, tmp_corpus, stable_key):
        lb_path = tmp_path / "leaderboard.json"
        monkeypatch.setattr("scripts.publish_scorecard._LEADERBOARD", lb_path)
        monkeypatch.setattr("scripts.publish_scorecard._SCORECARDS_DIR", tmp_path)

        # Insert once
        body = build_scorecard_body("2099-Q1", _SAMPLE_ROWS, corpus_path=tmp_corpus,
                                    generated_at="2099-01-01T00:00:00Z")
        sc = sign_scorecard(body, stable_key)
        update_leaderboard(sc)

        # Insert again with updated timestamp
        body2 = build_scorecard_body("2099-Q1", _SAMPLE_ROWS, corpus_path=tmp_corpus,
                                     generated_at="2099-01-02T00:00:00Z")
        sc2 = sign_scorecard(body2, stable_key)
        update_leaderboard(sc2)

        entries = json.loads(lb_path.read_text())
        quarters = [e["quarter"] for e in entries]
        assert quarters.count("2099-Q1") == 1
        assert entries[0]["generated_at"] == "2099-01-02T00:00:00Z"

    def test_leaderboard_sorted_desc(self, tmp_path, monkeypatch, tmp_corpus, stable_key):
        lb_path = tmp_path / "leaderboard.json"
        monkeypatch.setattr("scripts.publish_scorecard._LEADERBOARD", lb_path)
        monkeypatch.setattr("scripts.publish_scorecard._SCORECARDS_DIR", tmp_path)

        for q in ["2025-Q1", "2026-Q2", "2025-Q3"]:
            body = build_scorecard_body(q, _SAMPLE_ROWS, corpus_path=tmp_corpus)
            update_leaderboard(sign_scorecard(body, stable_key))

        entries = json.loads(lb_path.read_text())
        quarters = [e["quarter"] for e in entries]
        assert quarters == sorted(quarters, reverse=True)


# ---------------------------------------------------------------------------
# Integration: CLI
# ---------------------------------------------------------------------------


class TestCLI:
    def test_publish_creates_scorecard_and_leaderboard(
        self, tmp_path, monkeypatch, tmp_csv, tmp_corpus, stable_key
    ):
        sc_dir = tmp_path / "scorecards"
        lb_path = sc_dir / "leaderboard.json"
        key_path = tmp_path / "key.json"
        stable_key.to_keyfile(key_path)

        monkeypatch.setattr("scripts.publish_scorecard._SCORECARDS_DIR", sc_dir)
        monkeypatch.setattr("scripts.publish_scorecard._LEADERBOARD", lb_path)

        from scripts.publish_scorecard import main
        rc = main(["publish", "--quarter", "2099-Q1",
                   "--csv", str(tmp_csv),
                   "--corpus", str(tmp_corpus),
                   "--key-file", str(key_path)])
        assert rc == 0
        sc_file = sc_dir / "2099-Q1.scorecard.json"
        assert sc_file.exists()
        assert lb_path.exists()
        sc = json.loads(sc_file.read_text())
        assert sc["quarter"] == "2099-Q1"
        assert verify_scorecard(sc) is True

    def test_publish_no_sign_creates_empty_chain(
        self, tmp_path, monkeypatch, tmp_csv, tmp_corpus
    ):
        sc_dir = tmp_path / "scorecards"
        lb_path = sc_dir / "leaderboard.json"
        monkeypatch.setattr("scripts.publish_scorecard._SCORECARDS_DIR", sc_dir)
        monkeypatch.setattr("scripts.publish_scorecard._LEADERBOARD", lb_path)

        from scripts.publish_scorecard import main
        rc = main(["publish", "--quarter", "2099-Q2",
                   "--csv", str(tmp_csv),
                   "--corpus", str(tmp_corpus),
                   "--no-sign"])
        assert rc == 0
        sc = json.loads((sc_dir / "2099-Q2.scorecard.json").read_text())
        assert sc["signature_chain"] == []

    def test_check_existing_scorecard_ok(self, tmp_path, monkeypatch, tmp_corpus, stable_key):
        sc_dir = tmp_path / "scorecards"
        sc_dir.mkdir(parents=True)
        monkeypatch.setattr("scripts.publish_scorecard._SCORECARDS_DIR", sc_dir)

        body = build_scorecard_body("2099-Q3", _SAMPLE_ROWS, corpus_path=tmp_corpus)
        sc = sign_scorecard(body, stable_key)
        sc_file = sc_dir / "2099-Q3.scorecard.json"
        sc_file.write_text(json.dumps(sc), encoding="utf-8")

        from scripts.publish_scorecard import main
        rc = main(["check", "2099-Q3"])
        assert rc == 0

    def test_check_tampered_scorecard_fails(self, tmp_path, monkeypatch, tmp_corpus, stable_key):
        sc_dir = tmp_path / "scorecards"
        sc_dir.mkdir(parents=True)
        monkeypatch.setattr("scripts.publish_scorecard._SCORECARDS_DIR", sc_dir)

        body = build_scorecard_body("2099-Q4", _SAMPLE_ROWS, corpus_path=tmp_corpus)
        sc = sign_scorecard(body, stable_key)
        sc["quarter"] = "9999-Q9"  # tamper
        sc_file = sc_dir / "2099-Q4.scorecard.json"
        sc_file.write_text(json.dumps(sc), encoding="utf-8")

        from scripts.publish_scorecard import main
        rc = main(["check", "2099-Q4"])
        assert rc == 1

    def test_check_missing_scorecard_fails(self, tmp_path, monkeypatch):
        sc_dir = tmp_path / "scorecards"
        sc_dir.mkdir(parents=True)
        monkeypatch.setattr("scripts.publish_scorecard._SCORECARDS_DIR", sc_dir)

        from scripts.publish_scorecard import main
        rc = main(["check", "2099-Q9"])
        assert rc == 1

    def test_verify_all_passes_on_valid_scorecards(
        self, tmp_path, monkeypatch, tmp_corpus, stable_key
    ):
        sc_dir = tmp_path / "scorecards"
        sc_dir.mkdir(parents=True)
        monkeypatch.setattr("scripts.publish_scorecard._SCORECARDS_DIR", sc_dir)

        for q in ["2099-Q1", "2099-Q2"]:
            body = build_scorecard_body(q, _SAMPLE_ROWS, corpus_path=tmp_corpus)
            sc = sign_scorecard(body, stable_key)
            (sc_dir / f"{q}.scorecard.json").write_text(json.dumps(sc), encoding="utf-8")

        from scripts.publish_scorecard import main
        rc = main(["verify-all"])
        assert rc == 0

    def test_verify_all_fails_if_any_tampered(
        self, tmp_path, monkeypatch, tmp_corpus, stable_key
    ):
        sc_dir = tmp_path / "scorecards"
        sc_dir.mkdir(parents=True)
        monkeypatch.setattr("scripts.publish_scorecard._SCORECARDS_DIR", sc_dir)

        body = build_scorecard_body("2099-Q1", _SAMPLE_ROWS, corpus_path=tmp_corpus)
        sc = sign_scorecard(body, stable_key)
        (sc_dir / "2099-Q1.scorecard.json").write_text(json.dumps(sc), encoding="utf-8")

        # tampered second scorecard
        sc2 = sign_scorecard(body, stable_key)
        sc2["quarter"] = "tampered"
        (sc_dir / "2099-Q2.scorecard.json").write_text(json.dumps(sc2), encoding="utf-8")

        from scripts.publish_scorecard import main
        rc = main(["verify-all"])
        assert rc == 1


# ---------------------------------------------------------------------------
# Integration: real archive verification
# ---------------------------------------------------------------------------


class TestRealArchive:
    def test_2026_q2_scorecard_exists(self):
        sc_path = _REPO / "benchmarks" / "llm-marker-preservation" / "scorecards" / "2026-Q2.scorecard.json"
        assert sc_path.exists(), f"Expected initial scorecard at {sc_path}"

    def test_2026_q2_scorecard_verifies(self):
        sc_path = _REPO / "benchmarks" / "llm-marker-preservation" / "scorecards" / "2026-Q2.scorecard.json"
        if not sc_path.exists():
            pytest.skip("2026-Q2 scorecard not yet generated")
        sc = json.loads(sc_path.read_text(encoding="utf-8"))
        assert verify_scorecard(sc) is True, "2026-Q2 scorecard signature did not verify"

    def test_leaderboard_lists_2026_q2(self):
        lb = _REPO / "benchmarks" / "llm-marker-preservation" / "scorecards" / "leaderboard.json"
        if not lb.exists():
            pytest.skip("leaderboard not yet generated")
        entries = json.loads(lb.read_text(encoding="utf-8"))
        quarters = [e["quarter"] for e in entries]
        assert "2026-Q2" in quarters

    def test_leaderboard_entries_have_required_fields(self):
        lb = _REPO / "benchmarks" / "llm-marker-preservation" / "scorecards" / "leaderboard.json"
        if not lb.exists():
            pytest.skip("leaderboard not yet generated")
        entries = json.loads(lb.read_text(encoding="utf-8"))
        for e in entries:
            for field in ("quarter", "generated_at", "flowwarden_version",
                          "corpus_sha256", "per_class", "all_pass"):
                assert field in e, f"leaderboard entry missing field: {field}"
