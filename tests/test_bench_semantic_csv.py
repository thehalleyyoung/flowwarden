"""Tests for `flowwarden bench-semantic --export-csv PATH` — step 251."""
from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from flowwarden.cli import main


@pytest.fixture()
def tiny_corpus(tmp_path):
    """Create a minimal 2-row corpus JSONL."""
    rows = [
        {
            "id": "case-t01",
            "kind": "paraphrase",
            "tool_output": "Secret token abc123 for service prod.",
            "label": "secret",
            "rewrite": "The prod service token is abc123.",
            "should_recover": True,
        },
        {
            "id": "case-t02",
            "kind": "negation",
            "tool_output": "Hello world output.",
            "label": "pii",
            "rewrite": "Completely different text with no overlap.",
            "should_recover": False,
        },
    ]
    p = tmp_path / "tiny_corpus.jsonl"
    p.write_text("\n".join(json.dumps(r) for r in rows))
    return p


def test_export_csv_creates_file(tiny_corpus, tmp_path):
    out = tmp_path / "results.csv"
    rc = main(["bench-semantic", "--corpus", str(tiny_corpus), "--export-csv", str(out)])
    assert rc == 0
    assert out.exists()


def test_export_csv_has_header(tiny_corpus, tmp_path):
    out = tmp_path / "results.csv"
    main(["bench-semantic", "--corpus", str(tiny_corpus), "--export-csv", str(out)])
    with open(out, newline="") as fh:
        reader = csv.DictReader(fh)
        headers = reader.fieldnames or []
    assert "id" in headers
    assert "outcome" in headers
    assert "latency_ms" in headers


def test_export_csv_row_count(tiny_corpus, tmp_path):
    out = tmp_path / "results.csv"
    main(["bench-semantic", "--corpus", str(tiny_corpus), "--export-csv", str(out)])
    with open(out, newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 2


def test_export_csv_contains_outcome_values(tiny_corpus, tmp_path):
    out = tmp_path / "results.csv"
    main(["bench-semantic", "--corpus", str(tiny_corpus), "--export-csv", str(out)])
    with open(out, newline="") as fh:
        rows = list(csv.DictReader(fh))
    outcomes = {r["outcome"] for r in rows}
    assert outcomes.issubset({"TP", "TN", "FP", "FN"})


def test_export_csv_latency_ms_positive(tiny_corpus, tmp_path):
    out = tmp_path / "results.csv"
    main(["bench-semantic", "--corpus", str(tiny_corpus), "--export-csv", str(out)])
    with open(out, newline="") as fh:
        rows = list(csv.DictReader(fh))
    for row in rows:
        assert float(row["latency_ms"]) >= 0.0


def test_no_export_csv_no_file(tiny_corpus, tmp_path):
    out = tmp_path / "results.csv"
    main(["bench-semantic", "--corpus", str(tiny_corpus)])
    assert not out.exists()
