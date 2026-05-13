"""Tests for `flowwarden bench-overhead --parallel N` — step 231."""
from __future__ import annotations

import io
import json
import sys

import pytest

from flowwarden.cli import main


def test_single_thread_default(capsys):
    rc = main(["bench-overhead", "--iters", "50"])
    assert rc == 0
    out = capsys.readouterr().out
    report = json.loads(out)
    assert report["parallel"] == 1
    assert "p99_ms" in report
    assert "per_thread" not in report


def test_parallel_2_threads(capsys):
    rc = main(["bench-overhead", "--iters", "50", "--parallel", "2"])
    assert rc == 0
    out = capsys.readouterr().out
    report = json.loads(out)
    assert report["parallel"] == 2
    assert "per_thread" in report
    assert len(report["per_thread"]) == 2


def test_per_thread_has_percentiles(capsys):
    main(["bench-overhead", "--iters", "50", "--parallel", "2"])
    out = capsys.readouterr().out
    report = json.loads(out)
    for t in report["per_thread"]:
        assert "p50_ms" in t
        assert "p95_ms" in t
        assert "p99_ms" in t
        assert "max_ms" in t


def test_parallel_4_threads(capsys):
    rc = main(["bench-overhead", "--iters", "40", "--parallel", "4"])
    assert rc == 0
    out = capsys.readouterr().out
    report = json.loads(out)
    assert report["parallel"] == 4


def test_parallel_reports_aggregate_p99(capsys):
    main(["bench-overhead", "--iters", "50", "--parallel", "2"])
    out = capsys.readouterr().out
    report = json.loads(out)
    assert isinstance(report["p99_ms"], float)
    assert report["p99_ms"] >= 0


def test_parallel_in_help():
    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        main(["bench-overhead", "--help"])
    except SystemExit:
        pass
    finally:
        sys.stdout = old
    assert "--parallel" in buf.getvalue()
