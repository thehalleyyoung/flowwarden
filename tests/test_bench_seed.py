"""Tests for `flowwarden bench --seed N` reproducibility — step 220."""
from __future__ import annotations

import json
import io
import sys

import pytest

from flowwarden.cli import main


def _run_bench_with_seed(seed: int, tools: int = 5, depth: int = 2) -> dict:
    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        rc = main(["bench", "--seed", str(seed), "--tools", str(tools), "--depth", str(depth)])
    finally:
        sys.stdout = old
    assert rc == 0
    return json.loads(buf.getvalue())


def test_bench_seed_produces_output(capsys):
    rc = main(["bench", "--seed", "42", "--tools", "3", "--depth", "2"])
    assert rc == 0
    out = capsys.readouterr().out
    assert out.strip()


def test_bench_seed_output_is_json(capsys):
    main(["bench", "--seed", "42", "--tools", "3", "--depth", "2"])
    out = capsys.readouterr().out
    data = json.loads(out)
    assert isinstance(data, (list, dict))


def test_bench_seed_same_seed_same_results():
    r1 = _run_bench_with_seed(42)
    r2 = _run_bench_with_seed(42)
    assert r1 == r2


def test_bench_seed_different_seeds_different_results():
    r1 = _run_bench_with_seed(1)
    r2 = _run_bench_with_seed(2)
    # Results should differ (different random draws) — comparing as dicts
    # (they may rarely be equal but this is astronomically unlikely)
    assert r1 != r2


def test_bench_seed_zero_is_valid():
    r = _run_bench_with_seed(0)
    assert r is not None


def test_bench_seed_large_value():
    r = _run_bench_with_seed(999999999)
    assert r is not None


def test_bench_seed_deterministic_latency_measurements():
    """Two seeded runs must produce identical output (covers latency fields)."""
    r1 = _run_bench_with_seed(7, tools=4, depth=3)
    r2 = _run_bench_with_seed(7, tools=4, depth=3)
    assert r1 == r2


def test_bench_seed_in_help():
    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        main(["bench", "--help"])
    except SystemExit:
        pass
    finally:
        sys.stdout = old
    assert "--seed" in buf.getvalue()
