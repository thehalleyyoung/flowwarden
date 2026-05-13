"""Tests for `flowwarden bench-compare` (step 142).

Covers:
- Loading Shape-A (key-value) and Shape-B (tabular) CSV files.
- Markdown table structure and content.
- Delta and direction indicator correctness.
- --fail-on-regression exit codes.
- CLI integration via argparse dispatch.
- Missing-file error handling.
"""
from __future__ import annotations

import argparse
import textwrap
from pathlib import Path

import pytest

from flowwarden.cli import (
    _bench_compare_table,
    _load_bench_csv,
    cmd_bench_compare,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _write_csv(tmp_path: Path, name: str, content: str) -> Path:
    p = tmp_path / name
    p.write_text(textwrap.dedent(content).lstrip(), encoding="utf-8")
    return p


SHAPE_A_BASELINE = """\
    metric,value_ms
    p50_ms,1.0
    p99_ms,2.0
    max_ms,3.0
    budget_ms,10.0
    status,PASS
"""

SHAPE_A_FASTER = """\
    metric,value_ms
    p50_ms,0.8
    p99_ms,1.5
    max_ms,2.5
    budget_ms,10.0
    status,PASS
"""

SHAPE_A_SLOWER = """\
    metric,value_ms
    p50_ms,1.5
    p99_ms,3.0
    max_ms,4.0
    budget_ms,10.0
    status,PASS
"""

SHAPE_B_CSV = """\
    model_class,task,n,preserved,preservation_rate
    GPT-4-class,extract,100,99,0.99
    GPT-4-class,paraphrase,100,97,0.97
    Llama-class,extract,100,95,0.95
"""


# ---------------------------------------------------------------------------
# _load_bench_csv
# ---------------------------------------------------------------------------

class TestLoadBenchCsv:
    def test_shape_a_parses_numeric_values(self, tmp_path):
        p = _write_csv(tmp_path, "a.csv", SHAPE_A_BASELINE)
        data = _load_bench_csv(str(p))
        assert data["p50_ms"] == pytest.approx(1.0)
        assert data["p99_ms"] == pytest.approx(2.0)
        assert data["max_ms"] == pytest.approx(3.0)

    def test_shape_a_skips_non_numeric(self, tmp_path):
        p = _write_csv(tmp_path, "a.csv", SHAPE_A_BASELINE)
        data = _load_bench_csv(str(p))
        # "status" value "PASS" is not numeric — must not appear
        assert "status" not in data

    def test_shape_b_aggregates_mean(self, tmp_path):
        p = _write_csv(tmp_path, "b.csv", SHAPE_B_CSV)
        data = _load_bench_csv(str(p))
        # n_mean: (100+100+100)/3 = 100
        assert "n_mean" in data
        assert data["n_mean"] == pytest.approx(100.0)
        # preservation_rate_mean: (0.99+0.97+0.95)/3
        assert "preservation_rate_mean" in data
        assert data["preservation_rate_mean"] == pytest.approx(
            (0.99 + 0.97 + 0.95) / 3, rel=1e-4
        )

    def test_empty_csv_returns_empty_dict(self, tmp_path):
        p = tmp_path / "empty.csv"
        p.write_text("metric,value_ms\n", encoding="utf-8")
        assert _load_bench_csv(str(p)) == {}

    def test_missing_file_raises_file_not_found(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            _load_bench_csv(str(tmp_path / "nonexistent.csv"))


# ---------------------------------------------------------------------------
# _bench_compare_table
# ---------------------------------------------------------------------------

class TestBenchCompareTable:
    def _parse_table(self, table: str) -> list[dict[str, str]]:
        """Return list of {Metric, Baseline, Current, Δ, Change} dicts."""
        rows = []
        for line in table.splitlines():
            if line.startswith("| ---") or line.startswith("| Metric"):
                continue
            cols = [c.strip() for c in line.strip("| ").split("|")]
            if len(cols) >= 5:
                rows.append(dict(
                    zip(["Metric", "Baseline", "Current", "Delta", "Change"], cols)
                ))
        return rows

    def test_table_has_header_row(self):
        table = _bench_compare_table({"p50_ms": 1.0}, {"p50_ms": 0.8})
        assert "| Metric |" in table
        assert "| Baseline |" in table
        assert "| Current |" in table

    def test_separator_row_present(self):
        table = _bench_compare_table({"p50_ms": 1.0}, {"p50_ms": 0.8})
        assert "| --- |" in table

    def test_faster_time_metric_shows_tick(self):
        table = _bench_compare_table({"p50_ms": 1.0}, {"p50_ms": 0.8})
        assert "faster" in table

    def test_slower_time_metric_shows_warning(self):
        table = _bench_compare_table({"p50_ms": 1.0}, {"p50_ms": 1.5})
        assert "slower" in table

    def test_worse_rate_metric_shows_warning(self):
        table = _bench_compare_table(
            {"preservation_rate": 0.99}, {"preservation_rate": 0.95}
        )
        assert "worse" in table

    def test_better_rate_metric_shows_tick(self):
        table = _bench_compare_table(
            {"preservation_rate": 0.95}, {"preservation_rate": 0.99}
        )
        assert "better" in table

    def test_delta_value_present(self):
        table = _bench_compare_table({"p50_ms": 1.0}, {"p50_ms": 0.8})
        # delta should be -0.2
        assert "-0.2" in table

    def test_missing_in_new_shows_dash(self):
        table = _bench_compare_table({"p50_ms": 1.0}, {})
        rows = self._parse_table(table)
        assert any(r["Current"] == "–" for r in rows)

    def test_missing_in_baseline_shows_dash(self):
        table = _bench_compare_table({}, {"p50_ms": 0.8})
        rows = self._parse_table(table)
        assert any(r["Baseline"] == "–" for r in rows)

    def test_keys_sorted_time_before_rate(self):
        table = _bench_compare_table(
            {"preservation_rate": 0.99, "p50_ms": 1.0},
            {"preservation_rate": 0.99, "p50_ms": 1.0},
        )
        idx_time = table.find("p50_ms")
        idx_rate = table.find("preservation_rate")
        assert idx_time < idx_rate, "time metrics should appear before rate metrics"

    def test_no_rows_for_truly_empty_dicts(self):
        table = _bench_compare_table({}, {})
        # Only header rows, no data
        data_rows = [
            l for l in table.splitlines()
            if l.startswith("|") and "Metric" not in l and "---" not in l
        ]
        assert data_rows == []


# ---------------------------------------------------------------------------
# cmd_bench_compare (CLI integration)
# ---------------------------------------------------------------------------

class TestCmdBenchCompare:
    def _make_args(
        self,
        baseline_path: str,
        new_path: str,
        output: str | None = None,
        fail_on_regression: bool = False,
    ) -> argparse.Namespace:
        return argparse.Namespace(
            baseline=baseline_path,
            new=new_path,
            output=output,
            fail_on_regression=fail_on_regression,
        )

    def test_returns_zero_on_success(self, tmp_path):
        b = _write_csv(tmp_path, "b.csv", SHAPE_A_BASELINE)
        n = _write_csv(tmp_path, "n.csv", SHAPE_A_FASTER)
        rc = cmd_bench_compare(self._make_args(str(b), str(n)))
        assert rc == 0

    def test_writes_markdown_to_output_file(self, tmp_path):
        b = _write_csv(tmp_path, "b.csv", SHAPE_A_BASELINE)
        n = _write_csv(tmp_path, "n.csv", SHAPE_A_FASTER)
        out = tmp_path / "compare.md"
        rc = cmd_bench_compare(self._make_args(str(b), str(n), output=str(out)))
        assert rc == 0
        text = out.read_text(encoding="utf-8")
        assert "| Metric |" in text
        assert "p50_ms" in text

    def test_prints_to_stdout(self, tmp_path, capsys):
        b = _write_csv(tmp_path, "b.csv", SHAPE_A_BASELINE)
        n = _write_csv(tmp_path, "n.csv", SHAPE_A_FASTER)
        rc = cmd_bench_compare(self._make_args(str(b), str(n)))
        assert rc == 0
        captured = capsys.readouterr()
        assert "| Metric |" in captured.out

    def test_missing_baseline_returns_2(self, tmp_path):
        n = _write_csv(tmp_path, "n.csv", SHAPE_A_FASTER)
        rc = cmd_bench_compare(
            self._make_args(str(tmp_path / "missing.csv"), str(n))
        )
        assert rc == 2

    def test_missing_new_returns_2(self, tmp_path):
        b = _write_csv(tmp_path, "b.csv", SHAPE_A_BASELINE)
        rc = cmd_bench_compare(
            self._make_args(str(b), str(tmp_path / "missing.csv"))
        )
        assert rc == 2

    def test_fail_on_regression_exits_1_for_slower(self, tmp_path):
        b = _write_csv(tmp_path, "b.csv", SHAPE_A_BASELINE)
        n = _write_csv(tmp_path, "n.csv", SHAPE_A_SLOWER)
        rc = cmd_bench_compare(
            self._make_args(str(b), str(n), fail_on_regression=True)
        )
        assert rc == 1

    def test_fail_on_regression_exits_0_for_faster(self, tmp_path):
        b = _write_csv(tmp_path, "b.csv", SHAPE_A_BASELINE)
        n = _write_csv(tmp_path, "n.csv", SHAPE_A_FASTER)
        rc = cmd_bench_compare(
            self._make_args(str(b), str(n), fail_on_regression=True)
        )
        assert rc == 0

    def test_fail_on_regression_rate_drop(self, tmp_path):
        b_content = "metric,value_ms\npreservation_rate,0.99\n"
        n_content = "metric,value_ms\npreservation_rate,0.95\n"
        b = _write_csv(tmp_path, "b.csv", b_content)
        n = _write_csv(tmp_path, "n.csv", n_content)
        rc = cmd_bench_compare(
            self._make_args(str(b), str(n), fail_on_regression=True)
        )
        assert rc == 1


# ---------------------------------------------------------------------------
# Round-trip with real benchmark CSVs in the repo
# ---------------------------------------------------------------------------

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestRealBenchmarkCsvs:
    """Smoke-test that _load_bench_csv can parse the actual CSVs in the repo."""

    @pytest.mark.parametrize("csv_path", [
        REPO_ROOT / "benchmarks" / "policy-eval" / "last.csv",
        REPO_ROOT / "benchmarks" / "verify" / "last.csv",
        REPO_ROOT / "benchmarks" / "sidechannel-overhead" / "last.csv",
        REPO_ROOT / "benchmarks" / "labelset-matches-any" / "last.csv",
        REPO_ROOT / "benchmarks" / "llm-marker-preservation" / "last.csv",
    ])
    def test_loads_without_error(self, csv_path):
        if not csv_path.exists():
            pytest.skip(f"benchmark file not present: {csv_path}")
        data = _load_bench_csv(str(csv_path))
        assert isinstance(data, dict)

    def test_policy_eval_compare_with_itself(self):
        p = REPO_ROOT / "benchmarks" / "policy-eval" / "last.csv"
        if not p.exists():
            pytest.skip("policy-eval/last.csv not present")
        data = _load_bench_csv(str(p))
        table = _bench_compare_table(data, data)
        # All deltas should be zero → no "faster" or "slower" tags
        assert "faster" not in table
        assert "slower" not in table
        assert "worse" not in table
