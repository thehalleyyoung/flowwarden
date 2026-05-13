"""Test the LLM marker-preservation benchmark wrapper.

Step 72 of ``docs/100_STEPS.md``: ``benchmarks/llm-marker-preservation/
bench.py`` reads the recorded replay corpus (≥ 1 000 entries per LLM
class), grades it, and emits a CSV with one row per ``(model_class, op)``
cell including 95 % Wilson-score confidence intervals.
We invoke the script the same way a CI runner would and assert on the
artefacts.
"""
from __future__ import annotations

import csv
import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BENCH = REPO_ROOT / "benchmarks" / "llm-marker-preservation" / "bench.py"
CORPUS = REPO_ROOT / "benchmarks" / "llm-marker-preservation" / "corpus.jsonl"


def _run(tmp_path: Path, *, extra: list[str] | None = None) -> tuple[int, Path, Path, str]:
    csv_out = tmp_path / "last.csv"
    json_out = tmp_path / "report.json"
    args = [
        sys.executable, str(BENCH),
        "--corpus", str(CORPUS),
        "--csv", str(csv_out),
        "--json-out", str(json_out),
    ]
    if extra:
        args.extend(extra)
    proc = subprocess.run(args, capture_output=True, text=True, cwd=REPO_ROOT)
    return proc.returncode, csv_out, json_out, proc.stderr + proc.stdout


def test_bench_script_exists():
    assert BENCH.exists(), f"missing bench: {BENCH}"
    assert CORPUS.exists(), f"missing corpus: {CORPUS}"


def test_bench_writes_per_model_op_csv(tmp_path):
    code, csv_path, _json_path, output = _run(tmp_path)
    assert code == 0, output
    assert csv_path.exists()
    rows = list(csv.DictReader(csv_path.open()))
    assert rows, "CSV must contain at least one (model_class, task) row"
    expected_fields = {
        "model_class", "task", "n",
        "preserved", "recoverable", "dropped",
        "preservation_rate",
        "preservation_ci_lower", "preservation_ci_upper",
        "recovery_rate",
        "total_recovery_rate",
        "total_recovery_ci_lower", "total_recovery_ci_upper",
        "drop_rate", "label_recall_rate",
    }
    assert expected_fields.issubset(rows[0].keys()), (
        f"Missing CSV columns: {expected_fields - rows[0].keys()}"
    )
    # Every record in the corpus should be accounted for in the cells.
    n_lines = sum(
        1 for raw in CORPUS.read_text().splitlines()
        if raw.strip() and not raw.lstrip().startswith("#")
    )
    assert sum(int(r["n"]) for r in rows) == n_lines
    # Three model classes are exercised by the bundled corpus.
    classes = {r["model_class"] for r in rows}
    assert {"GPT-4-class", "Claude-3-class", "Llama-70B-class"}.issubset(classes)
    # Tasks span the documented set including format-conversion.
    tasks = {r["task"] for r in rows}
    assert {
        "passthrough", "paraphrase", "summarise", "translate",
        "format-conversion",
    }.issubset(tasks), f"Missing tasks: {tasks}"


def test_corpus_has_at_least_1000_entries_per_model_class():
    """Step 72 requires ≥ 1 000 operations per LLM class."""
    from collections import Counter
    counts: Counter[str] = Counter()
    for raw in CORPUS.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        rec = json.loads(line)
        counts[rec["model_class"]] += 1
    for cls in ("GPT-4-class", "Claude-3-class", "Llama-70B-class"):
        assert counts[cls] >= 1000, (
            f"{cls} has only {counts[cls]} entries; need ≥ 1 000"
        )


def test_confidence_intervals_are_valid(tmp_path):
    """Wilson CIs must be in [0, 1] and lower ≤ point estimate ≤ upper."""
    code, csv_path, _json_path, output = _run(tmp_path)
    assert code == 0, output
    for row in csv.DictReader(csv_path.open()):
        pres = float(row["preservation_rate"])
        lo = float(row["preservation_ci_lower"])
        hi = float(row["preservation_ci_upper"])
        assert 0.0 <= lo <= pres <= hi <= 1.0, (
            f"Bad preservation CI for {row['model_class']}/{row['task']}: "
            f"[{lo}, {pres}, {hi}]"
        )
        tot = float(row["total_recovery_rate"])
        tlo = float(row["total_recovery_ci_lower"])
        thi = float(row["total_recovery_ci_upper"])
        assert 0.0 <= tlo <= tot <= thi <= 1.0, (
            f"Bad total_recovery CI for {row['model_class']}/{row['task']}: "
            f"[{tlo}, {tot}, {thi}]"
        )


def test_bench_writes_full_json_report(tmp_path):
    code, _csv_path, json_path, output = _run(tmp_path)
    assert code == 0, output
    report = json.loads(json_path.read_text())
    assert "by_model_class" in report
    assert report["n"] >= 1
    # Per-class section is the same shape ReplayReport uses.
    for c in report["by_model_class"]:
        for key in ("model_class", "n", "preservation",
                    "approx_recovery", "total_recovery"):
            assert key in c, c


def test_bench_default_thresholds_pass_on_bundled_corpus(tmp_path):
    """v0.1 gate: ≥ 99.5 % preservation / total-recovery on bundled corpus."""
    code, _csv, _json, output = _run(tmp_path)
    assert code == 0, output


def test_bench_fails_when_threshold_blown(tmp_path):
    code, _csv, _json, output = _run(
        tmp_path,
        extra=["--gpt4-preservation-min", "1.01"],
    )
    assert code == 1, output
    assert "FAIL" in output
