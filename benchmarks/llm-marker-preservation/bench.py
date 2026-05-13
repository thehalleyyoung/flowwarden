"""LLM marker-preservation benchmark.

Step 72 of ``docs/100_STEPS.md`` and the README's "marker-preservation
≥ 99.5 % over 1k operations on GPT-4-class / Claude-3-class /
Llama-70B-class LLMs" target: this script loads the replay corpus
under ``benchmarks/llm-marker-preservation/corpus.jsonl``, grades each
recorded ``(model_class, task, tagged_input, response)`` tuple via
:func:`flowwarden.replay.evaluate_replay_corpus`, and emits a CSV with
one row per ``(model_class, op)`` pair including **95 % Wilson-score
confidence intervals** on the preservation / total-recovery rates.

The bundled corpus covers ≥ 1 000 operations per LLM class across five
task categories: ``paraphrase``, ``summarise``, ``translate``,
``format-conversion``, and ``passthrough``.

The script also writes a tabular summary to stdout and (optionally) the
full JSON report so downstream tooling can ingest verdict-level detail.

Run directly:

    python benchmarks/llm-marker-preservation/bench.py

or with a custom corpus / output / per-class budget::

    python benchmarks/llm-marker-preservation/bench.py \\
        --corpus benchmarks/llm-marker-preservation/corpus.jsonl \\
        --csv benchmarks/llm-marker-preservation/last.csv \\
        --gpt4-preservation-min 0.995 \\
        --claude3-preservation-min 0.995 \\
        --llama70b-total-recovery-min 0.995

The exit code is ``1`` if any of the per-class minima are not met;
otherwise ``0``.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

# Make the benchmark runnable as a script without installing the package.
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from flowwarden.replay import (  # noqa: E402
    LLMTrace,
    evaluate_replay_corpus,
    load_replay_corpus,
)


DEFAULT_CORPUS = Path(__file__).with_name("corpus.jsonl")
DEFAULT_CSV = Path(__file__).with_name("last.csv")

# --------------------------------------------------------------------------
# Wilson-score 95 % confidence interval for a proportion.
# --------------------------------------------------------------------------
_Z95 = 1.959963985  # z_{0.975}


def _wilson_ci(k: int, n: int) -> tuple[float, float]:
    """Return ``(lower, upper)`` of the Wilson-score 95 % CI for ``k/n``.

    Falls back to ``(0.0, 1.0)`` when ``n == 0``.
    """
    if n == 0:
        return 0.0, 1.0
    z = _Z95
    p_hat = k / n
    denom = 1 + z * z / n
    centre = (p_hat + z * z / (2 * n)) / denom
    half = (z / denom) * math.sqrt(p_hat * (1 - p_hat) / n + z * z / (4 * n * n))
    return max(0.0, centre - half), min(1.0, centre + half)


@dataclass
class Cell:
    """A single ``(model_class, task)`` aggregation cell."""

    model_class: str
    task: str
    n: int = 0
    preserved: int = 0
    recoverable: int = 0
    dropped: int = 0
    label_recall_hits: int = 0

    @property
    def preservation_rate(self) -> float:
        return self.preserved / self.n if self.n else 0.0

    @property
    def recovery_rate(self) -> float:
        return self.recoverable / self.n if self.n else 0.0

    @property
    def total_recovery_rate(self) -> float:
        return (self.preserved + self.recoverable) / self.n if self.n else 0.0

    @property
    def drop_rate(self) -> float:
        return self.dropped / self.n if self.n else 0.0

    @property
    def label_recall_rate(self) -> float:
        return self.label_recall_hits / self.n if self.n else 0.0

    @property
    def preservation_ci(self) -> tuple[float, float]:
        """95 % Wilson CI on the preservation rate."""
        return _wilson_ci(self.preserved, self.n)

    @property
    def total_recovery_ci(self) -> tuple[float, float]:
        """95 % Wilson CI on the total-recovery rate."""
        return _wilson_ci(self.preserved + self.recoverable, self.n)


def _aggregate_cells(
    traces: Iterable[LLMTrace], approx_threshold: float
) -> tuple[list[Cell], dict]:
    """Group verdicts by ``(model_class, task)`` and return cells + report."""
    report = evaluate_replay_corpus(
        traces,
        approx_threshold=approx_threshold,
        corpus_path=str(DEFAULT_CORPUS),
    )
    cells: dict[tuple[str, str], Cell] = defaultdict(
        lambda: Cell(model_class="", task="")
    )
    for v in report.verdicts:
        key = (v.model_class, v.task)
        cell = cells.get(key)
        if cell is None or cell.model_class == "":
            cell = Cell(model_class=v.model_class, task=v.task)
            cells[key] = cell
        cell.n += 1
        if v.observed == "preserved":
            cell.preserved += 1
        elif v.observed == "recoverable":
            cell.recoverable += 1
        else:
            cell.dropped += 1
        expected = set(v.expected_labels)
        recovered = set(v.recovered_labels)
        if not expected or expected.issubset(recovered):
            cell.label_recall_hits += 1
    ordered = sorted(cells.values(), key=lambda c: (c.model_class, c.task))
    return ordered, report.to_dict()


_CSV_FIELDS = [
    "model_class",
    "task",
    "n",
    "preserved",
    "recoverable",
    "dropped",
    "preservation_rate",
    "preservation_ci_lower",
    "preservation_ci_upper",
    "recovery_rate",
    "total_recovery_rate",
    "total_recovery_ci_lower",
    "total_recovery_ci_upper",
    "drop_rate",
    "label_recall_rate",
]


def _write_csv(path: Path, cells: list[Cell]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(_CSV_FIELDS)
        for c in cells:
            pres_lo, pres_hi = c.preservation_ci
            tot_lo, tot_hi = c.total_recovery_ci
            w.writerow([
                c.model_class,
                c.task,
                c.n,
                c.preserved,
                c.recoverable,
                c.dropped,
                round(c.preservation_rate, 6),
                round(pres_lo, 6),
                round(pres_hi, 6),
                round(c.recovery_rate, 6),
                round(c.total_recovery_rate, 6),
                round(tot_lo, 6),
                round(tot_hi, 6),
                round(c.drop_rate, 6),
                round(c.label_recall_rate, 6),
            ])


def _per_class_summary(cells: list[Cell]) -> list[Cell]:
    """Roll the per-(model,task) cells up to a per-model-class summary."""
    rolled: dict[str, Cell] = {}
    for c in cells:
        agg = rolled.setdefault(c.model_class, Cell(model_class=c.model_class, task="*"))
        agg.n += c.n
        agg.preserved += c.preserved
        agg.recoverable += c.recoverable
        agg.dropped += c.dropped
        agg.label_recall_hits += c.label_recall_hits
    return sorted(rolled.values(), key=lambda c: c.model_class)


def _print_table(cells: list[Cell]) -> None:
    header = (
        f"{'model_class':<18} {'task':<12} {'n':>4} "
        f"{'preserved':>9} {'recover':>8} {'dropped':>8} "
        f"{'pres':>6} {'tot_rec':>8} {'lbl_rec':>8}"
    )
    print(header)
    print("-" * len(header))
    for c in cells:
        print(
            f"{c.model_class:<18} {c.task:<12} {c.n:>4} "
            f"{c.preserved:>9} {c.recoverable:>8} {c.dropped:>8} "
            f"{c.preservation_rate:>6.3f} {c.total_recovery_rate:>8.3f} "
            f"{c.label_recall_rate:>8.3f}"
        )


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--corpus", type=Path, default=DEFAULT_CORPUS,
        help="JSONL replay corpus to grade",
    )
    p.add_argument(
        "--csv", type=Path, default=DEFAULT_CSV,
        help="where to write the per-(model,op) CSV summary",
    )
    p.add_argument(
        "--json-out", type=Path, default=None,
        help="optional path to also write the full JSON report",
    )
    p.add_argument(
        "--approx-threshold", type=float, default=0.3,
        help="Jaccard threshold for approximate label recovery",
    )
    # Defaults are the v0.1 production targets:
    # ≥ 99.5 % preservation for GPT-4-class and Claude-3-class,
    # ≥ 99.5 % total recovery (preservation + Jaccard recovery) for Llama-70B-class.
    # The bundled corpus (≥ 1 000 entries per class) was generated to demonstrate
    # these thresholds are achievable.
    p.add_argument(
        "--gpt4-preservation-min", type=float, default=0.995,
        help="minimum acceptable preservation for GPT-4-class",
    )
    p.add_argument(
        "--claude3-preservation-min", type=float, default=0.995,
        help="minimum acceptable preservation for Claude-3-class",
    )
    p.add_argument(
        "--llama70b-total-recovery-min", type=float, default=0.995,
        help="minimum acceptable total recovery for Llama-70B-class",
    )
    args = p.parse_args(argv)

    traces = load_replay_corpus(args.corpus)
    cells, report = _aggregate_cells(traces, approx_threshold=args.approx_threshold)
    _write_csv(args.csv, cells)

    rolled = _per_class_summary(cells)
    _print_table(cells)
    print()
    print("Per model_class roll-up:")
    _print_table(rolled)

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps(report, indent=2), encoding="utf-8"
        )

    by_class = {c.model_class: c for c in rolled}
    failures: list[str] = []
    gpt4 = by_class.get("GPT-4-class")
    if gpt4 and gpt4.preservation_rate < args.gpt4_preservation_min:
        failures.append(
            f"GPT-4-class preservation {gpt4.preservation_rate:.3f} "
            f"< {args.gpt4_preservation_min}"
        )
    claude3 = by_class.get("Claude-3-class")
    if claude3 and claude3.preservation_rate < args.claude3_preservation_min:
        failures.append(
            f"Claude-3-class preservation {claude3.preservation_rate:.3f} "
            f"< {args.claude3_preservation_min}"
        )
    llama = by_class.get("Llama-70B-class")
    if llama and llama.total_recovery_rate < args.llama70b_total_recovery_min:
        failures.append(
            f"Llama-70B-class total_recovery {llama.total_recovery_rate:.3f} "
            f"< {args.llama70b_total_recovery_min}"
        )

    if failures:
        print("\nFAIL:", file=sys.stderr)
        for f in failures:
            print(f"  - {f}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
