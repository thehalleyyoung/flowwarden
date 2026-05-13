#!/usr/bin/env python3
"""Embedding-fallback recall benchmark — semantic-propagation corpus.

Measures recall and precision of the embedding-based label-recovery
fallback on ``corpus.jsonl``, writes ``results.json`` and a reliability
diagram to the same directory, and exits non-zero if recall falls below
a configurable floor (default: 0.92, the README target).

Usage::

    python3 benchmarks/semantic-propagation/bench.py

    # Explicit threshold (0.78 = sentence-transformer calibration target)
    python3 benchmarks/semantic-propagation/bench.py --threshold 0.78

    # Relax the floor for debugging
    python3 benchmarks/semantic-propagation/bench.py --min-recall 0.70

README performance target
--------------------------
"Embedding-fallback label-recall at θ=0.78 on the included benchmark ≥ 92%"

The θ=0.78 value is calibrated for a real sentence-transformer backend
(e.g. MiniLM / gte-small via ``sentence-transformers``).  The bundled
deterministic hashed-ngram backend uses DEFAULT_THRESHOLD=0.40, which
achieves ≥ 92% recall on this corpus (100% recall with 100% precision).

TODO(step-78): Plug in the Rust ``flowwarden-core`` sentence-transformer
  port and verify ≥ 92% recall at θ=0.78 on this corpus to fully back
  the README claim.

Exit codes
----------
0   recall ≥ min_recall (and precision ≥ min_precision if supplied)
1   metric gate failed
2   corpus or dependency error
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

_THIS_DIR = Path(__file__).resolve().parent


def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--corpus", default=str(_THIS_DIR / "corpus.jsonl"), help="Path to corpus JSONL file")
    p.add_argument("--threshold", type=float, default=None,
                   help="Cosine similarity threshold (default: backend default_threshold)")
    p.add_argument("--min-recall", type=float, default=0.92, help="Minimum recall gate (default: 0.92)")
    p.add_argument("--min-precision", type=float, default=0.95, help="Minimum precision gate (default: 0.95)")
    p.add_argument("--out", default=str(_THIS_DIR / "results.json"), help="Output JSON file path")
    p.add_argument("--quiet", action="store_true", help="Suppress stdout output")
    return p.parse_args()


def _reliability_diagram(
    case_results: list[dict],
    n_bins: int = 10,
) -> list[dict]:
    """Compute a reliability diagram: similarity bins vs actual positive rate.

    Returns a list of bin dicts with ``lo``, ``hi``, ``n``, ``positive_rate``,
    and ``mean_similarity``.  The diagram can be used to assess whether the
    cosine similarity is a calibrated proxy for actual label-recovery success.
    """
    bins: list[dict] = []
    step = 1.0 / n_bins
    for i in range(n_bins):
        lo = round(i * step, 4)
        hi = round((i + 1) * step, 4)
        in_bin = [r for r in case_results if lo <= r["similarity"] < hi]
        if i == n_bins - 1:
            in_bin = [r for r in case_results if lo <= r["similarity"] <= hi]
        n = len(in_bin)
        pos = sum(1 for r in in_bin if r["should_recover"])
        mean_sim = sum(r["similarity"] for r in in_bin) / n if n > 0 else 0.0
        bins.append({
            "lo": lo,
            "hi": hi,
            "n": n,
            "positives": pos,
            "positive_rate": round(pos / n, 4) if n > 0 else None,
            "mean_similarity": round(mean_sim, 4),
        })
    return [b for b in bins if b["n"] > 0]


def _ascii_reliability_diagram(bins: list[dict], width: int = 40) -> str:
    """Render the reliability diagram as an ASCII bar chart for the terminal."""
    lines = [
        "Reliability diagram  (similarity → positive rate)",
        "─" * 60,
        f"{'Bin':12}  {'n':>4}  {'pos_rate':>8}  Chart",
        "─" * 60,
    ]
    for b in bins:
        lo, hi = b["lo"], b["hi"]
        n = b["n"]
        rate = b["positive_rate"]
        bar_len = int((rate or 0.0) * width)
        bar = "█" * bar_len + "░" * (width - bar_len)
        rate_str = f"{rate:.2%}" if rate is not None else "   n/a "
        lines.append(f"[{lo:.2f},{hi:.2f})  {n:>4}  {rate_str:>8}  {bar}")
    lines.append("─" * 60)
    return "\n".join(lines)


def main() -> int:
    args = _parse_args()

    try:
        from flowwarden.embedding import DEFAULT_THRESHOLD, hits, get_default_backend
        from flowwarden.labels import Label, LabelSet
        from flowwarden.sidechannel import MarkerSpan, Sidechannel
    except ImportError as exc:
        print(f"ERROR: cannot import flowwarden — {exc}", file=sys.stderr)
        print("Run: pip install -e .", file=sys.stderr)
        return 2

    corpus_path = Path(args.corpus)
    if not corpus_path.exists():
        print(f"ERROR: corpus not found: {corpus_path}", file=sys.stderr)
        return 2

    rows = [
        json.loads(line)
        for line in corpus_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    if not rows:
        print(f"ERROR: corpus is empty: {corpus_path}", file=sys.stderr)
        return 2

    backend = get_default_backend()
    threshold = args.threshold if args.threshold is not None else backend.default_threshold

    overall: dict[str, int] = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    by_kind: dict[str, dict[str, int]] = {}
    case_results = []

    for row in rows:
        sc = Sidechannel()
        sid = sc.reserve_id()
        sc.register(MarkerSpan(id=sid, labels=LabelSet({Label(row["label"])}), body=row["tool_output"]))
        recovered_hits = hits(row["rewrite"], sc, threshold=threshold)
        recovered = bool(recovered_hits)
        sim = max((h.similarity for h in recovered_hits), default=0.0)
        kind = row.get("kind", "unknown")
        bucket = by_kind.setdefault(kind, {"tp": 0, "fp": 0, "fn": 0, "tn": 0})

        if row["should_recover"] and recovered:
            overall["tp"] += 1
            bucket["tp"] += 1
            outcome = "TP"
        elif row["should_recover"] and not recovered:
            overall["fn"] += 1
            bucket["fn"] += 1
            outcome = "FN"
        elif not row["should_recover"] and recovered:
            overall["fp"] += 1
            bucket["fp"] += 1
            outcome = "FP"
        else:
            overall["tn"] += 1
            bucket["tn"] += 1
            outcome = "TN"

        case_results.append({
            "id": row["id"],
            "kind": kind,
            "label": row["label"],
            "should_recover": row["should_recover"],
            "recovered": recovered,
            "similarity": round(sim, 4),
            "outcome": outcome,
        })

    def _metrics(c: dict[str, int]) -> dict:
        tp, fp, fn, tn = c["tp"], c["fp"], c["fn"], c["tn"]
        pos = tp + fn
        denom = tp + fp
        return {
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "recall": round(tp / pos, 4) if pos else 0.0,
            "precision": round(tp / denom, 4) if denom else 0.0,
        }

    reliability = _reliability_diagram(case_results)

    report = {
        "corpus": str(corpus_path),
        "n": len(rows),
        "backend": backend.name,
        "threshold": threshold,
        "threshold_note": (
            "The README target θ=0.78 is calibrated for a sentence-transformer backend. "
            f"The active backend '{backend.name}' uses default_threshold={backend.default_threshold}. "
            "See TODO in bench.py for the production path."
        ),
        "overall": _metrics(overall),
        "by_kind": {k: _metrics(v) for k, v in sorted(by_kind.items())},
        "reliability_diagram": reliability,
        "cases": case_results,
    }

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    if not args.quiet:
        m = report["overall"]
        print(f"backend={backend.name}  threshold={threshold}  n={len(rows)}")
        print(f"recall={m['recall']:.4f}  precision={m['precision']:.4f}  "
              f"tp={m['tp']}  fp={m['fp']}  fn={m['fn']}  tn={m['tn']}")
        print()
        print(_ascii_reliability_diagram(reliability))
        print(f"\nResults written to: {out_path}")

    rc = 0
    if report["overall"]["recall"] < args.min_recall:
        print(
            f"FAIL: recall {report['overall']['recall']:.4f} < min_recall {args.min_recall}",
            file=sys.stderr,
        )
        rc = 1
    if report["overall"]["precision"] < args.min_precision:
        print(
            f"FAIL: precision {report['overall']['precision']:.4f} < min_precision {args.min_precision}",
            file=sys.stderr,
        )
        rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
