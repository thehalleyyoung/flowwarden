#!/usr/bin/env python3
"""Publish a quarterly marker-preservation scorecard.

Reads ``benchmarks/llm-marker-preservation/last.csv``, produces a
signed JSON scorecard, archives it under
``benchmarks/llm-marker-preservation/scorecards/<quarter>.scorecard.json``,
and updates the leaderboard at
``benchmarks/llm-marker-preservation/scorecards/leaderboard.json``.

Usage::

    # generate + sign with an auto-generated ephemeral key (useful for CI)
    python3 scripts/publish_scorecard.py --quarter 2026-Q2

    # generate + sign with a persistent key stored at path
    python3 scripts/publish_scorecard.py --quarter 2026-Q2 \\
        --key-file docs/maintainer-keys/scorecard.key.json

    # check that the scorecard for a given quarter verifies correctly
    python3 scripts/publish_scorecard.py --check 2026-Q2

    # verify all archived scorecards
    python3 scripts/publish_scorecard.py --verify-all

Scorecard JSON layout::

    {
        "schema_version": "1",
        "quarter": "2026-Q2",
        "generated_at": "2026-05-11T21:50:00Z",
        "flowwarden_version": "0.0.1",
        "corpus_sha256": "sha256:<hex>",
        "rows": [                          // per (model_class, task)
            {
                "model_class": "GPT-4-class",
                "task": "paraphrase",
                "n": 210,
                "preserved": 209,
                "recoverable": 0,
                "dropped": 1,
                "preservation_rate": 0.995238,
                "preservation_ci_lower": 0.973524,
                "preservation_ci_upper": 0.999159,
                "recovery_rate": 0.0,
                "total_recovery_rate": 0.995238,
                "total_recovery_ci_lower": 0.973524,
                "total_recovery_ci_upper": 0.999159,
                "drop_rate": 0.004762,
                "label_recall_rate": 0.995238
            },
            ...
        ],
        "per_class": [                     // rolled-up per model class
            {
                "model_class": "GPT-4-class",
                "n": 1050,
                "preservation_rate": 0.997143,
                "total_recovery_rate": 0.999048,
                "label_recall_rate": 0.999048,
                "passes_v01_target": true
            },
            ...
        ],
        "signature_chain": [...]           // Ed25519 chain entries
    }

The ``per_class[*].passes_v01_target`` boolean is ``true`` when a
class meets the v0.1 quality bar defined in the README:
  - GPT-4-class and Claude-3-class: preservation_rate ≥ 0.995
  - Llama-70B-class: total_recovery_rate ≥ 0.995

The ``signature_chain`` is a standard flowwarden Ed25519 chain (see
``flowwarden/provenance/signing.py``).  The signed payload is the
canonical JSON of everything **except** ``signature_chain``.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from flowwarden._version import __version__  # noqa: E402
from flowwarden.provenance.signing import (  # noqa: E402
    SignerKey,
    sign_chain_entry,
    verify_chain,
)

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

_BENCH_DIR = _REPO_ROOT / "benchmarks" / "llm-marker-preservation"
_DEFAULT_CSV = _BENCH_DIR / "last.csv"
_DEFAULT_CORPUS = _BENCH_DIR / "corpus.jsonl"
_SCORECARDS_DIR = _BENCH_DIR / "scorecards"
_LEADERBOARD = _SCORECARDS_DIR / "leaderboard.json"

# ---------------------------------------------------------------------------
# v0.1 quality targets
# ---------------------------------------------------------------------------

_V01_TARGETS: dict[str, dict[str, float]] = {
    "GPT-4-class": {"preservation_rate": 0.995},
    "Claude-3-class": {"preservation_rate": 0.995},
    "Llama-70B-class": {"total_recovery_rate": 0.995},
}


def _passes_target(model_class: str, row: dict[str, Any]) -> bool:
    targets = _V01_TARGETS.get(model_class, {})
    for metric, threshold in targets.items():
        val = row.get(metric, 0.0)
        if isinstance(val, str):
            try:
                val = float(val)
            except ValueError:
                return False
        if val < threshold:
            return False
    return True


# ---------------------------------------------------------------------------
# CSV parsing helpers
# ---------------------------------------------------------------------------

def _float(s: str) -> float:
    try:
        return float(s)
    except (TypeError, ValueError):
        return 0.0


def _int(s: str) -> int:
    try:
        return int(s)
    except (TypeError, ValueError):
        return 0


def load_csv(path: Path) -> list[dict[str, Any]]:
    """Parse ``last.csv`` into typed row dicts."""
    rows: list[dict[str, Any]] = []
    with path.open(newline="") as fh:
        for row in csv.DictReader(fh):
            rows.append({
                "model_class": row["model_class"],
                "task": row["task"],
                "n": _int(row["n"]),
                "preserved": _int(row["preserved"]),
                "recoverable": _int(row["recoverable"]),
                "dropped": _int(row["dropped"]),
                "preservation_rate": _float(row["preservation_rate"]),
                "preservation_ci_lower": _float(row["preservation_ci_lower"]),
                "preservation_ci_upper": _float(row["preservation_ci_upper"]),
                "recovery_rate": _float(row["recovery_rate"]),
                "total_recovery_rate": _float(row["total_recovery_rate"]),
                "total_recovery_ci_lower": _float(row["total_recovery_ci_lower"]),
                "total_recovery_ci_upper": _float(row["total_recovery_ci_upper"]),
                "drop_rate": _float(row["drop_rate"]),
                "label_recall_rate": _float(row["label_recall_rate"]),
            })
    return rows


def _rollup_per_class(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Aggregate per-(model,task) rows to per-model-class summaries."""
    agg: dict[str, dict[str, Any]] = {}
    for r in rows:
        mc = r["model_class"]
        if mc not in agg:
            agg[mc] = {
                "model_class": mc,
                "n": 0,
                "preserved": 0,
                "recoverable": 0,
                "dropped": 0,
                "label_recall_hits": 0,
            }
        agg[mc]["n"] += r["n"]
        agg[mc]["preserved"] += r["preserved"]
        agg[mc]["recoverable"] += r["recoverable"]
        agg[mc]["dropped"] += r["dropped"]
        # label_recall_rate * n → approximate hit count
        agg[mc]["label_recall_hits"] += round(r["label_recall_rate"] * r["n"])

    result: list[dict[str, Any]] = []
    for mc, a in sorted(agg.items()):
        n = a["n"]
        preservation_rate = a["preserved"] / n if n else 0.0
        total_recovery_rate = (a["preserved"] + a["recoverable"]) / n if n else 0.0
        label_recall_rate = a["label_recall_hits"] / n if n else 0.0
        summary: dict[str, Any] = {
            "model_class": mc,
            "n": n,
            "preserved": a["preserved"],
            "recoverable": a["recoverable"],
            "dropped": a["dropped"],
            "preservation_rate": round(preservation_rate, 6),
            "total_recovery_rate": round(total_recovery_rate, 6),
            "label_recall_rate": round(label_recall_rate, 6),
        }
        summary["passes_v01_target"] = _passes_target(mc, summary)
        result.append(summary)
    return result


# ---------------------------------------------------------------------------
# Corpus SHA-256
# ---------------------------------------------------------------------------

def _corpus_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


# ---------------------------------------------------------------------------
# Scorecard build
# ---------------------------------------------------------------------------

def build_scorecard_body(
    quarter: str,
    rows: list[dict[str, Any]],
    corpus_path: Path = _DEFAULT_CORPUS,
    *,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Construct the scorecard body (everything except the signature_chain)."""
    if generated_at is None:
        generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    corpus_sha = _corpus_sha256(corpus_path) if corpus_path.exists() else "sha256:unknown"
    per_class = _rollup_per_class(rows)
    return {
        "schema_version": "1",
        "quarter": quarter,
        "generated_at": generated_at,
        "flowwarden_version": __version__,
        "corpus_sha256": corpus_sha,
        "rows": rows,
        "per_class": per_class,
    }


def sign_scorecard(body: dict[str, Any], key: SignerKey) -> dict[str, Any]:
    """Return the full scorecard dict with a single-entry Ed25519 chain."""
    chain_entry = sign_chain_entry(body, [], key)
    return {**body, "signature_chain": [chain_entry]}


def verify_scorecard(scorecard: dict[str, Any]) -> bool:
    """Return ``True`` if the scorecard's Ed25519 chain verifies."""
    chain = scorecard.get("signature_chain", [])
    body = {k: v for k, v in scorecard.items() if k != "signature_chain"}
    return verify_chain(body, chain)


# ---------------------------------------------------------------------------
# Archive helpers
# ---------------------------------------------------------------------------

def scorecard_path(quarter: str) -> Path:
    """Return the canonical archive path for a given quarter."""
    return _SCORECARDS_DIR / f"{quarter}.scorecard.json"


def save_scorecard(scorecard: dict[str, Any]) -> Path:
    """Write the scorecard to the archive path and return it."""
    quarter = scorecard["quarter"]
    dest = scorecard_path(quarter)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(scorecard, indent=2), encoding="utf-8")
    return dest


# ---------------------------------------------------------------------------
# Leaderboard
# ---------------------------------------------------------------------------

def _leaderboard_entry(scorecard: dict[str, Any]) -> dict[str, Any]:
    """Produce a compact leaderboard entry from a full scorecard."""
    entry: dict[str, Any] = {
        "quarter": scorecard["quarter"],
        "generated_at": scorecard["generated_at"],
        "flowwarden_version": scorecard["flowwarden_version"],
        "corpus_sha256": scorecard["corpus_sha256"],
        "per_class": scorecard["per_class"],
        "all_pass": all(c.get("passes_v01_target", False) for c in scorecard["per_class"]),
        "signer": None,
    }
    chain = scorecard.get("signature_chain")
    if chain:
        entry["signer"] = chain[0].get("signer")
    return entry


def update_leaderboard(scorecard: dict[str, Any]) -> None:
    """Upsert a leaderboard entry and write the file."""
    entries: list[dict[str, Any]] = []
    if _LEADERBOARD.exists():
        entries = json.loads(_LEADERBOARD.read_text(encoding="utf-8"))
    # Remove existing entry for the same quarter so we can re-insert.
    entries = [e for e in entries if e.get("quarter") != scorecard["quarter"]]
    entries.append(_leaderboard_entry(scorecard))
    # Keep sorted by quarter desc.
    entries.sort(key=lambda e: e.get("quarter", ""), reverse=True)
    _LEADERBOARD.parent.mkdir(parents=True, exist_ok=True)
    _LEADERBOARD.write_text(json.dumps(entries, indent=2), encoding="utf-8")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _load_or_generate_key(key_file: str | None) -> SignerKey:
    if key_file:
        p = Path(key_file)
        if p.exists():
            return SignerKey.from_keyfile(p)
        print(f"Key file not found: {p}; generating ephemeral key.", file=sys.stderr)
    return SignerKey.generate()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd")

    pub = sub.add_parser("publish", help="Publish a scorecard for a quarter.")
    pub.add_argument("--quarter", required=True,
                     help="Quarter identifier, e.g. 2026-Q2")
    pub.add_argument("--csv", type=Path, default=_DEFAULT_CSV,
                     help="last.csv to read (default: benchmarks/llm-marker-preservation/last.csv)")
    pub.add_argument("--corpus", type=Path, default=_DEFAULT_CORPUS,
                     help="corpus.jsonl for the sha256 field")
    pub.add_argument("--key-file", default=None,
                     help="Path to a SignerKey JSON file; auto-generates if absent")
    pub.add_argument("--no-sign", action="store_true",
                     help="Skip signing (scorecard will have an empty signature_chain)")

    check = sub.add_parser("check", help="Verify an archived scorecard's signature.")
    check.add_argument("quarter", help="Quarter identifier, e.g. 2026-Q2")

    verify_all = sub.add_parser("verify-all", help="Verify every archived scorecard.")

    args = parser.parse_args(argv)

    if args.cmd == "publish":
        rows = load_csv(args.csv)
        body = build_scorecard_body(args.quarter, rows, corpus_path=args.corpus)
        if args.no_sign:
            scorecard = {**body, "signature_chain": []}
        else:
            key = _load_or_generate_key(args.key_file)
            scorecard = sign_scorecard(body, key)
        dest = save_scorecard(scorecard)
        update_leaderboard(scorecard)
        print(f"Scorecard written: {dest}")
        print(f"Leaderboard updated: {_LEADERBOARD}")
        chain = scorecard.get("signature_chain", [])
        if chain:
            print(f"Signed by: {chain[0].get('signer', 'unknown')}")
        else:
            print("(unsigned — no signature_chain)")
        return 0

    elif args.cmd == "check":
        path = scorecard_path(args.quarter)
        if not path.exists():
            print(f"ERROR: scorecard not found at {path}", file=sys.stderr)
            return 1
        sc = json.loads(path.read_text(encoding="utf-8"))
        if not sc.get("signature_chain"):
            print("WARNING: scorecard has no signature chain (unsigned).")
            return 0
        if verify_scorecard(sc):
            print(f"OK: {args.quarter} signature chain verifies.")
            return 0
        print(f"FAIL: {args.quarter} signature chain is INVALID.", file=sys.stderr)
        return 1

    elif args.cmd == "verify-all":
        failed = 0
        found = list(_SCORECARDS_DIR.glob("*.scorecard.json"))
        if not found:
            print("No scorecards found.")
            return 0
        for sc_path in sorted(found):
            sc = json.loads(sc_path.read_text(encoding="utf-8"))
            chain = sc.get("signature_chain", [])
            if not chain:
                print(f"  SKIP (unsigned): {sc_path.name}")
                continue
            ok = verify_scorecard(sc)
            status = "OK  " if ok else "FAIL"
            print(f"  {status}: {sc_path.name}")
            if not ok:
                failed += 1
        return 1 if failed else 0

    else:
        parser.print_help()
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
