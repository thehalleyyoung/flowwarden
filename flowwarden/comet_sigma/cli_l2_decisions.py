"""CLI subcommand: ``flowwarden comet-sigma l2 decisions``.

Implements step #179 of ``100_STEPS.md``:

    Print L2 decision-basis feature summary for per-rule fired/not-fired
    counts and drift, sourced from a flowwarden runlog JSONL file or stdin.

Usage::

    flowwarden comet-sigma l2 decisions [--runlog PATH] [--stdin]
        [--format {table,json}] [--ignore-flag]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .l2_decisions import DecisionBasisEmitter, is_l2_decisions_enabled


# ---------------------------------------------------------------------------
# Command implementation
# ---------------------------------------------------------------------------

def cmd_l2_decisions(args: argparse.Namespace) -> int:
    """Implementation of ``flowwarden comet-sigma l2 decisions``."""
    flag_on = is_l2_decisions_enabled()
    if not flag_on and not args.ignore_flag:
        print(
            "INFO: COMET_SIGMA_L2_DECISIONS is OFF (set it to 1 to enable "
            "live L2 decision-basis features). Pass --ignore-flag to inspect "
            "anyway.",
            file=sys.stderr,
        )
        return 0

    emitter = DecisionBasisEmitter()
    event_count = 0

    # Feed events from file or stdin.
    if getattr(args, "stdin", False):
        source = sys.stdin
    elif getattr(args, "runlog", None):
        try:
            source = open(args.runlog, encoding="utf-8")
        except OSError as exc:
            print(f"ERROR: cannot open {args.runlog!r}: {exc}", file=sys.stderr)
            return 1
    else:
        source = sys.stdin

    try:
        for line in source:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            # Extract rule outcomes from the event if present.
            rule_outcomes = event.get("rule_outcomes") or event.get("policy_rule_outcomes")
            if isinstance(rule_outcomes, dict):
                ts = event.get("ts") or event.get("timestamp")
                for rule_name, fired in rule_outcomes.items():
                    emitter.observe_decision(str(rule_name), fired=bool(fired))
                event_count += 1
    finally:
        if getattr(args, "runlog", None) and source is not sys.stdin:
            source.close()

    summary = emitter.summary()

    if args.format == "json":
        output: dict[str, Any] = {
            "source": "flowwarden.comet_sigma.l2_decisions",
            "event_count": event_count,
            "rules": summary,
            "feature_vector": emitter.feature_vector(),
        }
        print(json.dumps(output, indent=2))
    else:
        if not summary:
            print("(no rule decisions observed)")
            return 0
        # Table header.
        headers = ["rule", "observations", "fire_rate_w1s", "fire_rate_w10s",
                   "fire_rate_w60s", "drift_w1s", "drift_w60s"]
        col_w = max((len(h) for h in headers), default=12)
        rule_w = max((len(row["rule"]) for row in summary), default=4)
        rule_w = max(rule_w, 4)
        print(f"{'rule':<{rule_w}}  {'obs':>5}  {'fire/1s':>10}  {'fire/10s':>10}  "
              f"{'fire/60s':>10}  {'drift/1s':>10}  {'drift/60s':>10}")
        print("-" * (rule_w + 70))
        for row in summary:
            print(
                f"{row['rule']:<{rule_w}}  "
                f"{row['observations']:>5}  "
                f"{row.get('fire_rate_w1s', 0.0):>10.4f}  "
                f"{row.get('fire_rate_w10s', 0.0):>10.4f}  "
                f"{row.get('fire_rate_w60s', 0.0):>10.4f}  "
                f"{row.get('drift_w1s', 0.0):>10.6f}  "
                f"{row.get('drift_w60s', 0.0):>10.6f}"
            )
    return 0


# ---------------------------------------------------------------------------
# Subcommand registration
# ---------------------------------------------------------------------------

def register_l2_decisions_subcommand(l2_sub: "argparse._SubParsersAction") -> None:
    """Attach ``flowwarden comet-sigma l2 decisions`` to the l2 subparser."""
    p = l2_sub.add_parser(
        "decisions",
        help="print L2 decision-basis feature summary (per-rule fire rates and drift)",
    )
    p.add_argument(
        "--runlog",
        default=None,
        help="path to a runlog JSONL file containing rule_outcomes events",
    )
    p.add_argument(
        "--stdin",
        action="store_true",
        help="read JSONL events from stdin instead of a file",
    )
    p.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="output format (default: table)",
    )
    p.add_argument(
        "--ignore-flag",
        action="store_true",
        help="run even when COMET_SIGMA_L2_DECISIONS is OFF",
    )
    p.set_defaults(fn=cmd_l2_decisions)


__all__ = ["cmd_l2_decisions", "register_l2_decisions_subcommand"]
