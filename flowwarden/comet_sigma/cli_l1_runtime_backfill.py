"""CLI subcommand: backfill historical runlog traces into the L1 temporal basis store.

Implements step #4 of ``COMET_SIGMA_1000.md`` CLI surface (step 176 of
100_STEPS.md):

    Add ``flowwarden comet-sigma l1 backfill`` subcommand that reads a saved
    runlog and emits an L1 feature vector for each contiguous window.

The command is wired into the top-level ``flowwarden`` argparse tree under
``flowwarden comet-sigma l1 backfill`` (see
:func:`register_backfill_subcommand`).

Two modes of operation:

* **Single-file** (``--runlog PATH``): replay one JSONL trace, optionally
  writing snapshots to a JSONL persist file.
* **Directory** (``--dir PATH``): walk the directory for ``*.jsonl`` files
  and backfill each in turn, writing per-run ``*.l1.jsonl`` output to
  ``--persist-dir``.

All output is JSON on stdout; progress / warnings go to stderr.

Honours the per-sublayer flag ``COMET_SIGMA_L1_BACKFILL`` (default OFF).
When the flag is OFF the command short-circuits with an informational notice
unless ``--ignore-flag`` is given.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .l1_runtime_backfill import (
    L1_BACKFILL_FLAG,
    backfill_directory,
    backfill_runlog,
    is_l1_backfill_enabled,
)


def cmd_l1_backfill(args: argparse.Namespace) -> int:
    """Implementation of ``flowwarden comet-sigma l1 backfill``."""
    flag_on = is_l1_backfill_enabled()
    if not flag_on and not args.ignore_flag:
        print(
            f"INFO: {L1_BACKFILL_FLAG} is OFF (set it to 1 to enable L1 "
            "backfill). Pass --ignore-flag to run anyway.",
            file=sys.stderr,
        )
        return 0

    if args.dir and args.runlog:
        print("ERROR: --dir and --runlog are mutually exclusive", file=sys.stderr)
        return 1

    if args.dir:
        return _run_directory(args)
    if args.runlog:
        return _run_single(args)

    print(
        "ERROR: no event source. Pass --runlog PATH or --dir DIR.",
        file=sys.stderr,
    )
    return 1


def _run_single(args: argparse.Namespace) -> int:
    """Backfill a single runlog file."""
    src = Path(args.runlog)
    if not src.exists():
        print(f"ERROR: runlog not found: {src}", file=sys.stderr)
        return 1

    persist_path = Path(args.persist) if args.persist else None
    snapshot_every = args.snapshot_every

    try:
        store, report = backfill_runlog(
            src,
            run_id=args.run_id or None,
            persist_path=persist_path,
            snapshot_every=snapshot_every,
        )
    except Exception as exc:
        print(f"ERROR: backfill failed: {exc}", file=sys.stderr)
        return 1

    report_dict = report.to_dict()
    if args.format == "json":
        print(json.dumps(report_dict, indent=2, sort_keys=True))
    else:
        # Human-readable summary
        print(f"run_id:             {report.run_id}")
        print(f"events_replayed:    {report.events_replayed}")
        print(f"snapshots_recorded: {report.snapshots_recorded}")
        if report.first_event_ts is not None:
            print(f"first_event_ts:     {report.first_event_ts}")
        if report.last_event_ts is not None:
            print(f"last_event_ts:      {report.last_event_ts}")
        if report.persist_path:
            print(f"persist_path:       {report.persist_path}")

    return 0


def _run_directory(args: argparse.Namespace) -> int:
    """Backfill all runlogs in a directory."""
    src_dir = Path(args.dir)
    if not src_dir.is_dir():
        print(f"ERROR: not a directory: {src_dir}", file=sys.stderr)
        return 1

    persist_dir = Path(args.persist_dir) if args.persist_dir else None
    snapshot_every = args.snapshot_every

    try:
        result = backfill_directory(
            src_dir,
            persist_dir=persist_dir,
            snapshot_every=snapshot_every,
        )
    except Exception as exc:
        print(f"ERROR: directory backfill failed: {exc}", file=sys.stderr)
        return 1

    reports = {rid: report.to_dict() for rid, (_store, report) in result.items()}

    if args.format == "json":
        print(json.dumps({"runs": reports}, indent=2, sort_keys=True))
    else:
        for rid, rep in sorted(reports.items()):
            print(
                f"{rid}: {rep['events_replayed']} events, "
                f"{rep['snapshots_recorded']} snapshots"
                + (f", -> {rep['persist_path']}" if rep.get("persist_path") else "")
            )

    return 0


def register_backfill_subcommand(l1_sub: argparse._SubParsersAction) -> None:
    """Attach ``backfill`` to the existing ``l1`` subparsers tree."""
    p = l1_sub.add_parser(
        "backfill",
        help="backfill historical runlog traces into the L1 temporal basis "
             "store (one L1 feature vector per contiguous window)",
    )
    src = p.add_mutually_exclusive_group()
    src.add_argument(
        "--runlog",
        default=None,
        help="path to a single runlog JSONL file to backfill",
    )
    src.add_argument(
        "--dir",
        default=None,
        help="path to a directory of *.jsonl runlog files to backfill in bulk",
    )
    p.add_argument(
        "--run-id",
        default=None,
        help="override the run id (default: from the run_start event or file stem)",
    )
    p.add_argument(
        "--snapshot-every",
        type=int,
        default=None,
        dest="snapshot_every",
        help="record an intermediate snapshot every N events in addition "
             "to the final one (default: final-only)",
    )
    p.add_argument(
        "--persist",
        default=None,
        help="path to write per-snapshot JSONL output when using --runlog",
    )
    p.add_argument(
        "--persist-dir",
        default=None,
        dest="persist_dir",
        help="directory to write per-run JSONL output when using --dir",
    )
    p.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="output format: 'table' (default, human-readable) or 'json'",
    )
    p.add_argument(
        "--ignore-flag",
        action="store_true",
        help=f"run even when {L1_BACKFILL_FLAG} is OFF",
    )
    p.set_defaults(fn=cmd_l1_backfill)


__all__ = [
    "cmd_l1_backfill",
    "register_backfill_subcommand",
]
