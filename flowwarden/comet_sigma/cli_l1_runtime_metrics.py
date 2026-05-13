"""CLI subcommand: print Prometheus exposition for the L1 runtime emitter.

Implements step #9 of ``COMET_SIGMA_1000.md``:

    Expose a Prometheus gauge per L1 feature derived from
    flowwarden/runtime/__init__.py runtime middleware.

The command is wired into the top-level ``flowwarden`` argparse tree
under ``flowwarden comet-sigma l1 runtime-metrics`` (see
:func:`register_runtime_metrics_subcommand`). It feeds runtime-middleware
events — taken from a saved :class:`flowwarden.runlog.RunLog` JSONL
file or from stdin — through a fresh
:class:`flowwarden.comet_sigma.l1_runtime.RuntimeTemporalBasisEmitter`,
projects the emitter onto a
:class:`flowwarden.comet_sigma.l1_runtime_prometheus.RuntimePrometheusExporter`,
and prints the resulting Prometheus 0.0.4 text-exposition output (or a
companion JSON document carrying both the AuditableArtifact identity
and the exposition text).

Honours the per-sublayer flag ``COMET_SIGMA_L1_PROMETHEUS`` (default
OFF). When the flag is OFF the command short-circuits with an
informational notice on stderr and exits 0 — mirroring the
zero-footprint contract of the in-process emitter. ``--ignore-flag``
overrides this for offline inspection.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .cli_l1_runtime import _replay, _resolve_events, _parse_windows
from .l1_runtime_prometheus import (
    DEFAULT_NAMESPACE,
    RuntimePrometheusExporter,
    is_l1_prometheus_enabled,
)
from .l1_runtime_projection import STANDARD_WINDOWS


def cmd_l1_runtime_metrics(args: argparse.Namespace) -> int:
    """Implementation of ``flowwarden comet-sigma l1 runtime-metrics``."""
    flag_on = is_l1_prometheus_enabled()
    if not flag_on and not args.ignore_flag:
        print(
            "INFO: COMET_SIGMA_L1_PROMETHEUS is OFF (set it to 1 to enable "
            "live L1 Prometheus exposition). Pass --ignore-flag to inspect "
            "anyway.",
            file=sys.stderr,
        )
        return 0

    events, source, run_id = _resolve_events(args)
    windows = _parse_windows(args.windows)
    emitter, last_ts = _replay(events)

    exporter = RuntimePrometheusExporter(
        run_id=run_id,
        windows=windows,
        base_features=tuple(emitter.base_feature_names),
        namespace=args.namespace,
    )
    exporter.update_from_emitter(emitter, now=last_ts)

    if args.format == "prometheus":
        sys.stdout.write(exporter.render())
    elif args.format == "json":
        artifact = exporter.to_auditable_artifact()
        # Both upstream AuditableArtifact and our local fallback expose
        # ``to_dict`` and ``src_sha256`` — keep the JSON byte-stable.
        try:
            art_dict = artifact.to_dict()
        except Exception:
            # Defensive: should never happen, but if a future upstream
            # AuditableArtifact lacks to_dict we still emit something useful.
            art_dict = {
                "name": getattr(artifact, "name", ""),
                "src_sha256": getattr(artifact, "src_sha256", ""),
            }
        payload = {
            "schema": "flowwarden.comet_sigma.cli/l1_runtime_prometheus.v1",
            "run_id": run_id,
            "source": source,
            "events_observed": int(emitter._events_observed),
            "flag_enabled": bool(flag_on),
            "windows": [w.label for w in windows],
            "namespace": args.namespace,
            "metric_names": list(exporter.gauge_names()),
            "expected_timeseries_count": exporter.expected_timeseries_count(),
            "artifact": art_dict,
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:  # pragma: no cover -- argparse choices guard this
        raise SystemExit(f"ERROR: unknown --format {args.format!r}")

    if args.persist:
        out_path = Path(args.persist)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(exporter.render(), encoding="utf-8")
        print(f"OK: wrote Prometheus exposition to {out_path}", file=sys.stderr)

    return 0


def register_runtime_metrics_subcommand(l1_sub: argparse._SubParsersAction) -> None:
    """Attach ``runtime-metrics`` to the existing ``l1`` subparsers tree."""
    p = l1_sub.add_parser(
        "runtime-metrics",
        help="print Prometheus exposition for the L1 runtime emitter "
             "(one gauge per L1 feature × window from a runlog or stdin)",
    )
    p.add_argument(
        "--runlog",
        default=None,
        help="path to a runlog JSONL file (as written by RunLog.write); "
             "the events are replayed deterministically through the same "
             "L1 emitter the runtime middleware uses on the hot path.",
    )
    p.add_argument(
        "--stdin",
        action="store_true",
        help="read JSONL events from stdin instead of a file",
    )
    p.add_argument(
        "--run-id",
        default=None,
        help="override the run id (default: derived from the run-log "
             "'run_start' event, else the file stem, else 'ad-hoc')",
    )
    p.add_argument(
        "--windows",
        default=None,
        help="comma-separated subset of {1s,10s,1m,10m} (default: all)",
    )
    p.add_argument(
        "--namespace",
        default=DEFAULT_NAMESPACE,
        help=f"Prometheus metric-name prefix (default: {DEFAULT_NAMESPACE})",
    )
    p.add_argument(
        "--format",
        choices=("prometheus", "json"),
        default="prometheus",
        help="output format: 'prometheus' (default, 0.0.4 text exposition) "
             "or 'json' (AuditableArtifact + exposition text)",
    )
    p.add_argument(
        "--ignore-flag",
        action="store_true",
        help="run even when COMET_SIGMA_L1_PROMETHEUS is OFF "
             "(otherwise the command short-circuits and prints a notice)",
    )
    p.add_argument(
        "--persist",
        default=None,
        help="optional path to write the Prometheus exposition text to disk",
    )
    p.set_defaults(fn=cmd_l1_runtime_metrics)


__all__ = [
    "cmd_l1_runtime_metrics",
    "register_runtime_metrics_subcommand",
]
