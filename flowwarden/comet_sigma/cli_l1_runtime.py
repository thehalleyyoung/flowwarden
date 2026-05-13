"""CLI subcommand: print the live L1 feature vector for runtime middleware.

Implements step #8 of ``COMET_SIGMA_1000.md``:

    Add a CLI subcommand that prints the live L1 feature vector for
    flowwarden/runtime/__init__.py runtime middleware.

The command is wired into the top-level ``flowwarden`` argparse tree
under :samp:`flowwarden comet-sigma l1 runtime` (see
:func:`register_comet_sigma_subcommands`). It feeds runtime-middleware
events — taken from a saved :class:`flowwarden.runlog.RunLog` JSONL
file or from stdin — through a fresh
:class:`flowwarden.comet_sigma.l1_runtime.RuntimeTemporalBasisEmitter`
and prints the resulting feature vector (or the structured 1 s / 10 s /
1 m / 10 m :class:`~flowwarden.comet_sigma.l1_runtime_projection.TemporalProjection`
when ``--projection`` is given).

The "live" qualifier in the step text refers to the *runtime
middleware* surface — the emitter is the same one ``AgentRun`` wires
on the hot path when ``COMET_SIGMA_L1_TEMPORAL`` is enabled. We do not
require a live in-process agent: the JSONL run-log is the canonical,
auditable serialization of every event the live middleware ever
emitted, so feeding it through the emitter offline reproduces the
exact feature vector the live emitter would have computed at
end-of-run. This matches the deterministic-replay contract documented
in :mod:`flowwarden.comet_sigma.l1_runtime_backfill`.

The subcommand is *read-only*: it does not write to disk unless the
caller passes ``--persist PATH`` (in which case the snapshot is
forwarded to :class:`L1EmissionStore` for AuditableArtifact /
ProvenanceChain emission). It honours the per-sublayer
``COMET_SIGMA_L1_TEMPORAL`` flag — when the flag is OFF and
``--ignore-flag`` is not given, the command emits a single
informational warning to stderr and exits with code 0 without
printing a vector. This keeps the runtime semantics consistent with
the in-process emitter (zero footprint when the flag is OFF) while
still allowing offline inspection on demand.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Iterable, Iterator

from .l1_runtime import (
    BASE_FEATURE_NAMES,
    DEFAULT_WINDOWS_SECONDS,
    RuntimeTemporalBasisEmitter,
    is_l1_temporal_enabled,
)
from .l1_runtime_backfill import iter_runlog_events
from .l1_runtime_projection import (
    STANDARD_WINDOWS,
    TemporalProjection,
    WindowSpec,
)


# ---------------------------------------------------------------------------
# Event sources
# ---------------------------------------------------------------------------


def _iter_stdin_events(stream: Any = None) -> Iterator[dict[str, Any]]:
    """Yield JSON-decoded events from a JSONL stream (default: stdin)."""
    src = stream if stream is not None else sys.stdin
    for raw in src:
        line = raw.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError as exc:
            raise SystemExit(f"ERROR: malformed event JSON on stdin: {exc}")
        if not isinstance(ev, dict):
            raise SystemExit(
                f"ERROR: stdin event is {type(ev).__name__!r}, expected JSON object"
            )
        yield ev


def _resolve_events(args: argparse.Namespace) -> tuple[list[dict[str, Any]], str, str]:
    """Materialise the event stream + derive ``(events, source_label, run_id)``.

    Realises the iterator into a list so we can both feed the emitter
    *and* derive the run id (and report event count) without re-reading
    the source.
    """
    if args.runlog and args.stdin:
        raise SystemExit("ERROR: --runlog and --stdin are mutually exclusive")
    if args.runlog:
        path = Path(args.runlog)
        if not path.exists():
            raise SystemExit(f"ERROR: runlog not found: {path}")
        events = list(iter_runlog_events(path))
        source = str(path)
    elif args.stdin:
        events = list(_iter_stdin_events())
        source = "<stdin>"
    else:
        raise SystemExit(
            "ERROR: no event source. Pass --runlog PATH or --stdin "
            "(see `flowwarden comet-sigma l1 runtime --help`)."
        )
    run_id = (
        args.run_id
        or _run_id_from_events(events)
        or (path.stem if args.runlog else "ad-hoc")
    )
    return events, source, run_id


def _run_id_from_events(events: Iterable[dict[str, Any]]) -> str | None:
    for ev in events:
        if ev.get("event") == "run_start" and ev.get("run_id"):
            return str(ev["run_id"])
    return None


# ---------------------------------------------------------------------------
# Window-spec parsing
# ---------------------------------------------------------------------------


_WINDOW_BY_LABEL = {w.label: w for w in STANDARD_WINDOWS}


def _parse_windows(spec: str | None) -> tuple[WindowSpec, ...]:
    """Parse a comma-separated label list (default: full standard grid).

    Accepts the standard labels ``1s,10s,1m,10m`` in any order; unknown
    labels yield a :class:`SystemExit` with a usage-style message so the
    CLI surfaces a helpful diagnostic without a Python traceback.
    """
    if not spec:
        return STANDARD_WINDOWS
    out: list[WindowSpec] = []
    seen: set[str] = set()
    for raw in spec.split(","):
        label = raw.strip()
        if not label:
            continue
        if label not in _WINDOW_BY_LABEL:
            valid = ", ".join(w.label for w in STANDARD_WINDOWS)
            raise SystemExit(
                f"ERROR: unknown window label {label!r}; expected one of {valid}"
            )
        if label in seen:
            continue
        seen.add(label)
        out.append(_WINDOW_BY_LABEL[label])
    if not out:
        return STANDARD_WINDOWS
    return tuple(out)


# ---------------------------------------------------------------------------
# Replay
# ---------------------------------------------------------------------------


def _replay(
    events: list[dict[str, Any]],
) -> tuple[RuntimeTemporalBasisEmitter, float | None]:
    """Replay ``events`` into a fresh deterministic-clock emitter.

    Mirrors the strategy of :func:`l1_runtime_backfill.backfill_events`
    so the offline feature vector is byte-equal to the in-process one
    at the same trailing event timestamp.
    """
    last_ts: float | None = None

    def _clock() -> float:
        return last_ts if last_ts is not None else 0.0

    emitter = RuntimeTemporalBasisEmitter(
        windows_seconds=DEFAULT_WINDOWS_SECONDS,
        base_feature_names=BASE_FEATURE_NAMES,
        clock=_clock,
    )
    for ev in events:
        ts_raw = ev.get("ts")
        if ts_raw is not None:
            try:
                last_ts = float(ts_raw)
            except (TypeError, ValueError):
                pass
        emitter.observe_event(ev)
    return emitter, last_ts


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def _render_table(vector: dict[str, float], *, top: int | None = None) -> str:
    """Render a dense feature vector as a fixed-width 2-column table."""
    items = sorted(vector.items())
    if top is not None and top > 0:
        # Surface the largest |value| entries first; helpful when a vector
        # is mostly zero (the common case for short runs).
        items = sorted(items, key=lambda kv: (-abs(kv[1]), kv[0]))[:top]
        items.sort(key=lambda kv: kv[0])
    if not items:
        return "(no features)\n"
    width = max(len(k) for k, _ in items)
    lines = [f"{k.ljust(width)}  {v:.6g}" for k, v in items]
    return "\n".join(lines) + "\n"


def _render_projection_table(proj: TemporalProjection) -> str:
    """Render a structured projection as base × window matrix per aggregate."""
    out: list[str] = []
    win_labels = [w.label for w in proj.windows]
    width_base = max((len(b) for b in proj.base_features), default=4)
    for ag in proj.aggregate_names:
        out.append(f"# aggregate: {ag}")
        header = "base".ljust(width_base) + "  " + "  ".join(
            w.rjust(10) for w in win_labels
        )
        out.append(header)
        for base in proj.base_features:
            cells = [
                f"{proj.feature(base, ag, w):>10.4g}" for w in win_labels
            ]
            out.append(base.ljust(width_base) + "  " + "  ".join(cells))
        out.append("")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Command entry point
# ---------------------------------------------------------------------------


def cmd_l1_runtime(args: argparse.Namespace) -> int:
    """Implementation of ``flowwarden comet-sigma l1 runtime``."""
    flag_on = is_l1_temporal_enabled()
    if not flag_on and not args.ignore_flag:
        print(
            "INFO: COMET_SIGMA_L1_TEMPORAL is OFF (set it to 1 to enable "
            "live L1 emission). Pass --ignore-flag to inspect anyway.",
            file=sys.stderr,
        )
        return 0

    events, source, run_id = _resolve_events(args)
    windows = _parse_windows(args.windows)
    emitter, last_ts = _replay(events)

    if args.projection:
        projection = TemporalProjection.from_emitter(
            emitter, run_id=run_id, now=last_ts, windows=windows,
        )
        if args.format == "json":
            payload = {
                "schema": "flowwarden.comet_sigma.cli/l1_runtime_projection.v1",
                "run_id": run_id,
                "source": source,
                "events_observed": int(emitter._events_observed),
                "flag_enabled": bool(flag_on),
                "projection": projection.to_dict(),
            }
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            print(f"# flowwarden L1 temporal_basis projection")
            print(f"# run_id={run_id} source={source} "
                  f"events={emitter._events_observed} flag={'on' if flag_on else 'off'}")
            print(_render_projection_table(projection))
    else:
        # Use the projection-derived flat vector when the user has
        # restricted the window set, so --windows narrows the output.
        if windows != STANDARD_WINDOWS:
            projection = TemporalProjection.from_emitter(
                emitter, run_id=run_id, now=last_ts, windows=windows,
            )
            vector = projection.flat_vector()
        else:
            vector = emitter.feature_vector(now=last_ts)
        if args.format == "json":
            payload = {
                "schema": "flowwarden.comet_sigma.cli/l1_runtime_feature_vector.v1",
                "run_id": run_id,
                "source": source,
                "events_observed": int(emitter._events_observed),
                "flag_enabled": bool(flag_on),
                "windows": [w.label for w in windows],
                "feature_vector": vector,
            }
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            print(f"# flowwarden L1 temporal_basis feature vector")
            print(f"# run_id={run_id} source={source} "
                  f"events={emitter._events_observed} flag={'on' if flag_on else 'off'}")
            print(_render_table(vector, top=args.top), end="")

    if args.persist:
        # Optional: forward the snapshot through the L1EmissionStore so
        # the call carries through the AuditableArtifact / ProvenanceChain
        # plumbing exactly as the live runtime would.
        from .l1_runtime_store import L1EmissionStore
        store = L1EmissionStore(run_id=run_id)
        store.record_snapshot(emitter, now=last_ts, note=f"cli@{source}")
        out_path = store.write_jsonl(args.persist)
        print(f"OK: persisted snapshot to {out_path}", file=sys.stderr)

    return 0


# ---------------------------------------------------------------------------
# argparse registration
# ---------------------------------------------------------------------------


def register_comet_sigma_subcommands(sub: argparse._SubParsersAction) -> None:
    """Attach the ``comet-sigma`` command tree to a top-level subparsers obj.

    Called from :func:`flowwarden.cli.main`. Kept in this module (and
    not in ``cli.py``) so the integration's lifecycle is co-located
    with the rest of the comet-sigma wiring.
    """
    cs = sub.add_parser(
        "comet-sigma",
        help="Comet-Σ L1..L6 introspection / inspection commands",
    )
    cs_sub = cs.add_subparsers(dest="csub", required=True)

    l1 = cs_sub.add_parser("l1", help="L1 substrate (temporal_basis, ...)")
    l1_sub = l1.add_subparsers(dest="l1cmd", required=True)

    rt = l1_sub.add_parser(
        "runtime",
        help="print the live L1 feature vector for runtime middleware "
             "(events sourced from a runlog JSONL file or stdin)",
    )
    rt.add_argument(
        "--runlog",
        default=None,
        help="path to a runlog JSONL file (as written by RunLog.write); "
             "the events are replayed deterministically through the same "
             "L1 emitter the runtime middleware uses on the hot path.",
    )
    rt.add_argument(
        "--stdin",
        action="store_true",
        help="read JSONL events from stdin instead of a file",
    )
    rt.add_argument(
        "--run-id",
        default=None,
        help="override the run id (default: derived from the run-log "
             "'run_start' event, else the file stem, else 'ad-hoc')",
    )
    rt.add_argument(
        "--projection",
        action="store_true",
        help="print the structured 1s/10s/1m/10m TemporalProjection "
             "instead of the flat feature vector",
    )
    rt.add_argument(
        "--windows",
        default=None,
        help="comma-separated subset of {1s,10s,1m,10m} (default: all)",
    )
    rt.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="output format (default: table)",
    )
    rt.add_argument(
        "--top",
        type=int,
        default=None,
        help="when --format=table and not --projection, only show the N "
             "feature names with the largest |value| (default: all)",
    )
    rt.add_argument(
        "--ignore-flag",
        action="store_true",
        help="run even when COMET_SIGMA_L1_TEMPORAL is OFF "
             "(otherwise the command short-circuits and prints a notice)",
    )
    rt.add_argument(
        "--persist",
        default=None,
        help="optional path to write the resulting snapshot to as "
             "JSONL via L1EmissionStore (also extends the upstream "
             "comet_sigma.audit.ProvenanceChain when the package is "
             "installed)",
    )
    rt.set_defaults(fn=cmd_l1_runtime)

    # ------ runtime-metrics: Prometheus exposition (step #9) -------------
    from .cli_l1_runtime_metrics import register_runtime_metrics_subcommand
    register_runtime_metrics_subcommand(l1_sub)

    # ------ backfill: historical runlog replay (step #4 / step 176) ------
    from .cli_l1_runtime_backfill import register_backfill_subcommand
    register_backfill_subcommand(l1_sub)

    # ------ L2 sublayer (step 179) ----------------------------------------
    l2 = cs_sub.add_parser("l2", help="L2 substrate (decision_basis, ...)")
    l2_sub = l2.add_subparsers(dest="l2cmd", required=True)

    from .cli_l2_decisions import register_l2_decisions_subcommand
    register_l2_decisions_subcommand(l2_sub)

    # ------ L3 sublayer (step 180) ----------------------------------------
    l3 = cs_sub.add_parser("l3", help="L3 substrate (label_flow, ...)")
    l3_sub = l3.add_subparsers(dest="l3cmd", required=True)

    from .cli_l3_label_flow import register_l3_flows_subcommand
    register_l3_flows_subcommand(l3_sub)


__all__ = [
    "cmd_l1_runtime",
    "register_comet_sigma_subcommands",
]
