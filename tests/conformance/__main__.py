"""``python -m tests.conformance`` — FW-IFC and adapter conformance CLI.

Two harness groups are available via subcommand prefixes:

FW-IFC wire-format conformance (§52)::

    python3 -m tests.conformance plan         # emit test plan JSON
    python3 -m tests.conformance self         # run Python reference target
    python3 -m tests.conformance verify --report report.json

Adapter runtime conformance (§70)::

    python3 -m tests.conformance adapters self     # run certified adapters
    python3 -m tests.conformance adapters plan     # adapter scenario list
    python3 -m tests.conformance adapters verify --report report.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .harness import (
    HARNESS_FORMAT_VERSION,
    PythonReferenceTarget,
    run_conformance,
    test_plan,
    verify_external_report,
)
from .adapter_harness import (
    ADAPTER_HARNESS_VERSION,
    ALL_SCENARIO_IDS,
    run_adapter_conformance,
)


# ---------------------------------------------------------------------------
# Wire-format harness subcommands
# ---------------------------------------------------------------------------


def _cmd_plan(args: argparse.Namespace) -> int:
    plan = test_plan()
    out = json.dumps(plan, sort_keys=True, indent=2)
    if args.out:
        Path(args.out).write_text(out + "\n", encoding="utf-8")
    else:
        sys.stdout.write(out + "\n")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    report_path = Path(args.report)
    payload = json.loads(report_path.read_text(encoding="utf-8"))
    verdict = verify_external_report(payload)
    sys.stdout.write(verdict.summary() + "\n")
    if args.json:
        sys.stdout.write(verdict.to_json() + "\n")
    return 0 if verdict.is_clean else 1


def _cmd_self(args: argparse.Namespace) -> int:
    """Run the Python reference target end-to-end and emit a report."""
    report = run_conformance(PythonReferenceTarget())
    sys.stdout.write(report.summary() + "\n")
    if args.json:
        sys.stdout.write(report.to_json() + "\n")
    return 0 if report.is_clean else 1


# ---------------------------------------------------------------------------
# Adapter conformance subcommands
# ---------------------------------------------------------------------------


def _cmd_adapters_self(args: argparse.Namespace) -> int:
    """Run all certified adapter targets and report."""
    from .certified_adapters import CERTIFIED_ADAPTERS

    overall_clean = True
    for ecosystem, target in CERTIFIED_ADAPTERS:
        report = run_adapter_conformance(target)
        sys.stdout.write(f"\n--- {ecosystem} ({target.name}) ---\n")
        sys.stdout.write(report.summary() + "\n")
        if args.json:
            sys.stdout.write(report.to_json() + "\n")
        if not report.is_clean:
            overall_clean = False
    return 0 if overall_clean else 1


def _cmd_adapters_plan(args: argparse.Namespace) -> int:
    """Emit the adapter conformance scenario list as JSON."""
    plan = {
        "harness_version": ADAPTER_HARNESS_VERSION,
        "scenarios": [
            {
                "scenario_id": sid,
                "applicable_to": list(
                    sorted(
                        ["tool"] if sid == "tool_return_tagging"
                        else ["llm"] if sid in ("marker_injection", "marker_parse")
                        else ["tool", "llm"]
                    )
                ),
            }
            for sid in ALL_SCENARIO_IDS
        ],
    }
    out = json.dumps(plan, sort_keys=True, indent=2)
    if args.out:
        Path(args.out).write_text(out + "\n", encoding="utf-8")
    else:
        sys.stdout.write(out + "\n")
    return 0


def _cmd_adapters_verify(args: argparse.Namespace) -> int:
    """Verify an external adapter conformance report.

    The external report must be a JSON object with:
    {
      "harness_version": "fw-adapter-conformance-v0.1",
      "target": {"name": "...", "language": "...", "adapter_type": "..."},
      "results": [
        {"scenario_id": "...", "outcome": "PASS|FAIL|SKIP|ERROR",
         "message": "...", "details": {...}},
        ...
      ]
    }

    Exit code 0 iff all results are PASS or SKIP (is_clean).
    """
    from .adapter_harness import AdapterConformanceReport, ScenarioResult, ScenarioOutcome

    report_path = Path(args.report)
    payload = json.loads(report_path.read_text(encoding="utf-8"))

    if payload.get("harness_version") != ADAPTER_HARNESS_VERSION:
        sys.stderr.write(
            f"Unsupported harness_version: {payload.get('harness_version')!r}. "
            f"Expected: {ADAPTER_HARNESS_VERSION!r}\n"
        )
        return 2

    tgt = payload.get("target", {})
    results = [
        ScenarioResult(
            scenario_id=r["scenario_id"],
            outcome=ScenarioOutcome(r["outcome"]),
            message=r.get("message", ""),
            details=r.get("details", {}),
        )
        for r in payload.get("results", [])
    ]
    report = AdapterConformanceReport(
        target_name=tgt.get("name", "unknown"),
        target_language=tgt.get("language", "unknown"),
        adapter_type=tgt.get("adapter_type", "unknown"),
        results=results,
    )
    sys.stdout.write(report.summary() + "\n")
    if args.json:
        sys.stdout.write(report.to_json() + "\n")
    return 0 if report.is_clean else 1


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m tests.conformance",
        description=(
            "flowwarden conformance harnesses.\n"
            f"  wire-format: {HARNESS_FORMAT_VERSION}\n"
            f"  adapter:     {ADAPTER_HARNESS_VERSION}"
        ),
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    # Wire-format subcommands
    p_plan = sub.add_parser("plan", help="Emit the FW-IFC wire-format test plan as JSON.")
    p_plan.add_argument("--out", help="Write to this path instead of stdout.", default=None)
    p_plan.set_defaults(func=_cmd_plan)

    p_verify = sub.add_parser(
        "verify",
        help="Verify a wire-format binding report against on-disk vectors.",
    )
    p_verify.add_argument("--report", required=True, help="Path to the binding's JSON report.")
    p_verify.add_argument("--json", action="store_true", help="Also emit full JSON report.")
    p_verify.set_defaults(func=_cmd_verify)

    p_self = sub.add_parser("self", help="Run the Python reference target.")
    p_self.add_argument("--json", action="store_true")
    p_self.set_defaults(func=_cmd_self)

    # Adapter conformance subgroup
    p_adapters = sub.add_parser("adapters", help="Adapter runtime conformance subcommands.")
    asub = p_adapters.add_subparsers(dest="adapters_cmd", required=True)

    p_a_self = asub.add_parser("self", help="Run all certified adapter targets.")
    p_a_self.add_argument("--json", action="store_true")
    p_a_self.set_defaults(func=_cmd_adapters_self)

    p_a_plan = asub.add_parser("plan", help="Emit adapter scenario list as JSON.")
    p_a_plan.add_argument("--out", default=None)
    p_a_plan.set_defaults(func=_cmd_adapters_plan)

    p_a_verify = asub.add_parser("verify", help="Verify an external adapter report.")
    p_a_verify.add_argument("--report", required=True)
    p_a_verify.add_argument("--json", action="store_true")
    p_a_verify.set_defaults(func=_cmd_adapters_verify)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover — exercised via subprocess in tests
    raise SystemExit(main())
