"""flowwarden command-line entry point.

Implements the README §7 surface:

  flowwarden static  PATH [--policy P] [--sarif OUT]
  flowwarden policy lint POLICY
  flowwarden trace   RUNLOG --explain "step:N[:bytes:lo-hi|:output]"
  flowwarden attest  RUNLOG --policy POLICY [--secret-env NAME] --output OUT
  flowwarden verify  ATTESTATION --secret-env NAME [--policy POLICY]
  flowwarden bench   [--tools N] [--depth D] [--seed S]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

from . import parse_policy
from .provenance.attestation import (
    ProvenanceAttestation,
    sign_attestation,
    verify_attestation,
)
from .runlog import ExplainSelector, RunLog, render_explain
from .static import analyse_flows, discover_tools, to_sarif


# ---------------------------------------------------------------------------
# static
# ---------------------------------------------------------------------------


def cmd_static(args: argparse.Namespace) -> int:
    policy = None
    if getattr(args, "policy", None):
        policy_src = Path(args.policy).read_text(encoding="utf-8")
        try:
            policy = parse_policy(policy_src)
        except SyntaxError as exc:
            print(f"ERROR: policy parse failed: {exc}", file=sys.stderr)
            return 2
    result = analyse_flows(args.path, policy=policy)
    report = {
        "version": "0.0.1",
        "tools": [
            {"name": t.name, "file": t.file, "line": t.line, "returns": t.returns, "accepts": t.accepts}
            for t in result.tools
        ],
        "flows": [
            {
                "source_tool": f.source_tool,
                "sink_tool": f.sink_tool,
                "sink_arg": f.sink_arg,
                "labels": f.label_names(),
                "via": f.via,
                "file": f.file,
                "line": f.line,
            }
            for f in result.flows
        ],
        "violations": [
            {
                "rule_id": v.rule_id,
                "level": v.level,
                "rule": v.rule_text,
                "policy_line": v.policy_line,
                "message": v.message,
                "file": v.flow.file,
                "line": v.flow.line,
                "source_tool": v.flow.source_tool,
                "sink_tool": v.flow.sink_tool,
                "labels": v.flow.label_names(),
            }
            for v in result.violations
        ],
    }
    if getattr(args, "sarif", None):
        sarif = to_sarif(result)
        Path(args.sarif).write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    has_errors = any(v.level == "error" for v in result.violations)
    return 1 if (has_errors and not getattr(args, "no_fail", False)) else 0


# ---------------------------------------------------------------------------
# policy lint
# ---------------------------------------------------------------------------


def cmd_policy_lint(args: argparse.Namespace) -> int:
    src = Path(args.policy).read_text(encoding="utf-8")
    try:
        policy = parse_policy(src)
    except SyntaxError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(f"OK: {len(policy.rules)} rule(s), {len(policy.config)} config entries")
    for r in policy.rules:
        print(f"  policy.fw:{r.line} {r.kind:<7} {r}")
    return 0


# ---------------------------------------------------------------------------
# trace
# ---------------------------------------------------------------------------


def cmd_trace(args: argparse.Namespace) -> int:
    log = RunLog.read(args.runlog)
    if not args.explain:
        graph = log.to_graph()
        print(json.dumps(graph.to_json(), indent=2))
        return 0
    try:
        sel = ExplainSelector.parse(args.explain)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(render_explain(log, sel))
    return 0


# ---------------------------------------------------------------------------
# attest / verify
# ---------------------------------------------------------------------------


def cmd_attest(args: argparse.Namespace) -> int:
    log = RunLog.read(args.runlog)
    graph = log.to_graph()
    response = log.response_text()
    decisions = log.decisions()
    policy_version = log.policy_version() or "policy.fw@unknown"
    if args.policy:
        body = Path(args.policy).read_text(encoding="utf-8")
        digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
        policy_version = f"{Path(args.policy).name}@sha256:{digest[:12]}"
    att = ProvenanceAttestation.from_run(
        graph,
        response_text=response,
        policy_version=policy_version,
        policy_decisions=decisions,
    )
    secret = _secret_from_env(args.secret_env)
    sign_attestation(att, secret)
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(att.to_json(), indent=2), encoding="utf-8")
    print(f"OK: signed attestation written to {out_path}  ({att.sig[:32]}...)")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    body = json.loads(Path(args.attestation).read_text(encoding="utf-8"))
    sig = body.pop("sig", "")
    att = ProvenanceAttestation(
        run_id=body.get("run_id", ""),
        response_hash=body.get("response_hash", ""),
        provenance_graph_hash=body.get("provenance_graph_hash", ""),
        label_inheritance=body.get("label_inheritance", []),
        policy_version=body.get("policy_version", ""),
        policy_decisions=body.get("policy_decisions", []),
        signer=body.get("signer", ""),
        sig=sig,
        schema=body.get("schema", "cyclonedx-ai/1.0-flowwarden"),
    )
    secret = _secret_from_env(args.secret_env)
    ok = verify_attestation(att, secret)
    if ok:
        print(f"OK: attestation {Path(args.attestation).name} verified ({att.sig[:32]}...)")
        return 0
    print("FAIL: attestation signature did not verify", file=sys.stderr)
    return 1


def _secret_from_env(name: str) -> bytes:
    val = os.environ.get(name)
    if not val:
        return b"flowwarden-dev-key"
    return val.encode("utf-8")


# ---------------------------------------------------------------------------
# bench --- sidechannel preservation per LLM model class
# ---------------------------------------------------------------------------


def cmd_bench(args: argparse.Namespace) -> int:
    """Synthetic benchmark: build N×D labelled segments, run a battery
    of perturbations modelling different LLM behaviours, and report
    marker-preservation and approximate-recovery rates.
    """
    from .labels import Label, LabelSet
    from .sidechannel import (
        Sidechannel,
        approximate_label_recovery,
        embed_markers,
        parse_markers,
        strip_markers,
    )

    import random

    rng = random.Random(args.seed)

    perturbations = {
        "identity": lambda s: s,
        "paraphrase": lambda s: f"Sure - {s} (end)",
        "interleave": lambda s: s.replace("</fw:span>", "</fw:span> ", 1),
        "strip_markers": strip_markers,
        "truncate_30": lambda s: s[:30],
    }

    rows = []
    total_segments = max(1, args.tools * args.depth)
    for name, fn in perturbations.items():
        marker_kept = 0
        approx_kept = 0
        for _ in range(total_segments):
            sc = Sidechannel()
            label = LabelSet({Label(f"l{rng.randrange(1, 5)}")})
            body = f"secret-token-{rng.randrange(10**6):06d} alpha bravo charlie"
            text = f"context: {body} more text"
            marked, _ = embed_markers(text, [(body, label)], sc)
            perturbed = fn(marked)
            spans = parse_markers(perturbed, sc)
            if spans:
                marker_kept += 1
                continue
            spans = approximate_label_recovery(perturbed, sc, threshold=0.3)
            if spans:
                approx_kept += 1
        recovered = marker_kept + approx_kept
        rows.append(
            {
                "perturbation": name,
                "segments": total_segments,
                "marker_preservation": round(marker_kept / total_segments, 4),
                "approx_recovery": round(approx_kept / total_segments, 4),
                "total_recovery": round(recovered / total_segments, 4),
            }
        )

    report = {
        "tools": args.tools,
        "depth": args.depth,
        "seed": args.seed,
        "total_segments": total_segments,
        "results": rows,
    }
    print(json.dumps(report, indent=2))
    return 0


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="flowwarden")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("static", help="discover @tool definitions in a tree")
    s.add_argument("path")
    s.add_argument("--policy", default=None, help="evaluate flows against this policy file")
    s.add_argument("--sarif", default=None, help="write SARIF report to this path")
    s.add_argument("--no-fail", action="store_true", help="exit 0 even when violations are found")
    s.set_defaults(fn=cmd_static)

    pol = sub.add_parser("policy", help="policy operations")
    pol_sub = pol.add_subparsers(dest="pcmd", required=True)
    lint = pol_sub.add_parser("lint")
    lint.add_argument("policy")
    lint.set_defaults(fn=cmd_policy_lint)

    tr = sub.add_parser("trace", help="render a saved run-log JSONL")
    tr.add_argument("runlog")
    tr.add_argument(
        "--explain", default=None,
        help='selector like "step:3" or "step:3:bytes:0-40"',
    )
    tr.set_defaults(fn=cmd_trace)

    at = sub.add_parser("attest", help="produce a signed CycloneDX-AI attestation")
    at.add_argument("runlog")
    at.add_argument("--policy", default=None)
    at.add_argument("--secret-env", default="FLOWWARDEN_SIGNING_KEY")
    at.add_argument("--output", required=True)
    at.set_defaults(fn=cmd_attest)

    vr = sub.add_parser("verify", help="verify an attestation signature")
    vr.add_argument("attestation")
    vr.add_argument("--secret-env", default="FLOWWARDEN_SIGNING_KEY")
    vr.add_argument("--policy", default=None)
    vr.set_defaults(fn=cmd_verify)

    bn = sub.add_parser("bench", help="sidechannel preservation benchmark")
    bn.add_argument("--tools", type=int, default=20)
    bn.add_argument("--depth", type=int, default=4)
    bn.add_argument("--seed", type=int, default=0)
    bn.set_defaults(fn=cmd_bench)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
