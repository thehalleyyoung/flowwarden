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
    attestation_from_json,
    sign_attestation,
    sign_attestation_ed25519,
    verify_attestation,
    verify_attestation_ed25519,
)
from .provenance.signing import SignerKey, signers_of
from .runlog import ExplainSelector, RunLog, render_explain
from .static import analyse_flows, discover_tools, to_sarif
from .regression import (
    RegressionThresholds,
    analyze as regression_analyze,
    summarize_runs as regression_summarize_runs,
    to_json as regression_to_json,
    to_markdown as regression_to_markdown,
)
from .ci import (
    ACTION_YML,
    GITLAB_CI_YML,
    add_partial_fingerprints,
    diff_against_baseline,
    extract_baseline,
    severity_filter,
    summarise as ci_summarise,
    to_gitlab_codequality,
    to_pr_comment,
    to_step_summary,
    to_workflow_commands,
)
from .transparency import (
    TransparencyLog,
    AttestationReceipt,
    SignedTreeHead,
    MultiTenantTransparencyRegistry,
    anchor_attestation,
    verify_attestation_receipt,
)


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


def cmd_policy_presets(args: argparse.Namespace) -> int:
    """List bundled presets (OWASP LLM Top 10 by default; pass
    ``--framework all`` to list every regulatory framework)."""
    from .presets import (
        FRAMEWORKS,
        OWASP_LLM_TOP10,
        PRESETS,
        filter_presets,
        load_preset,
        load_framework_bundle,
        _framework_lookup,
    )

    framework_arg = getattr(args, "framework", None)
    show_all = framework_arg is not None and framework_arg.lower() == "all"

    if show_all:
        sel_by_fw = {fw_id: filter_presets(framework=fw_id) for fw_id in FRAMEWORKS}
    elif framework_arg:
        fw_id = _framework_lookup(framework_arg)
        if fw_id is None:
            print(f"ERROR: unknown framework {framework_arg!r}; "
                  f"valid: {', '.join(FRAMEWORKS)} | all",
                  file=sys.stderr)
            return 1
        sel_by_fw = {fw_id: filter_presets(framework=fw_id)}
    else:
        sel_by_fw = {"OWASP_LLM_TOP10": list(OWASP_LLM_TOP10.values())}

    if getattr(args, "json", False):
        out = []
        for fw_id, infos in sel_by_fw.items():
            for info in infos:
                pol = load_preset(info.qualified_id)
                out.append({
                    "id": info.id,
                    "qualified_id": info.qualified_id,
                    "framework": info.framework,
                    "title": info.title,
                    "summary": info.summary,
                    "filename": info.filename,
                    "severity": info.severity,
                    "tags": list(info.tags),
                    "rules": len(pol.rules),
                    "temporal_rules": len(pol.temporal_rules),
                    "config_entries": len(pol.config),
                })
        print(json.dumps(out, indent=2))
        return 0

    for fw_id, infos in sel_by_fw.items():
        fw = FRAMEWORKS[fw_id]
        print(f"{fw.title} ({len(infos)} preset(s)):")
        for info in infos:
            pol = load_preset(info.qualified_id)
            print(f"  {info.qualified_id}  [{info.severity}]  {info.title}")
            print(f"        {info.summary}")
            print(f"        rules={len(pol.rules)} "
                  f"temporal={len(pol.temporal_rules)} "
                  f"config={len(pol.config)} "
                  f"tags={','.join(info.tags) if info.tags else '-'}")
        print()
    return 0


def cmd_policy_show(args: argparse.Namespace) -> int:
    """Print the source of a bundled preset (or 'all'/framework for a bundle)."""
    from .presets import (
        OWASP_LLM_TOP10,
        PRESETS,
        _bundle_source,
        _normalise,
        _resolve,
        filter_presets,
    )
    name = args.name
    # Try the unified resolver first; falls back to legacy semantics.
    try:
        fw_id, pid = _resolve(name)
    except KeyError:
        # Legacy path (also raises KeyError for unknown names).
        key = _normalise(name)
        if key == "__bundle__":
            print(_bundle_source())
        else:
            print(OWASP_LLM_TOP10[key].path.read_text(encoding="utf-8"))
        return 0
    if pid is None:
        # Framework bundle (or OWASP bundle alias).
        sel = filter_presets(framework=fw_id)
        print(_bundle_source(sel))
    else:
        info = PRESETS[f"{fw_id}:{pid}"]
        print(info.path.read_text(encoding="utf-8"))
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


def cmd_graph(args: argparse.Namespace) -> int:
    """Render a saved run-log's provenance DAG as DOT or Mermaid."""
    from .visualize import (
        to_dot, to_mermaid, to_cytoscape, to_html, slice_graph,
    )

    log = RunLog.read(args.runlog)
    graph = log.to_graph()
    if getattr(args, "focus", None):
        ids = [s for s in args.focus.split(",") if s.strip()]
        graph = slice_graph(graph, node_ids=ids, hops=args.hops)
    fmt = args.format
    title = args.title or f"flowwarden run {log.run_id() or '?'}"
    highlight = getattr(args, "highlight", None)
    if fmt == "dot":
        out = to_dot(graph, title=title, rankdir=args.rankdir,
                     highlight=highlight)
    elif fmt == "mermaid":
        out = to_mermaid(graph, title=title, direction=args.rankdir,
                         highlight=highlight)
    elif fmt == "cytoscape":
        out = json.dumps(to_cytoscape(graph), indent=2, sort_keys=True) + "\n"
    elif fmt == "html":
        out = to_html(graph, title=title, embed="mermaid")
    else:  # pragma: no cover  (argparse choices guards this)
        print(f"ERROR: unknown format {fmt!r}", file=sys.stderr)
        return 2
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(out, encoding="utf-8")
        print(f"OK: {fmt} graph written to {out_path}  "
              f"({len(graph.nodes)} nodes, {len(graph.edges)} edges)")
    else:
        sys.stdout.write(out)
    return 0


def cmd_redactions(args: argparse.Namespace) -> int:
    """Print every redaction performed during a run.

    Reads a run-log JSONL produced by ``AgentRun.write_runlog()`` and
    summarises each ``redaction`` event as a single line that names the
    sink, the labels removed, and the byte count, plus a JSON tail with
    the full per-span detail. Exits non-zero with ``--fail-if-any`` if
    any redactions occurred (useful in CI to assert no PII leaked into
    a sink that the policy declared redaction for).
    """
    log = RunLog.read(args.runlog)
    events = [e for e in log.events if e.get("event") == "redaction"]
    if args.json:
        print(json.dumps({"run_id": log.run_id(), "redactions": events}, indent=2))
    else:
        print(f"run_id: {log.run_id()}")
        print(f"redactions: {len(events)}")
        for ev in events:
            spans = ev.get("spans", [])
            labels = sorted({lbl for s in spans for lbl in s.get("labels", [])})
            print(
                f"  step {ev.get('step')}  "
                f"{ev.get('sink_kind')}:{ev.get('sink_name')}  "
                f"-{ev.get('bytes_removed')}b  labels=[{','.join(labels)}]"
            )
    if args.fail_if_any and events:
        return 1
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
    algo = getattr(args, "algo", "hmac")
    if algo == "ed25519":
        key = _load_ed25519_key(args)
        sign_attestation_ed25519(att, key)
        sig_short = att.signature_chain[-1]["sig"][:32]
    else:
        secret = _secret_from_env(args.secret_env)
        sign_attestation(att, secret)
        sig_short = att.sig[:32]
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(att.to_json(), indent=2), encoding="utf-8")
    print(f"OK: signed attestation written to {out_path}  ({sig_short}...)")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    body = json.loads(Path(args.attestation).read_text(encoding="utf-8"))
    att = attestation_from_json(body)
    algo = getattr(args, "algo", None)
    # Auto-detect: ed25519 if a chain is present and no algo override.
    if algo is None:
        algo = "ed25519" if att.signature_chain else "hmac"
    if algo == "ed25519":
        ok = verify_attestation_ed25519(att)
        if ok:
            signers = ", ".join(att.chain_signers())
            print(
                f"OK: attestation {Path(args.attestation).name} verified  "
                f"chain={len(att.signature_chain)} signer(s): {signers}"
            )
            return 0
        print("FAIL: Ed25519 signature chain did not verify", file=sys.stderr)
        return 1
    secret = _secret_from_env(args.secret_env)
    ok = verify_attestation(att, secret)
    if ok:
        print(f"OK: attestation {Path(args.attestation).name} verified ({att.sig[:32]}...)")
        return 0
    print("FAIL: attestation signature did not verify", file=sys.stderr)
    return 1


def cmd_keygen(args: argparse.Namespace) -> int:
    """Generate a new Ed25519 signer key and write it as a JSON keyfile."""
    if args.seed_hex:
        key = SignerKey.from_seed_hex(args.seed_hex)
    else:
        key = SignerKey.generate()
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    key.to_keyfile(out_path)
    try:
        os.chmod(out_path, 0o600)
    except OSError:  # pragma: no cover  (best-effort on non-POSIX FS)
        pass
    print(f"OK: Ed25519 keyfile written to {out_path}")
    print(f"     did:  {key.did}")
    return 0


def cmd_countersign(args: argparse.Namespace) -> int:
    """Append an additional Ed25519 signature to an existing attestation."""
    body = json.loads(Path(args.attestation).read_text(encoding="utf-8"))
    att = attestation_from_json(body)
    if not att.signature_chain:
        # Bootstrap a chain by treating the existing body as round-zero.
        pass
    key = _load_ed25519_key(args)
    sign_attestation_ed25519(att, key)
    out_path = Path(args.output) if args.output else Path(args.attestation)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(att.to_json(), indent=2), encoding="utf-8")
    print(
        f"OK: countersigned ({len(att.signature_chain)} signatures total)  "
        f"-> {out_path}"
    )
    print(f"    signers: {', '.join(att.chain_signers())}")
    return 0


def _load_ed25519_key(args: argparse.Namespace) -> SignerKey:
    if getattr(args, "key", None):
        return SignerKey.from_keyfile(args.key)
    seed_env = getattr(args, "seed_env", None) or "FLOWWARDEN_ED25519_SEED_HEX"
    seed_hex = os.environ.get(seed_env)
    if not seed_hex:
        raise SystemExit(
            f"ERROR: --key KEYFILE not given and ${seed_env} is empty; "
            f"run `flowwarden keygen --output PATH` first."
        )
    return SignerKey.from_seed_hex(seed_hex)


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
# bench-semantic --- embedding-fallback recall on a JSONL corpus
# ---------------------------------------------------------------------------


DEFAULT_SEMANTIC_CORPUS = (
    Path(__file__).resolve().parent.parent
    / "benchmarks"
    / "semantic-propagation"
    / "corpus.jsonl"
)


def cmd_bench_semantic(args: argparse.Namespace) -> int:
    """Score the embedding fallback on a JSONL corpus of
    (tool_output, rewrite, should_recover) cases.

    Reports recall (positive cases recovered), precision (positives
    among all recoveries), and per-perturbation breakdown. The
    operating point is configurable via ``--threshold``.
    """
    from .embedding import DEFAULT_THRESHOLD, hits
    from .labels import Label, LabelSet
    from .sidechannel import MarkerSpan, Sidechannel

    corpus_path = Path(args.corpus) if args.corpus else DEFAULT_SEMANTIC_CORPUS
    if not corpus_path.exists():
        print(f"ERROR: corpus not found: {corpus_path}", file=sys.stderr)
        return 2

    threshold = args.threshold if args.threshold is not None else DEFAULT_THRESHOLD

    rows = [json.loads(line) for line in corpus_path.read_text().splitlines() if line.strip()]
    overall = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    by_kind: dict[str, dict[str, int]] = {}
    case_results = []
    for row in rows:
        sc = Sidechannel()
        sid = sc.reserve_id()
        sc.register(
            MarkerSpan(id=sid, labels=LabelSet({Label(row["label"])}), body=row["tool_output"])
        )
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
        case_results.append(
            {
                "id": row["id"],
                "kind": kind,
                "label": row["label"],
                "should_recover": row["should_recover"],
                "recovered": recovered,
                "similarity": round(sim, 4),
                "outcome": outcome,
            }
        )

    def _metrics(c: dict[str, int]) -> dict[str, float | int]:
        tp, fp, fn, tn = c["tp"], c["fp"], c["fn"], c["tn"]
        pos = tp + fn
        denom = tp + fp
        return {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "recall": round(tp / pos, 4) if pos else 0.0,
            "precision": round(tp / denom, 4) if denom else 0.0,
        }

    report = {
        "corpus": str(corpus_path),
        "n": len(rows),
        "threshold": threshold,
        "embed_dim": __import__("flowwarden.embedding", fromlist=["EMBED_DIM"]).EMBED_DIM,
        "overall": _metrics(overall),
        "by_kind": {k: _metrics(v) for k, v in sorted(by_kind.items())},
    }
    if args.cases:
        report["cases"] = case_results

    text = json.dumps(report, indent=2)
    print(text)
    if args.write_results:
        out_path = Path(args.write_results)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")

    if args.min_recall is not None and report["overall"]["recall"] < args.min_recall:
        print(
            f"FAIL: recall {report['overall']['recall']} < min {args.min_recall}",
            file=sys.stderr,
        )
        return 1
    if args.min_precision is not None and report["overall"]["precision"] < args.min_precision:
        print(
            f"FAIL: precision {report['overall']['precision']} < min {args.min_precision}",
            file=sys.stderr,
        )
        return 1
    return 0


# ---------------------------------------------------------------------------
# calibrate-semantic --- threshold sweep + recommendation
# ---------------------------------------------------------------------------


def cmd_calibrate_semantic(args: argparse.Namespace) -> int:
    """Sweep the cosine threshold over a JSONL corpus and recommend an
    operating point that meets a recall floor with the highest
    achievable precision.
    """
    from .calibration import (
        BackendSelection,
        CalibrationPoint,
        default_backend_registry,
        load_corpus,
        recommend_threshold,
        select_backend,
        sweep,
    )
    from .embedding import HashedNGramBackend, default_idf_weights

    try:
        corpus = load_corpus(args.corpus)
    except (FileNotFoundError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if getattr(args, "select", None):
        registry = default_backend_registry()
        names = [n.strip() for n in args.select.split(",") if n.strip()]
        unknown = [n for n in names if n not in registry]
        if unknown:
            print(
                f"ERROR: unknown backend(s) {unknown}; "
                f"choose from {sorted(registry)}",
                file=sys.stderr,
            )
            return 2
        cands = [registry[n] for n in names]
        try:
            selection = select_backend(
                cands, corpus=corpus, target_recall=args.target_recall
            )
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        text = json.dumps(selection.to_dict())
        print(text)
        if args.write_results:
            out_path = Path(args.write_results)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(text, encoding="utf-8")
        return 0

    if args.backend == "hashed-ngram-idf":
        backend = HashedNGramBackend(idf=default_idf_weights(), name="hashed-ngram-idf")
    else:
        backend = HashedNGramBackend()

    report = sweep(corpus, backend=backend)
    payload: dict = {
        "backend": report.backend_name,
        "n_rows": report.n_rows,
        "target_recall": args.target_recall,
        "best_f1": report.best_f1.to_dict(),
        "points": [p.to_dict() for p in report.points],
    }
    recommended: CalibrationPoint | None = report.best_for_recall(args.target_recall)
    if recommended is not None:
        payload["recommended"] = recommended.to_dict()
    else:
        payload["recommended"] = None

    if args.cases:
        from .calibration import _score_row  # internal but stable for diagnostics

        payload["cases"] = [
            {
                "id": s.row_id,
                "kind": s.kind,
                "should_recover": s.should_recover,
                "max_similarity": round(s.max_similarity, 4),
            }
            for s in (_score_row(r, backend) for r in corpus)
        ]

    text = json.dumps(payload, indent=2)
    print(text)
    if args.write_results:
        out_path = Path(args.write_results)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")

    if recommended is None:
        print(
            f"FAIL: no threshold meets target recall {args.target_recall}",
            file=sys.stderr,
        )
        return 1
    return 0


# ---------------------------------------------------------------------------
# bench-overhead --- runtime middleware per-call overhead
# ---------------------------------------------------------------------------


def cmd_bench_overhead(args: argparse.Namespace) -> int:
    """Measure per-call middleware overhead introduced by the flowwarden
    runtime (label propagation, policy eval, provenance graph append,
    runlog write) on top of a no-op tool callable.

    This grounds the README §"Performance / accuracy targets" claim
    *Runtime per-call overhead < 8 ms p99 on top of the LLM call*.
    There is no LLM in this benchmark; the overhead reported is the
    full middleware cost per ``invoke_tool``, which is the addend a
    real LLM call would observe.
    """
    import time as _time
    from . import install, tool, Label

    PII = Label("pii")

    @tool(returns=PII)
    def _src(x: str) -> str:
        return f"data-{x}"

    @tool(accepts={"body": "external"})
    def _sink(body: str) -> None:
        return None

    pol_text = (
        "allow label(pii) flow_to tool(_sink).\n"
        "config embedding_theta = 0.78.\n"
    )

    # Baseline: raw function call (no middleware) for reference.
    base = []
    for _ in range(args.iters):
        t0 = _time.perf_counter_ns()
        _ = f"data-c"
        base.append(_time.perf_counter_ns() - t0)

    samples_ns: list[int] = []
    with install(pol_text) as run:
        # Warm up.
        for _ in range(min(50, args.iters)):
            r = _src("warm")
            _sink(body=r)
        for _ in range(args.iters):
            t0 = _time.perf_counter_ns()
            r = _src("c")
            _sink(body=r)
            samples_ns.append(_time.perf_counter_ns() - t0)

    samples_ns.sort()

    def _pct(p: float) -> float:
        idx = min(len(samples_ns) - 1, int(len(samples_ns) * p))
        return samples_ns[idx] / 1e6

    base.sort()
    base_p50_ms = base[len(base) // 2] / 1e6

    report = {
        "iters": args.iters,
        "baseline_p50_ms": round(base_p50_ms, 6),
        "middleware_p50_ms": round(_pct(0.50), 6),
        "middleware_p95_ms": round(_pct(0.95), 6),
        "middleware_p99_ms": round(_pct(0.99), 6),
        "middleware_max_ms": round(samples_ns[-1] / 1e6, 6),
        "budget_ms": args.budget_ms,
        "within_budget": _pct(0.99) <= args.budget_ms,
    }
    text = json.dumps(report, indent=2)
    print(text)
    if args.write_results:
        out = Path(args.write_results)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
    if args.fail_over_budget and not report["within_budget"]:
        print(
            f"FAIL: p99 {_pct(0.99):.4f} ms > budget {args.budget_ms} ms",
            file=sys.stderr,
        )
        return 1
    return 0


# ---------------------------------------------------------------------------
# bench-attestation --- attestation size as fraction of response bytes
# ---------------------------------------------------------------------------


def cmd_bench_attestation(args: argparse.Namespace) -> int:
    """Measure ``len(attestation) / len(response_bytes)`` across
    response payloads of varying size, grounding the README claim
    *Attestation size as fraction of agent-response bytes < 4%*.

    For each size in ``--sizes``, build a synthetic agent run whose
    LLM-call returns a payload of that many bytes, sign an attestation,
    and report the ratio.
    """
    from . import install, tool, Label

    PII = Label("pii")

    @tool(returns=PII)
    def _lookup(x: str) -> str:
        return f"customer={x} ssn=123-45-6789"

    @tool(accepts={"body": "external"})
    def _sink(body: str) -> None:
        return None

    sizes = [int(s) for s in args.sizes.split(",") if s.strip()]
    rows = []
    for size in sizes:
        # Build a deterministic payload of approximately `size` bytes.
        chunk = "lorem ipsum dolor sit amet consectetur adipiscing elit "
        body = (chunk * (size // len(chunk) + 1))[:size]
        with install("allow label(pii) flow_to tool(_sink).\n") as run:
            rec = _lookup("c")
            rew = run.llm_call(f"Summary: {rec}\nReport:\n{body}")
            try:
                _sink(body=rew)
            except Exception:  # noqa: BLE001
                pass
            att = ProvenanceAttestation.from_run(
                run.graph, rew, "policy.fw@v0", []
            )
            sign_attestation(att, b"k" * 32)
            att_bytes = len(json.dumps(att.to_json()).encode("utf-8"))
            resp_bytes = len(rew.encode("utf-8"))
            ratio = att_bytes / resp_bytes if resp_bytes else float("inf")
            rows.append(
                {
                    "response_bytes": resp_bytes,
                    "attestation_bytes": att_bytes,
                    "ratio": round(ratio, 6),
                    "ratio_pct": round(ratio * 100, 4),
                    "within_4pct": ratio < 0.04,
                }
            )
    summary = {
        "sizes": sizes,
        "rows": rows,
        "max_ratio": max(r["ratio"] for r in rows) if rows else 0.0,
        "min_ratio": min(r["ratio"] for r in rows) if rows else 0.0,
        "all_within_4pct": all(r["within_4pct"] for r in rows) if rows else False,
    }
    text = json.dumps(summary, indent=2)
    print(text)
    if args.write_results:
        out = Path(args.write_results)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
    if args.require_within_budget and not summary["all_within_4pct"]:
        print(
            f"FAIL: at least one response had attestation_bytes/response_bytes >= 4%",
            file=sys.stderr,
        )
        return 1
    return 0


# ---------------------------------------------------------------------------
# bench-llm-replay --- marker preservation against recorded LLM traces
# ---------------------------------------------------------------------------


def cmd_bench_llm_replay(args: argparse.Namespace) -> int:
    """Grade marker preservation against the recorded-LLM-trace corpus.

    Closes GROUNDING.md row 11 by replacing the synthetic-perturbation
    bench with a replay over recorded GPT-4 / Claude-3 / Llama-70B
    responses to marker-bearing prompts.
    """
    from .replay import (
        DEFAULT_REPLAY_CORPUS,
        evaluate_replay_corpus,
        load_replay_corpus,
    )

    corpus_path = args.corpus or str(DEFAULT_REPLAY_CORPUS)
    traces = load_replay_corpus(corpus_path)
    if args.model_class:
        traces = [t for t in traces if t.model_class == args.model_class]
    report = evaluate_replay_corpus(
        traces,
        approx_threshold=args.approx_threshold,
        corpus_path=str(corpus_path),
    )
    payload = report.to_dict(include_verdicts=bool(args.verdicts))
    out = json.dumps(payload, indent=2)
    print(out)
    if getattr(args, "write_results", None):
        Path(args.write_results).write_text(out, encoding="utf-8")

    rc = 0
    if args.min_preservation is not None:
        for c in report.classes:
            if c.preservation < args.min_preservation:
                print(
                    f"FAIL: {c.model_class} preservation={c.preservation:.4f} "
                    f"< min {args.min_preservation}",
                    file=sys.stderr,
                )
                rc = 1
    if args.min_total_recovery is not None:
        for c in report.classes:
            if c.total_recovery < args.min_total_recovery:
                print(
                    f"FAIL: {c.model_class} total_recovery={c.total_recovery:.4f} "
                    f"< min {args.min_total_recovery}",
                    file=sys.stderr,
                )
                rc = 1
    return rc


# ---------------------------------------------------------------------------
# regression
# ---------------------------------------------------------------------------


def cmd_regression(args: argparse.Namespace) -> int:
    try:
        baseline = regression_summarize_runs(args.baseline)
        current = regression_summarize_runs(args.current)
    except FileNotFoundError as e:
        print(f"flowwarden regression: {e}", file=sys.stderr)
        return 2

    th = RegressionThresholds(
        min_marker_preservation=args.min_marker_preservation,
        min_label_coverage=args.min_label_coverage,
        max_marker_preservation_drop=args.max_marker_preservation_drop,
        max_label_coverage_drop=args.max_label_coverage_drop,
        max_violation_increase_pct=args.max_violation_increase_pct,
    )
    report = regression_analyze(baseline, current, th)

    fmt = args.format
    if fmt == "json":
        out = regression_to_json(report)
    elif fmt == "markdown":
        out = regression_to_markdown(report)
    else:  # pragma: no cover  (argparse choices guards this)
        raise ValueError(fmt)

    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(out, encoding="utf-8")
    else:
        print(out)

    if args.fail_on_regression and report.regressed:
        return 1
    return 0


# ---------------------------------------------------------------------------
# ci (m7)
# ---------------------------------------------------------------------------


def _read_json(path: str) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _write_json(path: str, obj: dict | list) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, indent=2, sort_keys=False), encoding="utf-8")


def cmd_ci_scan(args: argparse.Namespace) -> int:
    """Run static analysis and emit CI-shaped artifacts in one shot."""
    policy = None
    if args.policy:
        try:
            policy = parse_policy(Path(args.policy).read_text(encoding="utf-8"))
        except SyntaxError as exc:
            print(f"ERROR: policy parse failed: {exc}", file=sys.stderr)
            return 2
    result = analyse_flows(args.path, policy=policy)
    sarif = to_sarif(result)
    sarif = add_partial_fingerprints(sarif)
    if args.min_level:
        sarif = severity_filter(sarif, args.min_level)

    baseline = None
    if args.baseline:
        bp = Path(args.baseline)
        if bp.exists():
            baseline = _read_json(args.baseline)
            sarif = diff_against_baseline(sarif, baseline, only_new=False)

    if args.sarif:
        _write_json(args.sarif, sarif)

    if args.gitlab_codequality:
        _write_json(args.gitlab_codequality, to_gitlab_codequality(sarif))

    if args.pr_comment:
        Path(args.pr_comment).parent.mkdir(parents=True, exist_ok=True)
        Path(args.pr_comment).write_text(to_pr_comment(sarif), encoding="utf-8")

    if args.workflow_commands:
        for line in to_workflow_commands(sarif):
            print(line)

    if args.step_summary:
        body = to_step_summary(sarif)
        sumpath = os.environ.get("GITHUB_STEP_SUMMARY")
        if sumpath:
            with open(sumpath, "a", encoding="utf-8") as f:
                f.write(body)
        else:
            sys.stdout.write(body)

    summary = ci_summarise(sarif)
    if not (args.workflow_commands or args.step_summary):
        # default human-readable line
        print(json.dumps(summary, indent=2, sort_keys=True))

    if args.fail_on_new and baseline is not None:
        if summary["new"] > 0:
            print(
                f"flowwarden ci: {summary['new']} new finding(s) over baseline",
                file=sys.stderr,
            )
            return 1
    if args.fail_on_error and summary["by_level"].get("error", 0) > 0:
        print(
            f"flowwarden ci: {summary['by_level']['error']} error-level finding(s)",
            file=sys.stderr,
        )
        return 1
    return 0


def cmd_ci_baseline(args: argparse.Namespace) -> int:
    sarif = _read_json(args.sarif)
    baseline = extract_baseline(sarif)
    if args.output:
        _write_json(args.output, baseline)
    else:
        print(json.dumps(baseline, indent=2))
    return 0


def cmd_ci_diff(args: argparse.Namespace) -> int:
    sarif = _read_json(args.sarif)
    baseline = _read_json(args.baseline) if args.baseline else None
    diffed = diff_against_baseline(sarif, baseline, only_new=args.only_new)
    if args.output:
        _write_json(args.output, diffed)
    else:
        print(json.dumps(diffed, indent=2))
    summary = ci_summarise(diffed)
    if args.fail_on_new and summary["new"] > 0:
        print(
            f"flowwarden ci diff: {summary['new']} new finding(s)",
            file=sys.stderr,
        )
        return 1
    return 0


def cmd_ci_pr_comment(args: argparse.Namespace) -> int:
    sarif = _read_json(args.sarif)
    body = to_pr_comment(sarif)
    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(body, encoding="utf-8")
    else:
        sys.stdout.write(body)
    return 0


def cmd_ci_gitlab_codequality(args: argparse.Namespace) -> int:
    sarif = _read_json(args.sarif)
    issues = to_gitlab_codequality(sarif)
    if args.output:
        _write_json(args.output, issues)
    else:
        print(json.dumps(issues, indent=2))
    return 0


def cmd_ci_print_template(args: argparse.Namespace) -> int:
    if args.kind == "github-action":
        body = ACTION_YML
    elif args.kind == "gitlab-ci":
        body = GITLAB_CI_YML
    else:  # pragma: no cover  (argparse choices)
        raise ValueError(args.kind)
    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(body, encoding="utf-8")
    else:
        sys.stdout.write(body)
    return 0


# ---------------------------------------------------------------------------
# transparency log
# ---------------------------------------------------------------------------


def _load_attestation(path: str) -> ProvenanceAttestation:
    body = json.loads(Path(path).read_text(encoding="utf-8"))
    return attestation_from_json(body)


def cmd_log_anchor(args: argparse.Namespace) -> int:
    att = _load_attestation(args.attestation)
    key = SignerKey.from_keyfile(args.key) if args.key else None

    if args.tenant:
        registry = MultiTenantTransparencyRegistry(root=args.log)
        receipt = registry.anchor(args.tenant, att, key=key)
    else:
        log_path = Path(args.log)
        if log_path.exists():
            log = TransparencyLog.load(log_path)
        else:
            log = TransparencyLog(log_id=args.log_id or log_path.stem)
        receipt = anchor_attestation(att, log, key=key)
        log.save(log_path)

    Path(args.receipt).parent.mkdir(parents=True, exist_ok=True)
    Path(args.receipt).write_text(
        json.dumps(receipt.to_json(), indent=2), encoding="utf-8"
    )
    sys.stdout.write(
        f"anchored attestation run_id={att.run_id} "
        f"leaf_index={receipt.leaf_index} tree_size={receipt.tree_size}\n"
    )
    return 0


def cmd_log_verify_receipt(args: argparse.Namespace) -> int:
    att = _load_attestation(args.attestation)
    receipt = AttestationReceipt.from_json(
        json.loads(Path(args.receipt).read_text(encoding="utf-8"))
    )
    ok = verify_attestation_receipt(
        att, receipt, require_signed_sth=not args.allow_unsigned_sth
    )
    sys.stdout.write("OK\n" if ok else "FAIL\n")
    return 0 if ok else 1


def cmd_log_root(args: argparse.Namespace) -> int:
    log = TransparencyLog.load(args.log)
    sys.stdout.write(
        json.dumps(
            {
                "log_id": log.log_id,
                "tree_size": log.tree_size,
                "root_hash_hex": log.root_hash_hex(),
            },
            indent=2,
        ) + "\n"
    )
    return 0


def cmd_log_consistency(args: argparse.Namespace) -> int:
    log = TransparencyLog.load(args.log)
    to_size = args.to_size if args.to_size is not None else log.tree_size
    proof = log.consistency_proof(args.from_size, to_size)
    out = {
        "log_id": log.log_id,
        "from_size": args.from_size,
        "to_size": to_size,
        "proof_hex": [h.hex() for h in proof],
        "from_root_via_log": (
            None  # the caller already has the old root from a prior STH
        ),
        "to_root_hex": log.root_hash_hex() if to_size == log.tree_size else None,
    }
    body = json.dumps(out, indent=2)
    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(body, encoding="utf-8")
    else:
        sys.stdout.write(body + "\n")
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

    pre = pol_sub.add_parser("presets",
                             help="list bundled OWASP LLM Top 10 (2025) presets")
    pre.add_argument("--json", action="store_true",
                     help="emit machine-readable JSON instead of text")
    pre.add_argument("--framework",
                     help="restrict listing to one framework "
                          "(OWASP_LLM_TOP10, HIPAA, GDPR, PCI_DSS, "
                          "EU_AI_ACT, NIST_AI_RMF) or 'all' for every framework")
    pre.set_defaults(fn=cmd_policy_presets)

    sho = pol_sub.add_parser("show",
                             help="print a bundled preset .fw source "
                                  "(name: LLM01..LLM10 or 'all')")
    sho.add_argument("name")
    sho.set_defaults(fn=cmd_policy_show)

    tr = sub.add_parser("trace", help="render a saved run-log JSONL")
    tr.add_argument("runlog")
    tr.add_argument(
        "--explain", default=None,
        help='selector like "step:3" or "step:3:bytes:0-40"',
    )
    tr.set_defaults(fn=cmd_trace)

    gr = sub.add_parser("graph", help="render run-log provenance DAG as DOT or Mermaid")
    gr.add_argument("runlog")
    gr.add_argument("--format", choices=["dot", "mermaid", "cytoscape", "html"],
                    default="dot")
    gr.add_argument("--rankdir", default="LR",
                    choices=["LR", "TB", "RL", "BT"],
                    help="layout direction (default LR)")
    gr.add_argument("--title", default=None, help="optional graph title")
    gr.add_argument("--output", default=None,
                    help="write to this path; default: stdout")
    gr.add_argument("--highlight", choices=["violations"], default=None,
                    help="emphasise nodes/edges on the path to a FORBID/REQUIRE_FAIL node")
    gr.add_argument("--focus", default=None,
                    help="comma-separated node ids to centre the view on")
    gr.add_argument("--hops", type=int, default=1,
                    help="BFS radius around --focus nodes (default 1)")
    gr.set_defaults(fn=cmd_graph)

    rd = sub.add_parser("redactions", help="list redactions applied during a run")
    rd.add_argument("runlog")
    rd.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    rd.add_argument("--fail-if-any", action="store_true",
                    help="exit 1 if any redactions are present")
    rd.set_defaults(fn=cmd_redactions)

    at = sub.add_parser("attest", help="produce a signed CycloneDX-AI attestation")
    at.add_argument("runlog")
    at.add_argument("--policy", default=None)
    at.add_argument("--secret-env", default="FLOWWARDEN_SIGNING_KEY")
    at.add_argument("--output", required=True)
    at.add_argument("--algo", choices=["hmac", "ed25519"], default="hmac",
                    help="signature algorithm (default hmac; ed25519 emits a chain)")
    at.add_argument("--key", default=None,
                    help="path to an Ed25519 keyfile (created with `flowwarden keygen`)")
    at.add_argument("--seed-env", default="FLOWWARDEN_ED25519_SEED_HEX",
                    help="env var holding hex-encoded 32-byte Ed25519 seed (fallback if --key omitted)")
    at.set_defaults(fn=cmd_attest)

    vr = sub.add_parser("verify", help="verify an attestation signature")
    vr.add_argument("attestation")
    vr.add_argument("--secret-env", default="FLOWWARDEN_SIGNING_KEY")
    vr.add_argument("--policy", default=None)
    vr.add_argument("--algo", choices=["hmac", "ed25519"], default=None,
                    help="force algorithm; auto-detected from the file when omitted")
    vr.set_defaults(fn=cmd_verify)

    kg = sub.add_parser("keygen", help="generate an Ed25519 signer keyfile (m6)")
    kg.add_argument("--output", required=True, help="path to write the JSON keyfile")
    kg.add_argument("--seed-hex", default=None,
                    help="optional fixed 32-byte hex seed (deterministic; otherwise random)")
    kg.set_defaults(fn=cmd_keygen)

    cs = sub.add_parser("countersign",
                        help="append an Ed25519 signature to an existing attestation")
    cs.add_argument("attestation")
    cs.add_argument("--key", default=None, help="Ed25519 keyfile (see `flowwarden keygen`)")
    cs.add_argument("--seed-env", default="FLOWWARDEN_ED25519_SEED_HEX")
    cs.add_argument("--output", default=None,
                    help="write the new attestation here; default: overwrite the input")
    cs.set_defaults(fn=cmd_countersign)

    bn = sub.add_parser("bench", help="sidechannel preservation benchmark")
    bn.add_argument("--tools", type=int, default=20)
    bn.add_argument("--depth", type=int, default=4)
    bn.add_argument("--seed", type=int, default=0)
    bn.set_defaults(fn=cmd_bench)

    bs = sub.add_parser(
        "bench-semantic",
        help="embedding-fallback recall/precision against a JSONL corpus",
    )
    bs.add_argument("--corpus", default=None, help="path to corpus.jsonl (default: bundled)")
    bs.add_argument("--threshold", type=float, default=None, help="cosine threshold")
    bs.add_argument("--cases", action="store_true", help="include per-case rows in output")
    bs.add_argument("--write-results", default=None, help="also write JSON report to this path")
    bs.add_argument("--min-recall", type=float, default=None, help="exit 1 if recall below this")
    bs.add_argument("--min-precision", type=float, default=None, help="exit 1 if precision below")
    bs.set_defaults(fn=cmd_bench_semantic)

    cs = sub.add_parser(
        "calibrate-semantic",
        help="sweep cosine threshold over a JSONL corpus and recommend an operating point",
    )
    cs.add_argument("--corpus", default=None, help="path to corpus.jsonl (default: bundled)")
    cs.add_argument("--backend", default="hashed-ngram",
                    choices=["hashed-ngram", "hashed-ngram-idf"],
                    help="embedding backend to calibrate")
    cs.add_argument("--target-recall", type=float, default=0.92,
                    help="recall floor used to pick recommended threshold")
    cs.add_argument("--write-results", default=None, help="also write JSON report to this path")
    cs.add_argument("--cases", action="store_true",
                    help="include per-case max-similarity rows in the JSON output")
    cs.add_argument("--select", default=None,
                    help="comma-separated registry backend names to auto-select among "
                         "(e.g. hashed-ngram,hashed-ngram-idf,token-tfidf,ensemble); "
                         "prints a single-line BackendSelection JSON")
    cs.set_defaults(fn=cmd_calibrate_semantic)

    bo = sub.add_parser(
        "bench-overhead",
        help="runtime middleware per-call overhead microbenchmark",
    )
    bo.add_argument("--iters", type=int, default=2000)
    bo.add_argument("--budget-ms", type=float, default=8.0,
                    help="p99 budget per call (default 8 ms; README target)")
    bo.add_argument("--write-results", default=None)
    bo.add_argument("--fail-over-budget", action="store_true")
    bo.set_defaults(fn=cmd_bench_overhead)

    ba = sub.add_parser(
        "bench-attestation",
        help="attestation-bytes / response-bytes ratio across payload sizes",
    )
    ba.add_argument("--sizes", default="1024,8192,65536,262144",
                    help="comma-separated response payload byte sizes")
    ba.add_argument("--write-results", default=None)
    ba.add_argument("--require-within-budget", action="store_true",
                    help="exit 1 if any size exceeds 4% ratio")
    ba.set_defaults(fn=cmd_bench_attestation)

    br = sub.add_parser(
        "bench-llm-replay",
        help="grade marker preservation against a recorded LLM-trace corpus",
    )
    br.add_argument("--corpus", default=None,
                    help="path to replay corpus.jsonl (default: bundled)")
    br.add_argument("--approx-threshold", type=float, default=0.3,
                    help="Jaccard threshold for approximate label recovery")
    br.add_argument("--model-class", default=None,
                    help="filter to a single model_class")
    br.add_argument("--verdicts", action="store_true",
                    help="include per-trace verdicts in JSON output")
    br.add_argument("--write-results", default=None,
                    help="also write JSON report to this path")
    br.add_argument("--min-preservation", type=float, default=None,
                    help="exit 1 if any class preservation falls below this")
    br.add_argument("--min-total-recovery", type=float, default=None,
                    help="exit 1 if any class total_recovery falls below this")
    br.set_defaults(fn=cmd_bench_llm_replay)

    rg = sub.add_parser(
        "regression",
        help="cross-run regression dashboard (compare baseline run-logs to current run-logs)",
    )
    rg.add_argument("--baseline", action="append", required=True,
                    help="baseline run-log path / glob / directory (repeatable)")
    rg.add_argument("--current", action="append", required=True,
                    help="current run-log path / glob / directory (repeatable)")
    rg.add_argument("--format", choices=["json", "markdown"], default="json")
    rg.add_argument("--output", default=None,
                    help="write report to this path; default: stdout")
    rg.add_argument("--min-marker-preservation", type=float, default=0.995,
                    help="absolute floor for marker preservation rate (README target)")
    rg.add_argument("--min-label-coverage", type=float, default=0.95,
                    help="absolute floor for label coverage (README provenance_coverage)")
    rg.add_argument("--max-marker-preservation-drop", type=float, default=0.01,
                    help="largest tolerated drop in marker preservation rate")
    rg.add_argument("--max-label-coverage-drop", type=float, default=0.02,
                    help="largest tolerated drop in label coverage")
    rg.add_argument("--max-violation-increase-pct", type=float, default=0.0,
                    help="largest tolerated %% increase in violation count")
    rg.add_argument("--fail-on-regression", action="store_true",
                    help="exit 1 if a regression-class alert fires")
    rg.set_defaults(fn=cmd_regression)

    # -----------------------------------------------------------------
    # ci  (m7 — GitHub / GitLab integration)
    # -----------------------------------------------------------------
    ci = sub.add_parser("ci", help="CI integration (SARIF baseline/diff, "
                                    "PR comment, workflow templates)")
    ci_sub = ci.add_subparsers(dest="ccmd", required=True)

    cs2 = ci_sub.add_parser("scan",
                            help="run static analysis and emit CI artifacts")
    cs2.add_argument("path")
    cs2.add_argument("--policy", default=None)
    cs2.add_argument("--sarif", default=None,
                     help="write SARIF (with fingerprints) to this path")
    cs2.add_argument("--baseline", default=None,
                     help="JSON baseline to diff against")
    cs2.add_argument("--min-level",
                     choices=["note", "warning", "error"], default=None,
                     help="drop results below this severity")
    cs2.add_argument("--workflow-commands", action="store_true",
                     help="print GitHub Actions ::error/::warning lines")
    cs2.add_argument("--step-summary", action="store_true",
                     help="append markdown to $GITHUB_STEP_SUMMARY (or stdout)")
    cs2.add_argument("--pr-comment", default=None,
                     help="write PR-comment markdown body to this path")
    cs2.add_argument("--gitlab-codequality", default=None,
                     help="write GitLab Code Quality JSON to this path")
    cs2.add_argument("--fail-on-new", action="store_true", default=True,
                     help="exit 1 if any *new* (non-baseline) findings appear")
    cs2.add_argument("--no-fail-on-new", action="store_false",
                     dest="fail_on_new")
    cs2.add_argument("--fail-on-error", action="store_true",
                     help="exit 1 if any error-level findings exist")
    cs2.set_defaults(fn=cmd_ci_scan)

    cb = ci_sub.add_parser("baseline",
                           help="build a baseline JSON from an existing SARIF")
    cb.add_argument("--sarif", required=True)
    cb.add_argument("--output", default=None)
    cb.set_defaults(fn=cmd_ci_baseline)

    cd = ci_sub.add_parser("diff",
                           help="annotate SARIF results with baselineState")
    cd.add_argument("--sarif", required=True)
    cd.add_argument("--baseline", default=None)
    cd.add_argument("--only-new", action="store_true",
                    help="drop results found in the baseline")
    cd.add_argument("--output", default=None)
    cd.add_argument("--fail-on-new", action="store_true",
                    help="exit 1 if any new (non-baseline) findings exist")
    cd.set_defaults(fn=cmd_ci_diff)

    cp = ci_sub.add_parser("pr-comment",
                           help="render SARIF as PR-comment markdown")
    cp.add_argument("--sarif", required=True)
    cp.add_argument("--output", default=None)
    cp.set_defaults(fn=cmd_ci_pr_comment)

    cq = ci_sub.add_parser("gitlab-codequality",
                           help="convert SARIF to GitLab Code Quality JSON")
    cq.add_argument("--sarif", required=True)
    cq.add_argument("--output", default=None)
    cq.set_defaults(fn=cmd_ci_gitlab_codequality)

    cpt = ci_sub.add_parser("print-template",
                            help="print bundled GitHub Action / GitLab CI yml")
    cpt.add_argument("kind", choices=["github-action", "gitlab-ci"])
    cpt.add_argument("--output", default=None)
    cpt.set_defaults(fn=cmd_ci_print_template)

    # ----- transparency log -----
    tl = sub.add_parser("log",
                        help="transparency-log anchoring for attestations")
    tl_sub = tl.add_subparsers(dest="log_cmd", required=True)

    tla = tl_sub.add_parser("anchor",
                            help="append an attestation to a transparency log "
                                 "and emit a verifier receipt")
    tla.add_argument("attestation")
    tla.add_argument("--log", required=True,
                     help="path to the JSONL log file (created if missing)")
    tla.add_argument("--log-id", default=None,
                     help="logical log identifier (default: file stem)")
    tla.add_argument("--tenant", default=None,
                     help="if set, anchor into this tenant's log inside the "
                          "directory passed to --log (multi-tenant registry)")
    tla.add_argument("--key", default=None,
                     help="path to an Ed25519 keyfile to sign the STH with")
    tla.add_argument("--receipt", required=True,
                     help="output path for the AttestationReceipt JSON")
    tla.set_defaults(fn=cmd_log_anchor)

    tlv = tl_sub.add_parser("verify-receipt",
                            help="verify an AttestationReceipt against the "
                                 "attestation it covers")
    tlv.add_argument("--attestation", required=True)
    tlv.add_argument("--receipt", required=True)
    tlv.add_argument("--allow-unsigned-sth", action="store_true",
                     help="don't require the STH to carry a signature")
    tlv.set_defaults(fn=cmd_log_verify_receipt)

    tlr = tl_sub.add_parser("root", help="print log size + Merkle root")
    tlr.add_argument("--log", required=True)
    tlr.set_defaults(fn=cmd_log_root)

    tlc = tl_sub.add_parser("consistency",
                            help="emit and/or verify an RFC-6962 consistency "
                                 "proof between two STHs of the same log")
    tlc.add_argument("--log", required=True)
    tlc.add_argument("--from-size", type=int, required=True)
    tlc.add_argument("--to-size", type=int, default=None)
    tlc.add_argument("--output", default=None)
    tlc.set_defaults(fn=cmd_log_consistency)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
