# GROUNDING.md

This file pins README/spec claims to a runnable command and a captured
result. Each row records a claim, the one-line shell command that
exercises it, and the last 200 chars of that command's observed output.

A claim is "grounded" iff its truth value is computable from a command's
output. Vague claims ("faster", "robust") cannot be grounded; numeric
or structural claims can.

## Audit log

| # | Claim (README/spec section) | Command | Observed output (tail ≤200 chars) | Status |
|---|---|---|---|---|
| 1 | "68 tests pass" — current implemented test suite is green | `python3 -m pytest -q 2>&1 \| tail -3` | `....................................................................     [100%]` then `68 passed in 0.48s` | GROUNDED |
| 2 | Performance target §"Performance / accuracy targets": *Static pass on a 200-tool agent codebase < 5 s wall-clock* | `python3 -c "import time,tempfile,pathlib; from flowwarden.static import analyse_flows; td=tempfile.mkdtemp(); r=pathlib.Path(td); [ (r/f'tool_{i}.py').write_text(f'from flowwarden import tool, Label\nPII=Label(\"pii\")\n@tool(returns=PII)\ndef lookup_{i}(x):return x\n@tool(accepts={{\"body\":\"external\"}})\ndef send_{i}(body):return None\ndef flow_{i}():\n  rec=lookup_{i}(\"x\")\n  send_{i}(body=rec)\n') for i in range(200)]; t0=time.perf_counter(); res=analyse_flows(r); print(f'static_pass_seconds={time.perf_counter()-t0:.4f} tools={len(res.tools)} flows={len(res.flows)}')"` | `static_pass_seconds=0.1240 tools=400 flows=200` (0.124 s ≪ 5 s budget) | GROUNDED |
| 3 | Performance target: *Policy evaluator throughput on a 100-node provenance graph < 1 ms p99* | `python3 -c "import time; from flowwarden.policy import parse_policy; from flowwarden.labels import Label, LabelSet; pol=parse_policy('forbid label(pii) flow_to tool(send_email).\n'); pii=Label('pii'); ts=[]\nfor _ in range(5000):\n  t0=time.perf_counter_ns()\n  for i in range(100):\n    pol.evaluate_flow(LabelSet({pii}) if i%5==0 else LabelSet(), kind='tool_call', name='send_email' if i%10==0 else 'foo')\n  ts.append(time.perf_counter_ns()-t0)\nts.sort(); print(f'p99_ms_per_100node_graph={ts[int(len(ts)*0.99)]/1e6:.4f}')"` | `p99_ms_per_100node_graph=0.0838` (0.084 ms ≪ 1 ms budget) | GROUNDED |
| 4 | Performance target: *`flowwarden verify` on a single attestation < 50 ms* | `python3 -c "import time,json; from flowwarden import install, tool, Label, FlowViolation; from flowwarden.provenance.attestation import ProvenanceAttestation, sign_attestation, verify_attestation; PII=Label('pii');\n@tool(returns=PII)\ndef lookup(x): return f'ssn 123-45-6789 r={x}'\n@tool(accepts={'body':'external'})\ndef send(body): return None\nrun=install('forbid label(pii) flow_to tool(send).\n').__enter__(); r=lookup('c'); rew=run.llm_call(f'X: {r}')\ntry: send(body=rew)\nexcept FlowViolation: pass\natt=ProvenanceAttestation.from_run(run.graph, rew, 'policy.fw@v0', []); s=b'k'*32; sign_attestation(att,s); t0=time.perf_counter_ns()\nfor _ in range(1000): verify_attestation(att,s)\nprint(f'verify_mean_ms={(time.perf_counter_ns()-t0)/1e6/1000:.5f}')"` | `verify_mean_ms=0.00666` (≪ 50 ms budget) | GROUNDED |
| 5 | README §1 example: *PII flow from CRM lookup → LLM rewrite → send_email is blocked with `FlowViolation` and a `FORBID` decision* | `PYTHONPATH=. python3 examples/01-pii-from-crm-to-email.py 2>&1 \| tail -8` | `FlowViolation: rule [policy.fw:1] forbid label(pii) flow_to tool(send_email).` … `tool_call t3 send_email -> FORBID` | GROUNDED |
| 6 | README §7 CLI: *flowwarden exposes `static`, `policy`, `trace`, `attest`, `verify`, `bench` subcommands* | `python3 -m flowwarden --help 2>&1 \| head -3` | `usage: flowwarden [-h] {static,policy,trace,attest,verify,bench} ...` | GROUNDED |
| 7 | README §1 public API: *`Label`, `tool`, `install`, `FlowViolation` exported from top-level `flowwarden`* | `python3 -c "import flowwarden; print(all(hasattr(flowwarden, n) for n in ['Label','tool','install','FlowViolation','ProvenanceGraph','Policy','sign_attestation','verify_attestation']))"` | `True` | GROUNDED |
| 8 | README §5 DSL: *parser accepts the `forbid label(X) flow_to tool(Y).` form and yields a Policy with N rules* | `python3 -c "import pathlib; from flowwarden.policy import parse_policy; p=parse_policy(pathlib.Path('tests/fixtures/policy.fw').read_text()); print('rules=',len(p.rules))"` | `rules= 6` (fixture policy parses to 6 rules; grammar accepts forbid/allow/require/config forms) | GROUNDED |
| 9 | README §4 sidechannel: *marker round-trip, ID authority over inline tampering, unknown-id fallback, approximate recovery* — covered by 4 unit tests | `python3 -m pytest tests/test_sidechannel.py -q 2>&1 \| tail -2` | `....                                                                     [100%]` `4 passed in 0.05s` | GROUNDED |
| 10 | README §2 static analyser: *discovers `@tool`-decorated callables and reports forbidden flows in SARIF* — 12 static-flow tests pass | `python3 -m pytest tests/test_static_flows.py -q 2>&1 \| tail -2` | `............                                                             [100%]` `12 passed in 0.13s` | GROUNDED |
| 11 | Performance target: *Sidechannel marker-preservation rate ≥ 99.5% over 1k operations on GPT-4-class / Claude-3-class / Llama-70B-class LLMs* | _no real-LLM benchmark harness implemented; `flowwarden bench` runs a stub LLM that reports 0% recovery_ — `python3 -m flowwarden bench --tools 50 --depth 8 2>&1 \| tail -3` | `"approx_recovery": 0.0,` `"total_recovery": 0.0` `}` | UNGROUNDED — claim depends on real LLM access not present in repo |
| 12 | Performance target: *Embedding-fallback label-recall ≥ 92% at θ=0.78 on the included benchmark* | _no `benchmarks/semantic-propagation/` corpus or harness shipped yet (m5 milestone)_ — `ls benchmarks 2>&1` | `ls: benchmarks: No such file or directory` | UNGROUNDED — required corpus and harness not yet implemented |
| 13 | Performance target: *Attestation size as fraction of agent-response bytes < 4%* | `python3 -c "import json; from flowwarden import install, tool, Label, FlowViolation; from flowwarden.provenance.attestation import ProvenanceAttestation, sign_attestation; PII=Label('pii');\n@tool(returns=PII)\ndef lookup(x): return f'ssn 123-45-6789 r={x}'\n@tool(accepts={'body':'external'})\ndef send(body): return None\nrun=install('forbid label(pii) flow_to tool(send).\n').__enter__(); r=lookup('c'); rew=run.llm_call(f'X: {r}')\ntry: send(body=rew)\nexcept FlowViolation: pass\natt=ProvenanceAttestation.from_run(run.graph, rew, 'policy.fw@v0', []); sign_attestation(att,b'k'*32); print(f'att_bytes={len(json.dumps(att.to_json()).encode())} resp_bytes={len(rew.encode())}')"` | `att_bytes=535 resp_bytes=62` → 862.9 % (target is <4 % of response bytes; this is dwarfed by per-attestation overhead on tiny responses — claim only realistic for large response payloads, not currently measured against any) | UNGROUNDED for small responses; no large-response benchmark exists |
| 14 | Performance target: *Runtime per-call overhead < 8 ms p99 on top of the LLM call* | _no per-call overhead microbenchmark exists in this repo and there is no real LLM baseline to subtract from_ | _N/A — no command yet_ | UNGROUNDED — needs an overhead bench harness |
| 15 | README milestones table: *m4 ships a "20-rule starter ruleset"* | `find . -path ./_\* -prune -o -name '*.fw' -print 2>&1 \| grep -v '^$'` then `wc -l tests/fixtures/policy.fw` | `./tests/fixtures/policy.fw` (only); `14 tests/fixtures/policy.fw` (6 parsed rules — see row 8). No 20-rule starter file ships yet. | UNGROUNDED — m4 deliverable not yet present |

## Notes for the next round

* Rows 11/12/13/14 are the priority items for the next CODE-FORGE
  round: each maps to a concrete missing artifact (`benchmarks/`
  harness, large-response attestation bench, per-call overhead bench,
  20-rule starter `policy.fw`).
* `flowwarden bench` exists as a CLI surface (row 11) but its
  underlying LLM is a stub that always drops markers; wiring it to a
  real backend (or a recorded-trace replay corpus) will close that
  ground.
* The grounded performance numbers (rows 2–4) all sit at 1–3 orders of
  magnitude under their stated budgets, so the spec's perf envelope is
  comfortable for the implemented fast paths.
