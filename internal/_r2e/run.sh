#!/usr/bin/env bash
# r2e harness for the "infer" slot of flowwarden.
#
# Exercises the primary code path the user runs in production:
#   1) static taint analyser on a real fixture (PII -> send_email leak)
#   2) sidechannel marker-preservation bench
#   3) full pytest suite as a regression backstop
#
# Emits ONE JSON line on stdout (the LAST non-empty line) of shape:
#   {"slot":"infer","passed":bool,"score":float,"details":...}
set -u
cd "$(dirname "$0")/.."

LOG=_r2e/_run.log
: >"$LOG"

# --- 1) static analyser on fixture ----------------------------------------
STATIC_JSON=$(python3 -m flowwarden static tests/fixtures/ \
    --policy tests/fixtures/policy.fw --no-fail 2>>"$LOG")
echo "$STATIC_JSON" >_r2e/static.json

# --- 2) sidechannel preservation bench ------------------------------------
BENCH_JSON=$(python3 -m flowwarden bench --tools 8 --depth 3 --seed 7 2>>"$LOG")
echo "$BENCH_JSON" >_r2e/bench.json

# --- 3) full test suite ---------------------------------------------------
PYTEST_OUT=$(python3 -m pytest tests/ -q --tb=line 2>&1)
echo "$PYTEST_OUT" >>"$LOG"
PASS=$(printf '%s\n' "$PYTEST_OUT" | grep -oE '[0-9]+ passed' | head -1 | grep -oE '[0-9]+')
FAIL=$(printf '%s\n' "$PYTEST_OUT" | grep -oE '[0-9]+ failed' | head -1 | grep -oE '[0-9]+')
PASS=${PASS:-0}; FAIL=${FAIL:-0}

# --- compute composite score & emit result -------------------------------
python3 - "$PASS" "$FAIL" <<'PY'
import json, sys, pathlib, time
passed_n = int(sys.argv[1]); failed_n = int(sys.argv[2])
total = passed_n + failed_n
test_ratio = passed_n/total if total else 0.0

static = json.loads(pathlib.Path("_r2e/static.json").read_text())
bench  = json.loads(pathlib.Path("_r2e/bench.json").read_text())

# infer signals
n_tools  = len(static.get("tools", []))
n_flows  = len(static.get("flows", []))
n_viols  = len(static.get("violations", []))

# preservation across non-strip perturbations (skip strip_markers row)
recs = bench.get("results", []) or bench.get("perturbations", [])
useful = [r for r in recs if r.get("perturbation") != "strip_markers"]
mp = sum(r.get("marker_preservation", 0.0) for r in useful)
mp = mp / len(useful) if useful else 0.0

# composite score: weighted blend of test-pass-rate, bench preservation,
# and a binary signal that the static analyser actually returns structured
# JSON (tools+flows or empty schema OK).
score = 0.6*test_ratio + 0.3*mp + 0.1*(1.0 if isinstance(static, dict) else 0.0)
passed = (failed_n == 0) and isinstance(static, dict) and isinstance(bench, dict)

details = (
    f"pytest={passed_n}/{total} pass; static.tools={n_tools} "
    f"flows={n_flows} viols={n_viols}; bench.marker_preservation_mean={mp:.3f}"
)

result = {"slot": "infer", "score": round(score, 4),
          "passed": bool(passed), "details": details}
pathlib.Path("_r2e/result.json").write_text(json.dumps(result, indent=2))

hist = pathlib.Path("_r2e/_history.jsonl")
with hist.open("a") as f:
    f.write(json.dumps({"ts": time.time(), **result}) + "\n")

print(json.dumps(result))
PY
