"""Golden-output snapshot tests for every CLI subcommand (100_STEPS §30).

Every subcommand's ``--help`` output (plus ``flowwarden policy presets`` which
is a stable human-readable table) is pinned as a golden text file under
``tests/golden/cli/``.  Any option rename or removal will land as a visible
diff in CI rather than a silent behavioural change.

To regenerate all golden files after an intentional CLI change::

    UPDATE_GOLDENS=1 pytest tests/test_cli_golden_snapshots.py

Output is captured with a pinned ``COLUMNS=80`` so argparse line-wrapping
is deterministic across machines and CI environments.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parent.parent
GOLDEN_DIR = Path(__file__).resolve().parent / "golden" / "cli"


def _run_cli(args: list[str]) -> str:
    """Invoke the bundled CLI as a subprocess with deterministic env.

    We invoke ``python -m flowwarden.cli`` instead of the installed
    ``flowwarden`` console script so the test works in source checkouts
    that have not been ``pip install``-ed.  ``COLUMNS=80`` pins
    argparse's line-wrapping.  ``LC_ALL=C.UTF-8`` keeps Unicode-aware
    output reproducible.
    """
    env = dict(os.environ)
    env["COLUMNS"] = "80"
    env["LC_ALL"] = env.get("LC_ALL", "C.UTF-8")
    env["PYTHONIOENCODING"] = "utf-8"
    # Defensive: don't let an ambient NO_COLOR / FORCE_COLOR change output.
    env.pop("FORCE_COLOR", None)
    env["NO_COLOR"] = "1"
    proc = subprocess.run(
        [sys.executable, "-m", "flowwarden.cli", *args],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    # ``--help`` exits with 0; ``policy presets`` does too.  We assert
    # the exit code where it's meaningful but also surface stderr in
    # failure messages.
    assert proc.returncode == 0, (
        f"CLI {args!r} exited {proc.returncode}\n"
        f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    )
    return proc.stdout


def _check_against_golden(name: str, actual: str) -> None:
    path = GOLDEN_DIR / name
    if os.environ.get("UPDATE_GOLDENS") == "1":
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(actual, encoding="utf-8")
        return
    assert path.exists(), (
        f"Missing golden file {path}; rerun with UPDATE_GOLDENS=1 to create it."
    )
    expected = path.read_text(encoding="utf-8")
    if expected != actual:
        # Build a unified diff for a useful failure message.
        import difflib

        diff = "\n".join(
            difflib.unified_diff(
                expected.splitlines(),
                actual.splitlines(),
                fromfile=f"golden/{name}",
                tofile="actual",
                lineterm="",
            )
        )
        pytest.fail(
            f"CLI golden mismatch for {name}.\n"
            f"Re-run with UPDATE_GOLDENS=1 if the change is intentional.\n\n{diff}"
        )


@pytest.mark.parametrize(
    "args, golden_name",
    [
        # top-level
        (["--help"], "help.txt"),
        # first-level subcommands
        (["static", "--help"], "static_help.txt"),
        (["trace", "--help"], "trace_help.txt"),
        (["trace", "show", "--help"], "trace_show_help.txt"),
        (["trace", "diff", "--help"], "trace_diff_help.txt"),
        (["graph", "--help"], "graph_help.txt"),
        (["redactions", "--help"], "redactions_help.txt"),
        (["attest", "--help"], "attest_help.txt"),
        (["verify", "--help"], "verify_help.txt"),
        (["keygen", "--help"], "keygen_help.txt"),
        (["countersign", "--help"], "countersign_help.txt"),
        (["bench", "--help"], "bench_help.txt"),
        (["bench-semantic", "--help"], "bench_semantic_help.txt"),
        (["calibrate-semantic", "--help"], "calibrate_semantic_help.txt"),
        (["bench-overhead", "--help"], "bench_overhead_help.txt"),
        (["bench-attestation", "--help"], "bench_attestation_help.txt"),
        (["bench-llm-replay", "--help"], "bench_llm_replay_help.txt"),
        (["bench-compare", "--help"], "bench_compare_help.txt"),
        (["regression", "--help"], "regression_help.txt"),
        (["regression-diff", "--help"], "regression_diff_help.txt"),
        # policy subgroup
        (["policy", "--help"], "policy_help.txt"),
        (["policy", "lint", "--help"], "policy_lint_help.txt"),
        (["policy", "format", "--help"], "policy_format_help.txt"),
        (["policy", "presets", "--help"], "policy_presets_help.txt"),
        (["policy", "show", "--help"], "policy_show_help.txt"),
        (["policy", "check-coverage", "--help"], "policy_check_coverage_help.txt"),
        # policy stable table output
        (["policy", "presets"], "policy_presets.txt"),
        # ci subgroup
        (["ci", "--help"], "ci_help.txt"),
        (["ci", "scan", "--help"], "ci_scan_help.txt"),
        (["ci", "baseline", "--help"], "ci_baseline_help.txt"),
        (["ci", "diff", "--help"], "ci_diff_help.txt"),
        (["ci", "pr-comment", "--help"], "ci_pr_comment_help.txt"),
        (["ci", "gitlab-codequality", "--help"], "ci_gitlab_codequality_help.txt"),
        (["ci", "print-template", "--help"], "ci_print_template_help.txt"),
        # log subgroup
        (["log", "--help"], "log_help.txt"),
        (["log", "anchor", "--help"], "log_anchor_help.txt"),
        (["log", "verify-receipt", "--help"], "log_verify_receipt_help.txt"),
        (["log", "root", "--help"], "log_root_help.txt"),
        (["log", "consistency", "--help"], "log_consistency_help.txt"),
        # ergonomics subcommands
        (["doctor", "--help"], "doctor_help.txt"),
        (["init", "--help"], "init_help.txt"),
        (["upgrade", "--help"], "upgrade_help.txt"),
        (["completions", "--help"], "completions_help.txt"),
        # audit-pack subcommands
        (["audit-pack", "--help"], "audit_pack_help.txt"),
        (["audit-pack-verify", "--help"], "audit_pack_verify_help.txt"),
        (["audit-pack-open", "--help"], "audit_pack_open_help.txt"),
        (["audit-pack-diff", "--help"], "audit_pack_diff_help.txt"),
    ],
)
def test_cli_golden_snapshot(args: list[str], golden_name: str) -> None:
    actual = _run_cli(args)
    _check_against_golden(golden_name, actual)
