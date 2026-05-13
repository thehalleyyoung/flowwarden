"""Reconcile the README's "60-second tour" with the real public API.

This test exists to satisfy step 27 of the FW-IFC roadmap: the README's
60-second tour must remain copy-paste runnable against the installed
public API on every commit. We do this two ways:

1. Re-execute the README's fenced ``python`` block verbatim in a fresh
   namespace, replacing ``policy.load("./policy.fw")`` with a temp
   file so the snippet does not depend on the working directory and
   replacing the trailing ``...`` ellipsis body with ``pass`` (the
   ellipsis literal is legal Python so we leave it alone if present).

2. Run the curated ``examples/readme_tour.py`` mirror as a subprocess
   and assert it exits 0.

We also assert that every CLI subcommand the README documents under
"CLI today:" is actually registered on the ``flowwarden`` argparse
dispatcher. This catches drift in the other direction: if a README
edit invents a command that does not exist (a real historical class
of bug for this repo), the test fails.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest

from flowwarden.tools import clear_registry


REPO_ROOT = Path(__file__).resolve().parent.parent
README = REPO_ROOT / "README.md"


@pytest.fixture(autouse=True)
def _isolate_registry():
    clear_registry()
    yield
    clear_registry()


def _extract_60_second_tour() -> str:
    """Return the body of the first ```python fenced block that follows
    the "## 60-second tour" heading in the README."""
    text = README.read_text(encoding="utf-8")
    # Find the heading
    idx = text.find("## 60-second tour")
    assert idx != -1, "README is missing the '## 60-second tour' heading"
    sub = text[idx:]
    m = re.search(r"```python\n(.*?)```", sub, re.DOTALL)
    assert m is not None, "no ```python fenced block under the 60-second tour"
    return m.group(1)


def test_readme_60_second_tour_executes_verbatim(tmp_path: Path):
    body = _extract_60_second_tour()

    # Sanity: the imports the snippet promises are all present.
    for needed in (
        "import flowwarden",
        "from flowwarden import tool, Label, runtime, policy, FlowViolation",
        "agent.attestation_for(",
        "flowwarden.sign_attestation(",
        "flowwarden.verify_attestation(",
    ):
        assert needed in body, f"README snippet drifted: missing {needed!r}"

    # Replace ./policy.fw with an actual file so the snippet is hermetic.
    pol_path = tmp_path / "policy.fw"
    pol_path.write_text("forbid label(pii) flow_to tool(send_email).\n")
    rewritten = body.replace(
        'policy.load("./policy.fw")',
        f'policy.load({str(pol_path)!r})',
    )

    # The README uses ``...`` as a placeholder body. ``...`` is the
    # Ellipsis literal in Python so it actually executes; we leave it
    # alone. Run the snippet in its own namespace.
    ns: dict = {"__name__": "__readme_tour__"}
    exec(compile(rewritten, str(README), "exec"), ns)


def test_readme_tour_example_runs_as_subprocess():
    proc = subprocess.run(
        [sys.executable, "-m", "examples.readme_tour"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, (
        f"examples.readme_tour failed: stderr={proc.stderr}\n"
        f"stdout={proc.stdout}"
    )
    assert "blocked:" in proc.stdout
    assert "verified=True" in proc.stdout


def test_readme_tour_module_returns_expected_outcomes():
    from examples.readme_tour import run_tour

    out = run_tour()
    assert out["blocked"] is True
    assert "send_email" in out["violation_text"]
    assert out["verified"] is True
    assert out["wrong_key_verified"] is False
    assert out["attestation_type"] == "ProvenanceAttestation"
    # The PII record really did flow through the (lossy) llm_call so we
    # know the surface really exercised the runtime — not a stub.
    assert "ssn" in out["rewritten"]


# ---------------------------------------------------------------------------
# CLI <-> README reconciliation
# ---------------------------------------------------------------------------


def _readme_cli_today_block() -> str:
    text = README.read_text(encoding="utf-8")
    m = re.search(
        r"CLI today:\s*```text\n(.*?)```", text, re.DOTALL
    )
    assert m is not None, "README is missing the 'CLI today:' fenced block"
    return m.group(1)


def _registered_top_level_commands() -> set[str]:
    """Run ``flowwarden --help`` and parse the top-level subcommand names
    from the argparse usage banner."""
    proc = subprocess.run(
        [sys.executable, "-m", "flowwarden", "--help"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    # argparse renders `{cmd1,cmd2,...}` somewhere in the usage block.
    m = re.search(r"\{([a-z0-9_,\-]+)\}", proc.stdout)
    assert m is not None, f"could not parse subcommands from:\n{proc.stdout}"
    return set(m.group(1).split(","))


def _registered_subcommands(top: str) -> set[str]:
    proc = subprocess.run(
        [sys.executable, "-m", "flowwarden", top, "--help"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0:
        return set()
    m = re.search(r"\{([a-z0-9_,\-]+)\}", proc.stdout)
    if m is None:
        return set()
    return set(m.group(1).split(","))


def _has_build_parser() -> bool:
    # Always usable now: we shell out instead of importing internals.
    return True


@pytest.mark.skipif(
    not _has_build_parser(),
    reason="flowwarden.cli does not expose _build_parser; CLI reconciliation skipped",
)
def test_readme_cli_today_commands_all_exist():
    block = _readme_cli_today_block()
    top = _registered_top_level_commands()

    # Each non-blank line in the block starts with `flowwarden <subcmd>`.
    advertised: set[str] = set()
    for line in block.splitlines():
        line = line.strip()
        if not line or not line.startswith("flowwarden "):
            continue
        rest = line[len("flowwarden "):]
        first_word = rest.split()[0]
        advertised.add(first_word)

    missing = sorted(advertised - top)
    assert not missing, (
        f"README documents CLI commands that are not registered on the "
        f"`flowwarden` argparse dispatcher: {missing}. "
        f"Either implement them or remove them from the README."
    )


@pytest.mark.skipif(
    not _has_build_parser(),
    reason="flowwarden.cli does not expose _build_parser; CLI reconciliation skipped",
)
@pytest.mark.parametrize("top,sub", [
    ("policy", "lint"),
    ("policy", "presets"),
    ("policy", "show"),
    ("ci", "scan"),
    ("ci", "baseline"),
    ("ci", "diff"),
    ("ci", "pr-comment"),
    ("ci", "gitlab-codequality"),
    ("ci", "print-template"),
    ("log", "anchor"),
    ("log", "verify-receipt"),
    ("log", "root"),
    ("log", "consistency"),
])
def test_readme_advertised_subcommands_exist(top: str, sub: str):
    subs = _registered_subcommands(top)
    assert sub in subs, (
        f"README advertises `flowwarden {top} {sub}` but the real CLI "
        f"only exposes {sorted(subs)} under {top}."
    )
