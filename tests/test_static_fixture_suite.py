"""Static-analyser fixture-suite golden tests (Step 39 of 100_STEPS.md).

Each subdirectory of ``tests/fixtures/static_suite/`` holds a tiny
agent codebase plus a policy file and a frozen JSON report
(``expected_report.json``). This test re-runs
``flowwarden.static.analyse_flows`` over each fixture, emits a v1 JSON
report via :func:`flowwarden.static.to_json_report`, normalises any
volatile fields (the absolute path of the analysis root and the
installed flowwarden version) and asserts byte-for-byte equality with
the committed golden.

Set ``FLOWWARDEN_REGEN_GOLDEN=1`` to regenerate the goldens after a
deliberate behavioural change to the analyser. Diffs in the resulting
files are reviewed in code review.
"""
from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from flowwarden import parse_policy
from flowwarden.static import (
    analyse_flows,
    load_static_report_schema,
    to_json_report,
)

SUITE_DIR = Path(__file__).parent / "fixtures" / "static_suite"
SCENARIOS = sorted(p.name for p in SUITE_DIR.iterdir() if p.is_dir())

REGEN = os.environ.get("FLOWWARDEN_REGEN_GOLDEN") == "1"

# Placeholders for fields that vary across hosts/installs but whose
# *presence* and *shape* we still want to pin in the golden.
_ROOT_PLACEHOLDER = "<ROOT>"
_VERSION_PLACEHOLDER = "<VERSION>"


def _normalise_report(report: dict, root: Path) -> dict:
    """Replace volatile fields in *report* with stable placeholders.

    * ``flowwarden_version`` → ``<VERSION>``
    * ``root`` → ``<ROOT>``
    * Every ``file:`` field that lives under *root* is rewritten to be
      relative to *root* (POSIX separators) so the goldens are portable
      across operating systems.
    """
    out = json.loads(json.dumps(report))  # deep copy
    out["flowwarden_version"] = _VERSION_PLACEHOLDER
    out["root"] = _ROOT_PLACEHOLDER
    root_str = str(root)

    def _rel(p: str) -> str:
        if p.startswith(root_str):
            rel = Path(p).relative_to(root).as_posix()
            return rel
        return p

    for tool in out.get("tools", []):
        if "file" in tool:
            tool["file"] = _rel(tool["file"])
    for flow in out.get("flows", []):
        if "file" in flow:
            flow["file"] = _rel(flow["file"])
    for v in out.get("violations", []):
        if "file" in v:
            v["file"] = _rel(v["file"])
        # ``message`` may embed the policy file path through
        # ``policy.fw:<line>`` — that path is the (relative) name we
        # control in the test fixtures, so it's already stable. No
        # absolute paths are interpolated into messages today, but if
        # that changes in future, normalise here.
    return out


def _generate_report(scenario: str, tmp_path: Path) -> tuple[dict, Path]:
    """Copy ``app.py`` into *tmp_path*, run the analyser, return the
    normalised JSON report along with the analysis root."""
    fix = SUITE_DIR / scenario
    shutil.copy(fix / "app.py", tmp_path / "app.py")
    policy_text = (fix / "policy.fw").read_text(encoding="utf-8")
    policy = parse_policy(policy_text)
    result = analyse_flows(tmp_path, policy=policy)
    raw = to_json_report(
        result,
        root=str(tmp_path),
        policy_path=str(fix / "policy.fw"),
        policy_bytes=policy_text.encode("utf-8"),
    )
    # The ``policy.path`` field embeds the absolute fixture path, which
    # *is* stable across runs (it's a repo-relative location), but to
    # keep goldens portable we normalise it to a repo-relative form.
    if raw.get("policy") is not None:
        repo_root = Path(__file__).resolve().parents[1]
        try:
            raw["policy"]["path"] = (
                Path(raw["policy"]["path"]).resolve().relative_to(repo_root).as_posix()
            )
        except ValueError:  # pragma: no cover - defensive
            pass
    return _normalise_report(raw, tmp_path), tmp_path


@pytest.fixture(scope="module")
def schema() -> dict:
    return load_static_report_schema()


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_static_fixture_matches_golden(scenario: str, tmp_path: Path, schema: dict) -> None:
    report, _ = _generate_report(scenario, tmp_path)

    # The normalised report still has to validate against the v1
    # schema even with placeholder values: the schema treats ``root``
    # as a free-form string and ``flowwarden_version`` likewise.
    jsonschema.validate(report, schema)

    golden_path = SUITE_DIR / scenario / "expected_report.json"
    serialised = json.dumps(report, indent=2, sort_keys=False) + "\n"

    if REGEN or not golden_path.exists():
        golden_path.write_text(serialised, encoding="utf-8")
        if not REGEN:
            pytest.fail(
                f"Golden file {golden_path} was missing; created. Re-run the test."
            )
        return

    expected = golden_path.read_text(encoding="utf-8")
    if serialised != expected:
        # Produce a unified diff in the failure message so flakes are
        # debuggable without re-running locally.
        import difflib

        diff = "".join(
            difflib.unified_diff(
                expected.splitlines(keepends=True),
                serialised.splitlines(keepends=True),
                fromfile=str(golden_path),
                tofile="actual",
            )
        )
        pytest.fail(
            "Static-analysis golden mismatch for scenario "
            f"{scenario!r}.\n\nSet FLOWWARDEN_REGEN_GOLDEN=1 to update.\n\n"
            + diff
        )


# ---------------------------------------------------------------------------
# Per-scenario semantic invariants. These don't replace the byte-exact
# golden — they pin specific behavioural promises so accidental changes
# to the golden are caught with a meaningful diagnostic instead of a
# wall of JSON.
# ---------------------------------------------------------------------------


def _load_golden(scenario: str) -> dict[str, Any]:
    return json.loads(
        (SUITE_DIR / scenario / "expected_report.json").read_text(encoding="utf-8")
    )


def test_pii_email_has_two_forbidden_flows() -> None:
    rep = _load_golden("pii_email")
    fw0010 = [v for v in rep["violations"] if v["rule_id"] == "FW0010"]
    assert len(fw0010) == 2
    assert {v["sink_tool"] for v in fw0010} == {"send_email"}
    assert all("pii" in v["labels"] for v in fw0010)


def test_secret_llm_blocks_chat_completion() -> None:
    rep = _load_golden("secret_llm")
    fw0010 = [v for v in rep["violations"] if v["rule_id"] == "FW0010"]
    assert len(fw0010) == 1
    assert fw0010[0]["sink_tool"] == "chat_completion"
    assert "secret" in fw0010[0]["labels"]


def test_cross_tenant_blocks_acme_to_beta() -> None:
    rep = _load_golden("cross_tenant")
    fw0010 = [v for v in rep["violations"] if v["rule_id"] == "FW0010"]
    assert len(fw0010) == 1
    assert fw0010[0]["sink_tool"] == "beta_writer"
    assert "tenant" in fw0010[0]["labels"]


def test_accepts_violation_emits_fw0011() -> None:
    rep = _load_golden("accepts_violation")
    fw0011 = [v for v in rep["violations"] if v["rule_id"] == "FW0011"]
    assert len(fw0011) == 1
    assert fw0011[0]["sink_tool"] == "internal_metric"
    assert "external" in fw0011[0]["labels"]


def test_clean_summariser_has_zero_violations() -> None:
    rep = _load_golden("clean_summariser")
    assert rep["violations"] == []
    # But the flow into the summariser is still recorded.
    assert any(f["sink_tool"] == "summariser" for f in rep["flows"])


def test_regulator_blocks_phi_export() -> None:
    rep = _load_golden("regulator")
    fw0010 = [v for v in rep["violations"] if v["rule_id"] == "FW0010"]
    assert len(fw0010) == 1
    assert fw0010[0]["sink_tool"] == "third_party_export"
    assert "phi" in fw0010[0]["labels"]
    # The compliant path (hipaa_approved_store) must NOT appear in violations.
    assert not any(v["sink_tool"] == "hipaa_approved_store" for v in rep["violations"])


def test_every_scenario_has_a_committed_golden() -> None:
    """Guard against silently missing goldens (regen mode would create
    them, but a dropped fixture should still fail the suite)."""
    for scenario in SCENARIOS:
        gp = SUITE_DIR / scenario / "expected_report.json"
        assert gp.is_file(), f"missing golden for {scenario}: {gp}"


def test_suite_covers_each_documented_class() -> None:
    """The README of the fixture suite enumerates the rule classes
    each scenario exercises; this test pins the suite's coverage so a
    contributor cannot drop a class accidentally.
    """
    expected = {
        "pii_email",
        "secret_llm",
        "cross_tenant",
        "accepts_violation",
        "clean_summariser",
        "regulator",
    }
    assert expected <= set(SCENARIOS), (
        f"Static fixture suite is missing scenarios: {expected - set(SCENARIOS)}"
    )
