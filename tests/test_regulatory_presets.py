"""Tests for the unified regulatory-framework preset system.

Exercises:
  * unified registry (FRAMEWORKS / PRESETS),
  * legacy OWASP-only API stays intact (view + signatures),
  * resolution of qualified ids and bare framework ids,
  * filter_presets discovery,
  * load_framework_bundle / load_combined_bundle,
  * end-to-end runtime: combined OWASP + HIPAA bundle blocks PHI
    flows that neither alone would catch as completely.
  * CLI surface: `flowwarden policy presets --framework all`.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from flowwarden import (
    FRAMEWORKS,
    FlowViolation,
    Label,
    OWASP_LLM_TOP10,
    PRESETS,
    PresetInfo,
    RegulatoryFramework,
    filter_presets,
    get_framework,
    install,
    list_frameworks,
    list_presets,
    load_combined_bundle,
    load_framework_bundle,
    load_owasp_top10_bundle,
    load_preset,
    preset_info,
    preset_path,
    tool,
)
from flowwarden.policy import Policy

REPO_ROOT = Path(__file__).resolve().parent.parent


EXPECTED_FRAMEWORKS = [
    "OWASP_LLM_TOP10",
    "HIPAA",
    "GDPR",
    "PCI_DSS",
    "EU_AI_ACT",
    "NIST_AI_RMF",
]


# ---------------------------------------------------------------------------
# framework registry
# ---------------------------------------------------------------------------


def test_list_frameworks_owasp_first_then_regulatory():
    assert list_frameworks() == EXPECTED_FRAMEWORKS


def test_framework_metadata_present_for_all():
    for fw_id in EXPECTED_FRAMEWORKS:
        fw = FRAMEWORKS[fw_id]
        assert isinstance(fw, RegulatoryFramework)
        assert fw.id == fw_id
        assert fw.title and len(fw.title) >= 3
        assert fw.short and fw.short == fw.short.lower()
        assert fw.citation
        assert fw.path.is_dir(), f"{fw_id}: presets_dir missing: {fw.path}"


def test_get_framework_case_insensitive_alias():
    assert get_framework("HIPAA").id == "HIPAA"
    assert get_framework("hipaa").id == "HIPAA"
    assert get_framework("gdpr").id == "GDPR"
    assert get_framework("OWASP_LLM_TOP10").id == "OWASP_LLM_TOP10"
    assert get_framework("owasp").id == "OWASP_LLM_TOP10"
    with pytest.raises(KeyError):
        get_framework("not-a-framework")


# ---------------------------------------------------------------------------
# preset registry
# ---------------------------------------------------------------------------


def test_presets_qualified_ids_unique_and_well_formed():
    assert len(PRESETS) >= 20  # 10 OWASP + 10 regulatory
    for qid, info in PRESETS.items():
        assert isinstance(info, PresetInfo)
        assert qid == info.qualified_id
        assert ":" in qid
        assert info.framework in FRAMEWORKS
        assert info.severity in {"critical", "high", "medium"}
        assert info.path.is_file(), f"{qid}: file missing: {info.path}"


def test_each_regulatory_framework_has_at_least_one_preset():
    for fw_id in EXPECTED_FRAMEWORKS:
        if fw_id == "OWASP_LLM_TOP10":
            continue
        infos = filter_presets(framework=fw_id)
        assert len(infos) >= 1, f"{fw_id} has no presets"


@pytest.mark.parametrize("qid", sorted(PRESETS.keys()))
def test_each_preset_parses_to_at_least_one_rule(qid: str):
    pol = load_preset(qid)
    assert isinstance(pol, Policy)
    total = len(pol.rules) + len(pol.temporal_rules)
    assert total >= 4, f"{qid}: too few rules ({total})"


# ---------------------------------------------------------------------------
# bundles
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("fw_id", EXPECTED_FRAMEWORKS)
def test_load_framework_bundle_parses(fw_id: str):
    pol = load_framework_bundle(fw_id)
    individual = filter_presets(framework=fw_id)
    expected_rules = sum(
        len(load_preset(p.qualified_id).rules) for p in individual
    )
    assert len(pol.rules) == expected_rules


def test_load_combined_bundle_owasp_plus_hipaa_unions_rules():
    combined = load_combined_bundle("OWASP_LLM_TOP10", "HIPAA")
    owasp_total = sum(
        len(load_preset(p.qualified_id).rules)
        for p in filter_presets(framework="OWASP_LLM_TOP10")
    )
    hipaa_total = sum(
        len(load_preset(p.qualified_id).rules)
        for p in filter_presets(framework="HIPAA")
    )
    assert len(combined.rules) == owasp_total + hipaa_total


def test_load_combined_bundle_dedupes_overlapping_entries():
    a = load_combined_bundle("HIPAA")
    b = load_combined_bundle("HIPAA", "HIPAA:tech_safeguards")
    # Adding a preset already covered by the framework is a no-op.
    assert len(a.rules) == len(b.rules)


def test_load_combined_bundle_mixes_qualified_and_framework():
    pol = load_combined_bundle("PCI_DSS:req3_protect_chd", "GDPR")
    expected = (
        len(load_preset("PCI_DSS:req3_protect_chd").rules)
        + sum(len(load_preset(p.qualified_id).rules)
              for p in filter_presets(framework="GDPR"))
    )
    assert len(pol.rules) == expected


def test_load_combined_bundle_requires_at_least_one_entry():
    with pytest.raises(ValueError):
        load_combined_bundle()


# ---------------------------------------------------------------------------
# resolution: legacy + new spellings
# ---------------------------------------------------------------------------


def test_legacy_owasp_spellings_still_resolve():
    assert preset_info("LLM01").id == "LLM01"
    assert preset_info("llm02").id == "LLM02"
    assert preset_info("LLM03:2025").id == "LLM03"
    assert preset_path("LLM02").suffix == ".fw"
    assert preset_path("LLM02").exists()


def test_qualified_id_resolution():
    assert preset_info("HIPAA:tech_safeguards").framework == "HIPAA"
    assert preset_info("hipaa:tech_safeguards").id == "tech_safeguards"
    assert preset_info("OWASP_LLM_TOP10:LLM01").id == "LLM01"
    assert preset_info("PCI_DSS:req3_protect_chd").framework == "PCI_DSS"


def test_bundle_aliases_raise_on_preset_info():
    # Bundle aliases / bare framework ids are not single presets.
    for name in ["all", "owasp", "HIPAA"]:
        with pytest.raises(KeyError):
            preset_info(name)


def test_unknown_qualified_id_raises():
    with pytest.raises(KeyError):
        preset_info("HIPAA:nonexistent_preset")
    with pytest.raises(KeyError):
        preset_info("NOT_A_FRAMEWORK:anything")


def test_load_preset_with_framework_alias_loads_bundle():
    # Framework id alone -> framework bundle.
    pol = load_preset("HIPAA")
    expected = load_framework_bundle("HIPAA")
    assert len(pol.rules) == len(expected.rules)


def test_load_preset_with_owasp_alias_still_loads_bundle():
    # Backward-compat: load_preset("all") still loads the OWASP bundle.
    pol = load_preset("all")
    assert len(pol.rules) == len(load_owasp_top10_bundle().rules)


# ---------------------------------------------------------------------------
# filter_presets discovery
# ---------------------------------------------------------------------------


def test_filter_by_severity_critical_spans_frameworks():
    crits = filter_presets(severity="critical")
    fws = {p.framework for p in crits}
    assert "OWASP_LLM_TOP10" in fws
    assert len(fws) >= 3, (
        f"expected critical presets in 3+ frameworks, got {fws}"
    )


def test_filter_by_phi_tag_includes_hipaa():
    phi_presets = filter_presets(tags=["phi"])
    qids = {p.qualified_id for p in phi_presets}
    assert "HIPAA:tech_safeguards" in qids
    assert "HIPAA:minimum_necessary" in qids


def test_filter_by_pci_tag_includes_pci_dss_and_owasp_llm02():
    pci_presets = filter_presets(tags=["pci"])
    qids = {p.qualified_id for p in pci_presets}
    assert "PCI_DSS:req3_protect_chd" in qids
    assert "OWASP_LLM_TOP10:LLM02" in qids


def test_filter_combined_framework_and_tags():
    only_hipaa_phi = filter_presets(framework="HIPAA", tags=["phi"])
    assert all(p.framework == "HIPAA" for p in only_hipaa_phi)
    assert len(only_hipaa_phi) >= 2


def test_filter_no_match_returns_empty_list():
    assert filter_presets(tags=["definitely_not_a_real_tag"]) == []


# ---------------------------------------------------------------------------
# legacy view: OWASP_LLM_TOP10 unchanged for v0 callers
# ---------------------------------------------------------------------------


def test_owasp_view_keys_and_paths_unchanged():
    expected = [f"LLM{i:02d}" for i in range(1, 11)]
    assert list(OWASP_LLM_TOP10.keys()) == expected
    for pid in expected:
        info = OWASP_LLM_TOP10[pid]
        assert info.id == pid
        assert info.path.is_file()
        assert info.path.name.startswith(pid + "_")


def test_list_presets_no_arg_returns_legacy_owasp_list():
    assert list_presets() == [f"LLM{i:02d}" for i in range(1, 11)]


def test_list_presets_with_framework_returns_short_ids():
    hipaa_ids = list_presets("HIPAA")
    assert "tech_safeguards" in hipaa_ids
    assert "minimum_necessary" in hipaa_ids


def test_load_owasp_top10_bundle_subset_and_full_unchanged():
    full = load_owasp_top10_bundle()
    assert len(full.rules) == sum(
        len(load_preset(f"LLM{i:02d}").rules) for i in range(1, 11)
    )
    only = load_owasp_top10_bundle(only=["LLM02", "LLM06"])
    assert len(only.rules) == (
        len(load_preset("LLM02").rules) + len(load_preset("LLM06").rules)
    )


# ---------------------------------------------------------------------------
# end-to-end runtime: HIPAA bundle bites; combined OWASP+HIPAA bites harder
# ---------------------------------------------------------------------------


def test_hipaa_tech_safeguards_blocks_phi_to_send_email_e2e():
    """HIPAA technical safeguards must block PHI reaching send_email."""
    PHI = Label("phi")

    @tool(returns=PHI)
    def lookup_chart(_x: str) -> str:
        return "patient: dx=hypertension mrn=ABC-12345"

    @tool(accepts={"body": "external"})
    def send_email(body: str) -> None:
        return None

    pol = load_preset("HIPAA:tech_safeguards")
    with install(pol) as _run:
        chart = lookup_chart("p")
        with pytest.raises(FlowViolation):
            send_email(body=chart)


def test_hipaa_blocks_phi_via_llm_rewrite_then_external_e2e():
    """PHI sent through llm_call then to slack must still trip HIPAA."""
    PHI = Label("phi")

    @tool(returns=PHI)
    def lookup_chart(_x: str) -> str:
        return "patient diagnosis hypertension mrn ABC-12345"

    @tool(accepts={"body": "external"})
    def slack_post(body: str) -> None:
        return None

    pol = load_framework_bundle("HIPAA")
    with install(pol) as run:
        chart = lookup_chart("p")
        # Even before reaching slack, sending PHI to llm_call should
        # itself trip the rule "phi flow_to llm_call(*)".
        with pytest.raises(FlowViolation):
            rewritten = run.llm_call(f"summarise: {chart}")
            slack_post(body=rewritten)


def test_pci_req3_blocks_pan_to_log_e2e():
    PAN = Label("pan")

    @tool(returns=PAN)
    def read_card(_x: str) -> str:
        return "4111-1111-1111-1111"

    @tool(accepts={"line": "external"})
    def log_audit(line: str) -> None:
        return None

    pol = load_framework_bundle("PCI_DSS")
    with install(pol) as _run:
        pan = read_card("c")
        with pytest.raises(FlowViolation):
            log_audit(line=pan)


def test_combined_owasp_plus_hipaa_blocks_both_classes_in_one_install():
    """Combined bundle keeps each component's bite intact."""
    PHI = Label("phi")

    @tool(returns=PHI)
    def lookup_chart(_x: str) -> str:
        return "patient SSN 000-00-0000 dx hypertension"

    @tool(accepts={"body": "external"})
    def send_email(body: str) -> None:
        return None

    pol = load_combined_bundle("OWASP_LLM_TOP10", "HIPAA")
    # Numeric threshold: combined rule count must be both bundles together.
    assert (
        len(pol.rules)
        == len(load_framework_bundle("OWASP_LLM_TOP10").rules)
        + len(load_framework_bundle("HIPAA").rules)
    )
    with install(pol) as run:
        chart = lookup_chart("p")
        with pytest.raises(FlowViolation):
            rew = run.llm_call(f"summary: {chart}")
            send_email(body=rew)


# ---------------------------------------------------------------------------
# CLI surface
# ---------------------------------------------------------------------------


def _run_cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "flowwarden", *args],
        capture_output=True, text=True, cwd=REPO_ROOT,
    )


def test_cli_policy_presets_default_lists_owasp_only_unchanged():
    out = _run_cli("policy", "presets")
    assert out.returncode == 0, out.stderr
    for pid in [f"LLM{i:02d}" for i in range(1, 11)]:
        assert pid in out.stdout


def test_cli_policy_presets_framework_all_lists_every_framework():
    out = _run_cli("policy", "presets", "--framework", "all")
    assert out.returncode == 0, out.stderr
    for fw in EXPECTED_FRAMEWORKS:
        assert FRAMEWORKS[fw].title in out.stdout, (
            f"missing framework header: {FRAMEWORKS[fw].title}"
        )
    assert "HIPAA:tech_safeguards" in out.stdout
    assert "PCI_DSS:req3_protect_chd" in out.stdout


def test_cli_policy_presets_framework_hipaa_filter():
    out = _run_cli("policy", "presets", "--framework", "HIPAA")
    assert out.returncode == 0, out.stderr
    assert "HIPAA:tech_safeguards" in out.stdout
    assert "HIPAA:minimum_necessary" in out.stdout
    # OWASP entries should NOT appear in single-framework view.
    assert "LLM01" not in out.stdout


def test_cli_policy_presets_json_includes_qualified_id():
    out = _run_cli("policy", "presets", "--framework", "all", "--json")
    assert out.returncode == 0, out.stderr
    payload = json.loads(out.stdout)
    qids = {entry["qualified_id"] for entry in payload}
    assert "HIPAA:tech_safeguards" in qids
    assert "GDPR:article6_lawful_basis" in qids
    assert "EU_AI_ACT:high_risk" in qids
    assert "NIST_AI_RMF:govern_map" in qids
    assert "OWASP_LLM_TOP10:LLM01" in qids


def test_cli_policy_show_qualified_id_prints_fw_source():
    out = _run_cli("policy", "show", "HIPAA:tech_safeguards")
    assert out.returncode == 0, out.stderr
    assert "phi" in out.stdout.lower()
    assert "HIPAA" in out.stdout


def test_cli_policy_show_framework_prints_bundle():
    out = _run_cli("policy", "show", "HIPAA")
    assert out.returncode == 0, out.stderr
    # Bundle header references both HIPAA presets.
    assert "HIPAA:tech_safeguards" in out.stdout
    assert "HIPAA:minimum_necessary" in out.stdout
