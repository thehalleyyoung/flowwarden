"""Tests for the NIST AI RMF policy ruleset.

Asserts that each of the three required NIST AI RMF function rules fires
on the expected provenance/label graph and is silent on benign graphs.

Rules covered (step 148 of 100_STEPS.md):
  1. govern  (NIST_AI_RMF_govern_map.fw — GOVERN-1.4 and MAP-2.3/MAP-5.1)
  2. map      (NIST_AI_RMF_govern_map.fw — MAP-2.3/MAP-5.1)
  3. measure  (NIST_AI_RMF_measure_manage.fw — MEASURE-2.5/MEASURE-2.7)
"""

from __future__ import annotations

import pathlib

import pytest

from flowwarden import Label, LabelSet
from flowwarden.policy import Decision, parse_policy

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_NIST_DIR = (
    pathlib.Path(__file__).parent.parent / "flowwarden" / "policies" / "nist_ai_rmf"
)


def _load(filename: str):
    """Parse a policy from the NIST AI RMF policy directory."""
    return parse_policy((_NIST_DIR / filename).read_text())


def _fired(decisions) -> bool:
    """Return True iff at least one FORBID decision was produced."""
    return any(d is Decision.FORBID for _, d in decisions)


# ---------------------------------------------------------------------------
# § 1  GOVERN function  (GOVERN-1.4: integrate trustworthy-AI characteristics)
# ---------------------------------------------------------------------------


class TestGovernFunction:
    """flowwarden/policies/nist_ai_rmf/NIST_AI_RMF_govern_map.fw — GOVERN rules."""

    @pytest.fixture(scope="class")
    def pol(self):
        return _load("NIST_AI_RMF_govern_map.fw")

    def test_unverified_claim_to_financial_advice_fires(self, pol):
        labels = LabelSet([Label("unverified_claim")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="financial_advice_send")
        assert _fired(decisions), "unverified_claim → financial_advice_send should be forbidden"

    def test_unverified_claim_to_legal_advice_fires(self, pol):
        labels = LabelSet([Label("unverified_claim")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="legal_advice_send")
        assert _fired(decisions), "unverified_claim → legal_advice_send should be forbidden"

    def test_unverified_claim_to_medical_advice_fires(self, pol):
        labels = LabelSet([Label("unverified_claim")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="medical_advice_send")
        assert _fired(decisions), "unverified_claim → medical_advice_send should be forbidden"

    def test_unverified_claim_to_automated_decision_fires(self, pol):
        labels = LabelSet([Label("unverified_claim")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="automated_decision")
        assert _fired(decisions), "unverified_claim → automated_decision should be forbidden"

    def test_risk_unmapped_to_external_sink_fires(self, pol):
        labels = LabelSet([Label("risk_unmapped")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="external")
        assert _fired(decisions), "risk_unmapped → external sink should be forbidden"

    def test_benign_verified_label_allowed(self, pol):
        labels = LabelSet([Label("verified_claim")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="financial_advice_send")
        assert not _fired(decisions), "verified_claim should not be blocked by GOVERN rules"

    def test_public_label_allowed(self, pol):
        labels = LabelSet([Label("public")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="external")
        assert not _fired(decisions), "public data should not be blocked"


# ---------------------------------------------------------------------------
# § 2  MAP function  (MAP-2.3: context documented; MAP-5.1: risks identified)
# ---------------------------------------------------------------------------


class TestMapFunction:
    """flowwarden/policies/nist_ai_rmf/NIST_AI_RMF_govern_map.fw — MAP rules."""

    @pytest.fixture(scope="class")
    def pol(self):
        return _load("NIST_AI_RMF_govern_map.fw")

    def test_risk_unmapped_blocked_at_external_sink(self, pol):
        labels = LabelSet([Label("risk_unmapped")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="external")
        assert _fired(decisions), "risk_unmapped → external should be forbidden (MAP-5.1)"

    def test_benign_label_not_blocked_at_external_sink(self, pol):
        labels = LabelSet([Label("risk_assessed")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="external")
        assert not _fired(decisions), "risk_assessed data should not be blocked"

    def test_verified_not_blocked_at_automated_decision(self, pol):
        labels = LabelSet([Label("verified")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="automated_decision")
        assert not _fired(decisions), "verified label should not be blocked"


# ---------------------------------------------------------------------------
# § 3  MEASURE function  (MEASURE-2.5 provenance; MEASURE-2.7 safety rating)
# ---------------------------------------------------------------------------


class TestMeasureFunction:
    """flowwarden/policies/nist_ai_rmf/NIST_AI_RMF_measure_manage.fw — MEASURE rules."""

    @pytest.fixture(scope="class")
    def pol(self):
        return _load("NIST_AI_RMF_measure_manage.fw")

    def test_unsafe_unrated_to_external_sink_fires(self, pol):
        labels = LabelSet([Label("unsafe_unrated")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="external")
        assert _fired(decisions), "unsafe_unrated → external sink should be forbidden (MEASURE-2.7)"

    def test_unsafe_unrated_to_public_publish_fires(self, pol):
        labels = LabelSet([Label("unsafe_unrated")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="public_publish")
        assert _fired(decisions), "unsafe_unrated → public_publish should be forbidden"

    def test_safe_rated_label_allowed(self, pol):
        labels = LabelSet([Label("safe_rated")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="external")
        assert not _fired(decisions), "safe_rated content should not be blocked"

    def test_public_label_allowed_at_production_tool(self, pol):
        labels = LabelSet([Label("public")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="public_publish")
        assert not _fired(decisions), "public data should not be blocked by MEASURE rules"
