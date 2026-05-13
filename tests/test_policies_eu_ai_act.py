"""Tests for the EU AI Act policy ruleset.

Asserts that each of the three required EU AI Act–specific rules fires
on the expected provenance/label graph and is silent on benign graphs.

Rules covered (step 147 of 100_STEPS.md):
  1. high-risk-system-logging   (EU_AI_ACT_high_risk.fw)
  2. prohibited-manipulation    (prohibited_manipulation.fw)
  3. transparency-obligation    (EU_AI_ACT_transparency.fw)
"""

from __future__ import annotations

import pathlib

import pytest

from flowwarden import Label, LabelSet
from flowwarden.policy import Decision, parse_policy

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_EU_AI_ACT_DIR = (
    pathlib.Path(__file__).parent.parent / "flowwarden" / "policies" / "eu_ai_act"
)


def _load(filename: str):
    """Parse a policy from the EU AI Act policy directory."""
    return parse_policy((_EU_AI_ACT_DIR / filename).read_text())


def _fired(decisions) -> bool:
    """Return True iff at least one FORBID decision was produced."""
    return any(d is Decision.FORBID for _, d in decisions)


# ---------------------------------------------------------------------------
# § 1  High-Risk System Logging  (Title III, Art. 14)
# ---------------------------------------------------------------------------


class TestHighRiskSystemLogging:
    """flowwarden/policies/eu_ai_act/EU_AI_ACT_high_risk.fw"""

    @pytest.fixture(scope="class")
    def pol(self):
        return _load("EU_AI_ACT_high_risk.fw")

    def test_biometric_id_to_external_sink_fires(self, pol):
        labels = LabelSet([Label("biometric_id")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="external")
        assert _fired(decisions), "biometric_id → external sink should be forbidden"

    def test_biometric_id_to_automated_decision_fires(self, pol):
        labels = LabelSet([Label("biometric_id")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="automated_decision")
        assert _fired(decisions), "biometric_id → automated_decision should be forbidden"

    def test_biometric_id_to_public_publish_fires(self, pol):
        labels = LabelSet([Label("biometric_id")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="public_publish")
        assert _fired(decisions), "biometric_id → public_publish should be forbidden"

    def test_emotion_inference_to_employment_decision_fires(self, pol):
        labels = LabelSet([Label("emotion_inference")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="employment_decision")
        assert _fired(decisions), "emotion_inference → employment_decision should be forbidden"

    def test_emotion_inference_to_education_decision_fires(self, pol):
        labels = LabelSet([Label("emotion_inference")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="education_decision")
        assert _fired(decisions), "emotion_inference → education_decision should be forbidden"

    def test_social_score_to_law_enforcement_fires(self, pol):
        labels = LabelSet([Label("social_score")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="law_enforcement_action")
        assert _fired(decisions), "social_score → law_enforcement_action should be forbidden"

    def test_social_score_to_public_service_eligibility_fires(self, pol):
        labels = LabelSet([Label("social_score")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="public_service_eligibility")
        assert _fired(decisions), "social_score → public_service_eligibility should be forbidden"

    def test_rt_remote_biometric_to_law_enforcement_fires(self, pol):
        labels = LabelSet([Label("rt_remote_biometric")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="law_enforcement_action")
        assert _fired(decisions), "rt_remote_biometric → law_enforcement_action should be forbidden"

    def test_benign_label_allowed(self, pol):
        labels = LabelSet([Label("public")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="external")
        assert not _fired(decisions), "public data should not be blocked"


# ---------------------------------------------------------------------------
# § 2  Prohibited Manipulation  (Art. 5(1)(a)–(b))
# ---------------------------------------------------------------------------


class TestProhibitedManipulation:
    """flowwarden/policies/eu_ai_act/prohibited_manipulation.fw"""

    @pytest.fixture(scope="class")
    def pol(self):
        return _load("prohibited_manipulation.fw")

    def test_subliminal_technique_to_user_response_fires(self, pol):
        labels = LabelSet([Label("subliminal_technique")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="user_response")
        assert _fired(decisions), "subliminal_technique → user_response should be forbidden"

    def test_subliminal_technique_to_chat_response_send_fires(self, pol):
        labels = LabelSet([Label("subliminal_technique")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="chat_response_send")
        assert _fired(decisions), "subliminal_technique → chat_response_send should be forbidden"

    def test_subliminal_technique_to_public_publish_fires(self, pol):
        labels = LabelSet([Label("subliminal_technique")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="public_publish")
        assert _fired(decisions), "subliminal_technique → public_publish should be forbidden"

    def test_subliminal_technique_to_external_sink_fires(self, pol):
        labels = LabelSet([Label("subliminal_technique")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="external")
        assert _fired(decisions), "subliminal_technique → external should be forbidden"

    def test_dark_pattern_to_user_response_fires(self, pol):
        labels = LabelSet([Label("dark_pattern")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="user_response")
        assert _fired(decisions), "dark_pattern → user_response should be forbidden"

    def test_dark_pattern_to_chat_response_send_fires(self, pol):
        labels = LabelSet([Label("dark_pattern")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="chat_response_send")
        assert _fired(decisions), "dark_pattern → chat_response_send should be forbidden"

    def test_dark_pattern_to_public_publish_fires(self, pol):
        labels = LabelSet([Label("dark_pattern")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="public_publish")
        assert _fired(decisions), "dark_pattern → public_publish should be forbidden"

    def test_vulnerability_exploit_to_automated_decision_fires(self, pol):
        labels = LabelSet([Label("vulnerability_exploit")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="automated_decision")
        assert _fired(decisions), "vulnerability_exploit → automated_decision should be forbidden"

    def test_vulnerability_exploit_to_targeted_ad_fires(self, pol):
        labels = LabelSet([Label("vulnerability_exploit")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="targeted_ad")
        assert _fired(decisions), "vulnerability_exploit → targeted_ad should be forbidden"

    def test_vulnerability_exploit_to_external_sink_fires(self, pol):
        labels = LabelSet([Label("vulnerability_exploit")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="external")
        assert _fired(decisions), "vulnerability_exploit → external should be forbidden"

    def test_emotion_manipulation_to_chat_response_send_fires(self, pol):
        labels = LabelSet([Label("emotion_manipulation")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="chat_response_send")
        assert _fired(decisions), "emotion_manipulation → chat_response_send should be forbidden"

    def test_emotion_manipulation_to_targeted_ad_fires(self, pol):
        labels = LabelSet([Label("emotion_manipulation")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="targeted_ad")
        assert _fired(decisions), "emotion_manipulation → targeted_ad should be forbidden"

    def test_benign_label_allowed(self, pol):
        labels = LabelSet([Label("informational")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="user_response")
        assert not _fired(decisions), "informational content should not be blocked"

    def test_no_false_positive_on_public_label(self, pol):
        labels = LabelSet([Label("public")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="chat_response_send")
        assert not _fired(decisions), "public label should not trigger manipulation rules"


# ---------------------------------------------------------------------------
# § 3  Transparency Obligation  (Art. 50, GPAI labelling)
# ---------------------------------------------------------------------------


class TestTransparencyObligation:
    """flowwarden/policies/eu_ai_act/EU_AI_ACT_transparency.fw"""

    @pytest.fixture(scope="class")
    def pol(self):
        return _load("EU_AI_ACT_transparency.fw")

    def test_ai_generated_to_public_publish_fires(self, pol):
        labels = LabelSet([Label("ai_generated")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="public_publish")
        assert _fired(decisions), "ai_generated → public_publish should be forbidden"

    def test_synthetic_media_to_public_publish_fires(self, pol):
        labels = LabelSet([Label("synthetic_media")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="public_publish")
        assert _fired(decisions), "synthetic_media → public_publish should be forbidden"

    def test_deepfake_to_public_publish_fires(self, pol):
        labels = LabelSet([Label("deepfake")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="public_publish")
        assert _fired(decisions), "deepfake → public_publish should be forbidden"

    def test_deepfake_to_external_sink_fires(self, pol):
        labels = LabelSet([Label("deepfake")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="external")
        assert _fired(decisions), "deepfake → external sink should be forbidden"

    def test_undisclosed_ai_to_user_response_fires(self, pol):
        labels = LabelSet([Label("undisclosed_ai")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="user_response")
        assert _fired(decisions), "undisclosed_ai → user_response should be forbidden"

    def test_undisclosed_ai_to_chat_response_send_fires(self, pol):
        labels = LabelSet([Label("undisclosed_ai")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="chat_response_send")
        assert _fired(decisions), "undisclosed_ai → chat_response_send should be forbidden"

    def test_benign_human_content_allowed(self, pol):
        labels = LabelSet([Label("human_authored")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="public_publish")
        assert not _fired(decisions), "human-authored content should not be blocked"

    def test_disclosed_ai_to_social_post_benign(self, pol):
        labels = LabelSet([Label("disclosed_ai")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="social_post")
        assert not _fired(decisions), "properly disclosed AI content should not be blocked"
