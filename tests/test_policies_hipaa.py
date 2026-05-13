"""Tests for the HIPAA policy ruleset.

Asserts that each of the four required HIPAA-specific rules fires on
the expected provenance/label graph and is silent on benign graphs.

Rules covered (step 146 of 100_STEPS.md):
  1. phi-disclosure      (phi_disclosure.fw)
  2. minimum-necessary   (HIPAA_minimum_necessary.fw)
  3. audit-controls      (audit_controls.fw)
  4. transmission-security (HIPAA_technical_safeguards.fw)
"""

from __future__ import annotations

import pathlib

import pytest

from flowwarden import Label, LabelSet
from flowwarden.policy import Decision, parse_policy

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_HIPAA_DIR = (
    pathlib.Path(__file__).parent.parent / "flowwarden" / "policies" / "hipaa"
)


def _load(filename: str):
    """Parse a policy from the HIPAA policy directory."""
    return parse_policy((_HIPAA_DIR / filename).read_text())


def _fired(decisions) -> bool:
    """Return True iff at least one FORBID decision was produced."""
    return any(d is Decision.FORBID for _, d in decisions)


# ---------------------------------------------------------------------------
# § 1  PHI Disclosure  (§164.502)
# ---------------------------------------------------------------------------


class TestPhiDisclosure:
    """flowwarden/policies/hipaa/phi_disclosure.fw"""

    @pytest.fixture(scope="class")
    def pol(self):
        return _load("phi_disclosure.fw")

    def test_phi_disclosure_to_external_sink_fires(self, pol):
        labels = LabelSet([Label("phi_disclosure")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="external")
        assert _fired(decisions), "phi_disclosure → external sink should be forbidden"

    def test_phi_disclosure_to_send_email_fires(self, pol):
        labels = LabelSet([Label("phi_disclosure")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="send_email")
        assert _fired(decisions), "phi_disclosure → send_email should be forbidden"

    def test_phi_disclosure_to_http_post_fires(self, pol):
        labels = LabelSet([Label("phi_disclosure")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="http_post")
        assert _fired(decisions), "phi_disclosure → http_post should be forbidden"

    def test_phi_disclosure_to_third_party_share_fires(self, pol):
        labels = LabelSet([Label("phi_disclosure")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="third_party_share")
        assert _fired(decisions), "phi_disclosure → third_party_share should be forbidden"

    def test_phi_disclosure_to_llm_fires(self, pol):
        labels = LabelSet([Label("phi_disclosure")])
        decisions = pol.evaluate_flow(labels, kind="llm_call", name="gpt-4")
        assert _fired(decisions), "phi_disclosure → llm_call should be forbidden"

    def test_reidentification_risk_to_external_fires(self, pol):
        labels = LabelSet([Label("reidentification_risk")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="external")
        assert _fired(decisions), "reidentification_risk → external should be forbidden"

    def test_safe_label_allowed(self, pol):
        labels = LabelSet([Label("deidentified")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="external")
        assert not _fired(decisions), "deidentified data should not be blocked"


# ---------------------------------------------------------------------------
# § 2  Minimum Necessary  (§164.502(b))
# ---------------------------------------------------------------------------


class TestMinimumNecessary:
    """flowwarden/policies/hipaa/HIPAA_minimum_necessary.fw"""

    @pytest.fixture(scope="class")
    def pol(self):
        return _load("HIPAA_minimum_necessary.fw")

    def test_phi_bulk_to_retrieval_corpus_fires(self, pol):
        labels = LabelSet([Label("phi_bulk")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="retrieval_corpus_append")
        assert _fired(decisions), "phi_bulk → retrieval_corpus_append should be forbidden"

    def test_phi_bulk_to_vector_index_write_fires(self, pol):
        labels = LabelSet([Label("phi_bulk")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="vector_index_write")
        assert _fired(decisions), "phi_bulk → vector_index_write should be forbidden"

    def test_phi_bulk_to_llm_fires(self, pol):
        labels = LabelSet([Label("phi_bulk")])
        decisions = pol.evaluate_flow(labels, kind="llm_call", name="claude-3")
        assert _fired(decisions), "phi_bulk → llm_call should be forbidden"

    def test_phi_bulk_to_external_sink_fires(self, pol):
        labels = LabelSet([Label("phi_bulk")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="external")
        assert _fired(decisions), "phi_bulk → external sink should be forbidden"

    def test_deid_data_to_retrieval_allowed(self, pol):
        labels = LabelSet([Label("phi_deid")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="retrieval_corpus_append")
        assert not _fired(decisions), "deidentified data should not be blocked"


# ---------------------------------------------------------------------------
# § 3  Audit Controls  (§164.312(b))
# ---------------------------------------------------------------------------


class TestAuditControls:
    """flowwarden/policies/hipaa/audit_controls.fw"""

    @pytest.fixture(scope="class")
    def pol(self):
        return _load("audit_controls.fw")

    def test_phi_unaudited_to_database_write_fires(self, pol):
        labels = LabelSet([Label("phi_unaudited")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="database_write")
        assert _fired(decisions), "phi_unaudited → database_write should be forbidden"

    def test_phi_unaudited_to_vector_index_write_fires(self, pol):
        labels = LabelSet([Label("phi_unaudited")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="vector_index_write")
        assert _fired(decisions), "phi_unaudited → vector_index_write should be forbidden"

    def test_phi_unaudited_to_external_sink_fires(self, pol):
        labels = LabelSet([Label("phi_unaudited")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="external")
        assert _fired(decisions), "phi_unaudited → external sink should be forbidden"

    def test_audit_log_to_log_delete_fires(self, pol):
        labels = LabelSet([Label("audit_log")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="log_delete")
        assert _fired(decisions), "audit_log → log_delete should be forbidden"

    def test_audit_log_to_log_truncate_fires(self, pol):
        labels = LabelSet([Label("audit_log")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="log_truncate")
        assert _fired(decisions), "audit_log → log_truncate should be forbidden"

    def test_audit_log_to_database_delete_fires(self, pol):
        labels = LabelSet([Label("audit_log")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="database_delete")
        assert _fired(decisions), "audit_log → database_delete should be forbidden"

    def test_audit_log_to_llm_fires(self, pol):
        labels = LabelSet([Label("audit_log")])
        decisions = pol.evaluate_flow(labels, kind="llm_call", name="gpt-4")
        assert _fired(decisions), "audit_log → llm_call should be forbidden"

    def test_non_audit_data_to_database_write_allowed(self, pol):
        labels = LabelSet([Label("phi_audited")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="database_write")
        assert not _fired(decisions), "audited phi should not be blocked"


# ---------------------------------------------------------------------------
# § 4  Transmission Security  (§164.312(e)(1))
# ---------------------------------------------------------------------------


class TestTransmissionSecurity:
    """flowwarden/policies/hipaa/HIPAA_technical_safeguards.fw"""

    @pytest.fixture(scope="class")
    def pol(self):
        return _load("HIPAA_technical_safeguards.fw")

    def test_phi_to_send_email_fires(self, pol):
        labels = LabelSet([Label("phi")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="send_email")
        assert _fired(decisions), "phi → send_email should be forbidden"

    def test_phi_to_http_post_fires(self, pol):
        labels = LabelSet([Label("phi")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="http_post")
        assert _fired(decisions), "phi → http_post should be forbidden"

    def test_phi_to_external_sink_fires(self, pol):
        labels = LabelSet([Label("phi")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="external")
        assert _fired(decisions), "phi → external sink should be forbidden"

    def test_phi_to_user_response_fires(self, pol):
        labels = LabelSet([Label("phi")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="user_response")
        assert _fired(decisions), "phi → user_response should be forbidden"

    def test_phi_to_llm_fires(self, pol):
        labels = LabelSet([Label("phi")])
        decisions = pol.evaluate_flow(labels, kind="llm_call", name="gpt-4-turbo")
        assert _fired(decisions), "phi → llm_call should be forbidden"

    def test_mrn_to_external_fires(self, pol):
        labels = LabelSet([Label("mrn")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="external")
        assert _fired(decisions), "mrn → external should be forbidden"

    def test_ssn_to_external_fires(self, pol):
        labels = LabelSet([Label("ssn")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="external")
        assert _fired(decisions), "ssn → external should be forbidden"

    def test_non_phi_label_allowed(self, pol):
        labels = LabelSet([Label("public")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="send_email")
        assert not _fired(decisions), "public data should not be blocked"
