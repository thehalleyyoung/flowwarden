"""Tests for the GDPR policy ruleset.

Asserts that each of the five required GDPR-specific rules fires on
the expected provenance/label graph and is silent on benign graphs.

Rules covered (step 145 of 100_STEPS.md):
  1. data-minimisation   (data_minimisation.fw)
  2. purpose-limitation  (purpose_limitation.fw)
  3. storage-limitation  (storage_limitation.fw)
  4. right-to-erasure    (GDPR_article17_erasure.fw)
  5. cross-border-transfer (cross_border_transfer.fw)
"""

from __future__ import annotations

import pathlib

import pytest

from flowwarden import Label, LabelSet
from flowwarden.policy import Decision, parse_policy

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_GDPR_DIR = pathlib.Path(__file__).parent.parent / "flowwarden" / "policies" / "gdpr"


def _load(filename: str):
    """Parse a policy from the GDPR policy directory."""
    return parse_policy((_GDPR_DIR / filename).read_text())


def _fired(decisions):
    """Return True iff at least one FORBID decision was produced."""
    return any(d is Decision.FORBID for _, d in decisions)


# ---------------------------------------------------------------------------
# § 1  Data Minimisation  (Article 5(1)(c))
# ---------------------------------------------------------------------------


class TestDataMinimisation:
    """flowwarden/policies/gdpr/data_minimisation.fw"""

    @pytest.fixture(scope="class")
    def pol(self):
        return _load("data_minimisation.fw")

    def test_excess_data_to_profile_build_fires(self, pol):
        labels = LabelSet([Label("excess_data")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="profile_build")
        assert _fired(decisions), "excess_data → profile_build should be forbidden"

    def test_excess_data_to_ad_targeting_fires(self, pol):
        labels = LabelSet([Label("excess_data")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="ad_targeting")
        assert _fired(decisions), "excess_data → ad_targeting should be forbidden"

    def test_excess_data_to_external_sink_fires(self, pol):
        labels = LabelSet([Label("excess_data")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="external")
        assert _fired(decisions), "excess_data → external sink should be forbidden"

    def test_excess_data_to_llm_fires(self, pol):
        labels = LabelSet([Label("excess_data")])
        decisions = pol.evaluate_flow(labels, kind="llm_call", name="gpt-4")
        assert _fired(decisions), "excess_data → llm_call should be forbidden"

    def test_minimal_data_to_profile_build_allowed(self, pol):
        labels = LabelSet([Label("minimal_data")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="profile_build")
        assert not _fired(decisions), "minimal_data should not be blocked"


# ---------------------------------------------------------------------------
# § 2  Purpose Limitation  (Article 5(1)(b))
# ---------------------------------------------------------------------------


class TestPurposeLimitation:
    """flowwarden/policies/gdpr/purpose_limitation.fw"""

    @pytest.fixture(scope="class")
    def pol(self):
        return _load("purpose_limitation.fw")

    def test_secondary_use_to_profile_build_fires(self, pol):
        labels = LabelSet([Label("secondary_use")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="profile_build")
        assert _fired(decisions)

    def test_secondary_use_to_ad_targeting_fires(self, pol):
        labels = LabelSet([Label("secondary_use")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="ad_targeting")
        assert _fired(decisions)

    def test_secondary_use_to_external_fires(self, pol):
        labels = LabelSet([Label("secondary_use")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="external")
        assert _fired(decisions)

    def test_secondary_use_to_llm_fires(self, pol):
        labels = LabelSet([Label("secondary_use")])
        decisions = pol.evaluate_flow(labels, kind="llm_call", name="gpt-4o")
        assert _fired(decisions)

    def test_primary_use_data_allowed(self, pol):
        labels = LabelSet([Label("primary_use")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="ad_targeting")
        assert not _fired(decisions), "primary_use data should not be blocked"


# ---------------------------------------------------------------------------
# § 3  Storage Limitation  (Article 5(1)(e))
# ---------------------------------------------------------------------------


class TestStorageLimitation:
    """flowwarden/policies/gdpr/storage_limitation.fw"""

    @pytest.fixture(scope="class")
    def pol(self):
        return _load("storage_limitation.fw")

    def test_retention_expired_to_database_write_fires(self, pol):
        labels = LabelSet([Label("retention_expired")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="database_write")
        assert _fired(decisions)

    def test_retention_expired_to_backup_snapshot_fires(self, pol):
        labels = LabelSet([Label("retention_expired")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="backup_snapshot")
        assert _fired(decisions)

    def test_retention_expired_to_persistent_store_fires(self, pol):
        labels = LabelSet([Label("retention_expired")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="persistent_store")
        assert _fired(decisions)

    def test_retention_expired_to_llm_fires(self, pol):
        labels = LabelSet([Label("retention_expired")])
        decisions = pol.evaluate_flow(labels, kind="llm_call", name="claude-3")
        assert _fired(decisions)

    def test_active_data_to_database_write_allowed(self, pol):
        labels = LabelSet([Label("active_record")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="database_write")
        assert not _fired(decisions), "non-expired data should not be blocked"


# ---------------------------------------------------------------------------
# § 4  Right to Erasure  (Article 17)
# ---------------------------------------------------------------------------


class TestRightToErasure:
    """flowwarden/policies/gdpr/GDPR_article17_erasure.fw"""

    @pytest.fixture(scope="class")
    def pol(self):
        return _load("GDPR_article17_erasure.fw")

    def test_erasure_requested_to_database_write_fires(self, pol):
        labels = LabelSet([Label("subject_erasure_requested")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="database_write")
        assert _fired(decisions)

    def test_erasure_requested_to_vector_index_write_fires(self, pol):
        labels = LabelSet([Label("subject_erasure_requested")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="vector_index_write")
        assert _fired(decisions)

    def test_erasure_requested_to_external_sink_fires(self, pol):
        labels = LabelSet([Label("subject_erasure_requested")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="external")
        assert _fired(decisions)

    def test_erasure_requested_to_llm_fires(self, pol):
        labels = LabelSet([Label("subject_erasure_requested")])
        decisions = pol.evaluate_flow(labels, kind="llm_call", name="gpt-4-turbo")
        assert _fired(decisions)

    def test_non_erasure_data_allowed(self, pol):
        labels = LabelSet([Label("pii")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="database_write")
        assert not _fired(decisions), "pii without erasure request should not be blocked by erasure rule"


# ---------------------------------------------------------------------------
# § 5  Cross-border Transfer  (Chapter V)
# ---------------------------------------------------------------------------


class TestCrossBorderTransfer:
    """flowwarden/policies/gdpr/cross_border_transfer.fw"""

    @pytest.fixture(scope="class")
    def pol(self):
        return _load("cross_border_transfer.fw")

    def test_third_country_transfer_to_http_post_fires(self, pol):
        labels = LabelSet([Label("third_country_transfer")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="http_post")
        assert _fired(decisions)

    def test_third_country_transfer_to_external_sink_fires(self, pol):
        labels = LabelSet([Label("third_country_transfer")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="external")
        assert _fired(decisions)

    def test_no_adequacy_decision_to_external_fires(self, pol):
        labels = LabelSet([Label("no_adequacy_decision")])
        decisions = pol.evaluate_flow(labels, kind="sink", name="external")
        assert _fired(decisions)

    def test_no_adequacy_decision_to_third_party_share_fires(self, pol):
        labels = LabelSet([Label("no_adequacy_decision")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="third_party_share")
        assert _fired(decisions)

    def test_intra_eu_data_allowed(self, pol):
        labels = LabelSet([Label("intra_eu_transfer")])
        decisions = pol.evaluate_flow(labels, kind="tool", name="http_post")
        assert not _fired(decisions), "intra-EU transfer should not be blocked"
