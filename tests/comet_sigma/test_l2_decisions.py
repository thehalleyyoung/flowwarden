"""Unit tests for :mod:`flowwarden.comet_sigma.l2_decisions` (step #179).

Covers:
- ``is_l2_decisions_enabled()`` flag mechanics
- ``_slugify()`` rule-name normalization
- ``_RuleRing`` per-rule ring buffer: record / fire_rate / not_fire_rate / drift
- ``DecisionBasisEmitter``: observe_decision, observe_policy_result, feature_vector,
  summary, rule_names, total_observations
- ``register_l2_decisions_subcommand`` CLI wiring
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from io import StringIO
from unittest.mock import patch

import pytest

from flowwarden.comet_sigma.l2_decisions import (
    DEFAULT_WINDOWS_SECONDS,
    DecisionBasisEmitter,
    _RuleRing,
    _slugify,
    is_l2_decisions_enabled,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _env(**kw):
    """Context manager: set env vars for the duration of a test."""
    return patch.dict(os.environ, {k: str(v) for k, v in kw.items()}, clear=False)


# ---------------------------------------------------------------------------
# is_l2_decisions_enabled
# ---------------------------------------------------------------------------

class TestIsL2DecisionsEnabled:
    def test_off_by_default(self):
        with _env(COMET_SIGMA_L2_DECISIONS=""):
            assert is_l2_decisions_enabled() is False

    def test_enabled_by_env_1(self):
        with _env(COMET_SIGMA_L2_DECISIONS="1"):
            assert is_l2_decisions_enabled() is True

    def test_enabled_by_env_true(self):
        with _env(COMET_SIGMA_L2_DECISIONS="true"):
            assert is_l2_decisions_enabled() is True

    def test_enabled_by_env_yes(self):
        with _env(COMET_SIGMA_L2_DECISIONS="yes"):
            assert is_l2_decisions_enabled() is True

    def test_enabled_by_env_on(self):
        with _env(COMET_SIGMA_L2_DECISIONS="on"):
            assert is_l2_decisions_enabled() is True

    def test_disabled_by_zero(self):
        with _env(COMET_SIGMA_L2_DECISIONS="0"):
            assert is_l2_decisions_enabled() is False

    def test_disabled_by_false(self):
        with _env(COMET_SIGMA_L2_DECISIONS="false"):
            assert is_l2_decisions_enabled() is False


# ---------------------------------------------------------------------------
# _slugify
# ---------------------------------------------------------------------------

class TestSlugify:
    def test_simple_name(self):
        assert _slugify("allow_pii_redaction") == "allow_pii_redaction"

    def test_spaces_become_underscores(self):
        assert _slugify("allow pii") == "allow_pii"

    def test_hyphens_become_underscores(self):
        assert _slugify("my-rule") == "my_rule"

    def test_dots_become_underscores(self):
        assert _slugify("rule.v1") == "rule_v1"

    def test_truncation(self):
        long_name = "a" * 100
        result = _slugify(long_name, max_len=48)
        assert len(result) == 48

    def test_alphanumeric_preserved(self):
        assert _slugify("rule42") == "rule42"


# ---------------------------------------------------------------------------
# _RuleRing
# ---------------------------------------------------------------------------

class TestRuleRing:
    def test_initial_empty(self):
        ring = _RuleRing(rule_name="r1")
        now = time.monotonic()
        assert ring.fire_rate(now, 60) == 0.0
        assert ring.not_fire_rate(now, 60) == 0.0

    def test_all_fired(self):
        ring = _RuleRing(rule_name="r1")
        now = time.monotonic()
        for _ in range(5):
            ring.record(fired=True, ts=now - 0.1)
        assert ring.fire_rate(now, 10) == pytest.approx(1.0)
        assert ring.not_fire_rate(now, 10) == pytest.approx(0.0)

    def test_none_fired(self):
        ring = _RuleRing(rule_name="r1")
        now = time.monotonic()
        for _ in range(5):
            ring.record(fired=False, ts=now - 0.1)
        assert ring.fire_rate(now, 10) == pytest.approx(0.0)
        assert ring.not_fire_rate(now, 10) == pytest.approx(1.0)

    def test_mixed_fire_rate(self):
        ring = _RuleRing(rule_name="r1")
        now = time.monotonic()
        for _ in range(3):
            ring.record(fired=True, ts=now - 0.1)
        for _ in range(7):
            ring.record(fired=False, ts=now - 0.1)
        rate = ring.fire_rate(now, 10)
        assert rate == pytest.approx(0.3, abs=1e-9)

    def test_window_excludes_old_samples(self):
        ring = _RuleRing(rule_name="r1")
        now = time.monotonic()
        ring.record(fired=True, ts=now - 200)  # outside 60s window
        ring.record(fired=False, ts=now - 1)   # inside 60s window
        rate = ring.fire_rate(now, 60)
        assert rate == pytest.approx(0.0)  # only the not-fired is in window

    def test_drift_zero_with_single_sample(self):
        ring = _RuleRing(rule_name="r1")
        now = time.monotonic()
        ring.record(fired=True, ts=now - 1)
        assert ring.drift(now, 60) == pytest.approx(0.0)

    def test_drift_positive_trend(self):
        ring = _RuleRing(rule_name="r1")
        now = time.monotonic()
        # Increasing fired values (0, 0, 1, 1, 1)
        for v, offset in [(False, 50), (False, 40), (True, 30), (True, 20), (True, 10)]:
            ring.record(fired=v, ts=now - offset)
        drift = ring.drift(now, 60)
        assert drift > 0  # slope should be positive

    def test_features_keys(self):
        ring = _RuleRing(rule_name="my-rule")
        now = time.monotonic()
        ring.record(fired=True, ts=now - 1)
        feats = ring.features(now, DEFAULT_WINDOWS_SECONDS)
        slug = _slugify("my-rule")
        for w in DEFAULT_WINDOWS_SECONDS:
            assert f"feat_rule_{slug}_fire_rate_w{w}s" in feats
            assert f"feat_rule_{slug}_not_fire_rate_w{w}s" in feats
            assert f"feat_rule_{slug}_drift_w{w}s" in feats

    def test_features_values_are_floats(self):
        ring = _RuleRing(rule_name="r1")
        now = time.monotonic()
        ring.record(fired=True, ts=now - 1)
        for v in ring.features(now).values():
            assert isinstance(v, float)


# ---------------------------------------------------------------------------
# DecisionBasisEmitter
# ---------------------------------------------------------------------------

class TestDecisionBasisEmitter:
    def test_empty_emitter(self):
        e = DecisionBasisEmitter()
        assert e.rule_names() == []
        assert e.total_observations() == 0
        assert e.feature_vector() == {}

    def test_observe_single_rule(self):
        e = DecisionBasisEmitter()
        e.observe_decision("rule_a", fired=True)
        assert "rule_a" in e.rule_names()
        assert e.total_observations() == 1

    def test_feature_vector_nonempty(self):
        e = DecisionBasisEmitter()
        e.observe_decision("allow_pii", fired=True)
        fv = e.feature_vector()
        assert len(fv) > 0
        assert all(isinstance(v, float) for v in fv.values())

    def test_feature_vector_keys_contain_rule_slug(self):
        e = DecisionBasisEmitter()
        e.observe_decision("my-rule", fired=False)
        fv = e.feature_vector()
        slug = _slugify("my-rule")
        assert any(slug in k for k in fv)

    def test_multiple_rules(self):
        e = DecisionBasisEmitter()
        for name in ("rule_a", "rule_b", "rule_c"):
            e.observe_decision(name, fired=True)
        assert sorted(e.rule_names()) == ["rule_a", "rule_b", "rule_c"]
        assert e.total_observations() == 3

    def test_summary_structure(self):
        e = DecisionBasisEmitter()
        e.observe_decision("rule_x", fired=True)
        rows = e.summary()
        assert len(rows) == 1
        row = rows[0]
        assert row["rule"] == "rule_x"
        assert row["observations"] == 1
        assert "fire_rate_w1s" in row
        assert "drift_w1s" in row

    def test_observe_policy_result_with_rule_outcomes(self):
        class FakeResult:
            rule_outcomes = {"allow_pii": True, "block_exfil": False}

        e = DecisionBasisEmitter()
        e.observe_policy_result(FakeResult())
        assert "allow_pii" in e.rule_names()
        assert "block_exfil" in e.rule_names()

    def test_observe_policy_result_with_violations(self):
        class FakeViolation:
            rule_name = "violating_rule"

        class FakeResult:
            rule_outcomes = None
            violations = [FakeViolation()]
            all_rules = []

        e = DecisionBasisEmitter()
        e.observe_policy_result(FakeResult())
        assert "violating_rule" in e.rule_names()

    def test_observe_policy_result_with_all_rules_marks_not_fired(self):
        class FakeRule:
            def __init__(self, name): self.name = name

        class FakeResult:
            rule_outcomes = None
            violations = []
            all_rules = [FakeRule("allowed_rule")]

        e = DecisionBasisEmitter()
        e.observe_policy_result(FakeResult())
        assert "allowed_rule" in e.rule_names()

    def test_fire_rate_one_hundred_percent(self):
        e = DecisionBasisEmitter()
        now = time.monotonic()
        for _ in range(10):
            e._rules.setdefault("r", _RuleRing(rule_name="r"))
            e._rules["r"].record(fired=True, ts=now - 0.5)
        fv = e.feature_vector(now=now)
        slug = _slugify("r")
        assert fv[f"feat_rule_{slug}_fire_rate_w1s"] == pytest.approx(1.0)

    def test_to_auditable_artifact_returns_something_or_none(self):
        e = DecisionBasisEmitter()
        e.observe_decision("r", fired=True)
        result = e.to_auditable_artifact()
        # Either a valid artifact or None (when comet_sigma not installed).
        assert result is None or hasattr(result, "source") or hasattr(result, "payload")

    def test_summary_empty(self):
        e = DecisionBasisEmitter()
        assert e.summary() == []

    def test_custom_windows(self):
        e = DecisionBasisEmitter(windows=(5, 30))
        e.observe_decision("r", fired=True)
        fv = e.feature_vector()
        slug = _slugify("r")
        assert f"feat_rule_{slug}_fire_rate_w5s" in fv
        assert f"feat_rule_{slug}_fire_rate_w30s" in fv
        assert f"feat_rule_{slug}_fire_rate_w1s" not in fv


# ---------------------------------------------------------------------------
# CLI subcommand
# ---------------------------------------------------------------------------

class TestCliL2Decisions:
    def _build_parser(self) -> argparse.ArgumentParser:
        from flowwarden.comet_sigma.cli_l1_runtime import register_comet_sigma_subcommands
        p = argparse.ArgumentParser()
        sub = p.add_subparsers(dest="cmd", required=True)
        register_comet_sigma_subcommands(sub)
        return p

    def test_help_exits_zero(self, capsys):
        p = self._build_parser()
        with pytest.raises(SystemExit) as exc:
            p.parse_args(["comet-sigma", "l2", "decisions", "--help"])
        assert exc.value.code == 0

    def test_flag_off_exits_zero_with_notice(self, capsys):
        from flowwarden.comet_sigma.cli_l2_decisions import cmd_l2_decisions
        args = argparse.Namespace(
            runlog=None, stdin=False, format="table", ignore_flag=False
        )
        with _env(COMET_SIGMA_L2_DECISIONS="0"):
            rc = cmd_l2_decisions(args)
        assert rc == 0
        captured = capsys.readouterr()
        assert "COMET_SIGMA_L2_DECISIONS" in captured.err

    def test_ignore_flag_prints_empty(self, capsys):
        from flowwarden.comet_sigma.cli_l2_decisions import cmd_l2_decisions
        args = argparse.Namespace(
            runlog=None, stdin=True, format="table", ignore_flag=True
        )
        with _env(COMET_SIGMA_L2_DECISIONS="0"):
            with patch("sys.stdin", StringIO("")):
                rc = cmd_l2_decisions(args)
        assert rc == 0
        captured = capsys.readouterr()
        assert "no rule" in captured.out.lower() or captured.out == ""

    def test_json_output_from_stdin(self, capsys):
        from flowwarden.comet_sigma.cli_l2_decisions import cmd_l2_decisions
        event = json.dumps({"rule_outcomes": {"rule_a": True, "rule_b": False}})
        args = argparse.Namespace(
            runlog=None, stdin=True, format="json", ignore_flag=True
        )
        with _env(COMET_SIGMA_L2_DECISIONS="1"):
            with patch("sys.stdin", StringIO(event + "\n")):
                rc = cmd_l2_decisions(args)
        assert rc == 0
        captured = capsys.readouterr()
        data = json.loads(captured.out)
        assert data["event_count"] == 1
        assert "rules" in data
        rule_names = [r["rule"] for r in data["rules"]]
        assert "rule_a" in rule_names
        assert "rule_b" in rule_names

    def test_table_output_from_stdin(self, capsys):
        from flowwarden.comet_sigma.cli_l2_decisions import cmd_l2_decisions
        event = json.dumps({"rule_outcomes": {"test_rule": True}})
        args = argparse.Namespace(
            runlog=None, stdin=True, format="table", ignore_flag=True
        )
        with _env(COMET_SIGMA_L2_DECISIONS="1"):
            with patch("sys.stdin", StringIO(event + "\n")):
                rc = cmd_l2_decisions(args)
        assert rc == 0
        captured = capsys.readouterr()
        assert "test_rule" in captured.out

    def test_missing_runlog_file(self, capsys):
        from flowwarden.comet_sigma.cli_l2_decisions import cmd_l2_decisions
        args = argparse.Namespace(
            runlog="/nonexistent/path.jsonl",
            stdin=False, format="table", ignore_flag=True,
        )
        with _env(COMET_SIGMA_L2_DECISIONS="1"):
            rc = cmd_l2_decisions(args)
        assert rc == 1
        assert "ERROR" in capsys.readouterr().err
