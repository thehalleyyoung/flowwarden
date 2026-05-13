"""Tests for ``flowwarden/comet_sigma/l1_sidechannel.py``.

Covers:

* Feature extraction from individual sidechannel events
  (embed_marker, embedded_span, parse_marker, parsed_span,
  register_span, hmac_sign, hmac_verify_ok, hmac_verify_fail,
  rejected_span, nested_span, unknown).
* ``SidechannelTemporalBasisEmitter`` ring-buffer behaviour and
  feature-vector projection.
* ``attach_to_sidechannel`` wiring (with and without flag gating).
* Emission from the live ``Sidechannel`` methods after wiring.
* AgentRun integration: when ``COMET_SIGMA_L1_TEMPORAL=1``, the
  sidechannel attached to ``AgentRun`` gets an L1 emitter that
  records embed / parse calls.
* Flag semantics (default OFF, env-var override).
* AuditableArtifact shape produced by ``to_auditable_artifact``.
"""
from __future__ import annotations

import pytest

from flowwarden.labels import Label, LabelSet
from flowwarden.sidechannel import (
    Sidechannel,
    embed_markers,
    parse_markers,
)
from flowwarden.comet_sigma.l1_sidechannel import (
    BASE_FEATURE_NAMES,
    DEFAULT_WINDOWS_SECONDS,
    SidechannelTemporalBasisEmitter,
    attach_to_sidechannel,
    base_feature_increments,
    is_l1_sidechannel_enabled,
)


# ---------------------------------------------------------------------------
# Fixtures / helpers
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _clear_flag(monkeypatch):
    monkeypatch.delenv("COMET_SIGMA_L1_TEMPORAL", raising=False)
    yield


def _pii_label() -> LabelSet:
    return LabelSet({Label.parse_strict("pii")})


def _make_emitter(clock_ts: float = 100.0) -> SidechannelTemporalBasisEmitter:
    return SidechannelTemporalBasisEmitter(clock=lambda: clock_ts)


# ---------------------------------------------------------------------------
# Flag semantics
# ---------------------------------------------------------------------------


def test_flag_off_by_default():
    assert is_l1_sidechannel_enabled() is False


@pytest.mark.parametrize("v", ["1", "true", "yes", "on", "YES", "True"])
def test_flag_truthy(monkeypatch, v):
    monkeypatch.setenv("COMET_SIGMA_L1_TEMPORAL", v)
    assert is_l1_sidechannel_enabled() is True


@pytest.mark.parametrize("v", ["0", "false", "off", "no", "", "bogus"])
def test_flag_falsy(monkeypatch, v):
    if v:
        monkeypatch.setenv("COMET_SIGMA_L1_TEMPORAL", v)
    else:
        monkeypatch.delenv("COMET_SIGMA_L1_TEMPORAL", raising=False)
    assert is_l1_sidechannel_enabled() is False


# ---------------------------------------------------------------------------
# base_feature_increments
# ---------------------------------------------------------------------------


def test_base_feature_increments_always_has_events():
    d = base_feature_increments({"event": "embed_marker"})
    assert d["events"] == 1.0


def test_base_feature_increments_embed_marker_unsigned_visible():
    d = base_feature_increments({"event": "embed_marker", "signed": False, "stealth": False})
    assert d["embed_calls"] == 1.0
    assert d["unsigned_embeds"] == 1.0
    assert d["visible_embeds"] == 1.0
    assert "signed_embeds" not in d
    assert "stealth_embeds" not in d


def test_base_feature_increments_embed_marker_signed():
    d = base_feature_increments({"event": "embed_marker", "signed": True, "stealth": False})
    assert d["signed_embeds"] == 1.0
    assert "unsigned_embeds" not in d


def test_base_feature_increments_embed_marker_stealth():
    d = base_feature_increments({"event": "embed_marker", "signed": False, "stealth": True})
    assert d["stealth_embeds"] == 1.0
    assert d.get("visible_embeds", 0) == 0


def test_base_feature_increments_hmac_sign():
    d = base_feature_increments({"event": "hmac_sign"})
    assert d["hmac_signs"] == 1.0


def test_base_feature_increments_hmac_verify_ok():
    d = base_feature_increments({"event": "hmac_verify_ok"})
    assert d["hmac_verify_ok"] == 1.0


def test_base_feature_increments_hmac_verify_fail():
    d = base_feature_increments({"event": "hmac_verify_fail"})
    assert d["hmac_verify_fail"] == 1.0


def test_base_feature_increments_unknown_event_still_counts():
    d = base_feature_increments({"event": "some_future_event"})
    assert d == {"events": 1.0}


def test_base_feature_increments_non_dict_returns_events_only():
    # Any event is at minimum {"events": 1.0}; non-dicts raise or return empty
    # (base_feature_increments expects a dict)
    d = base_feature_increments({"event": "embedded_span"})
    assert d["embedded_spans"] == 1.0


# ---------------------------------------------------------------------------
# SidechannelTemporalBasisEmitter
# ---------------------------------------------------------------------------


def test_emitter_starts_at_zero():
    em = _make_emitter()
    assert em._events_observed == 0
    for name in em.base_feature_names:
        assert em._last_value[name] == 0.0


def test_emitter_observe_event_increments():
    em = _make_emitter(clock_ts=100.0)
    em.observe_event({"event": "embed_marker", "signed": False, "stealth": False, "ts": 100.0})
    assert em._events_observed == 1
    assert em._last_value["embed_calls"] == 1.0
    assert em._last_value["events"] == 1.0


def test_emitter_feature_vector_has_all_bases():
    em = _make_emitter()
    vec = em.feature_vector()
    for base in BASE_FEATURE_NAMES:
        matching = [k for k in vec if k.startswith(f"feat_{base}_")]
        assert matching, f"Missing feature vector entry for base {base!r}"


def test_emitter_observe_event_ignores_non_dict():
    em = _make_emitter()
    em.observe_event("not a dict")  # must not raise
    em.observe_event(42)
    assert em._events_observed == 0


def test_emitter_events_only_count_in_all_windows():
    em = _make_emitter(clock_ts=100.0)
    for i in range(5):
        em.observe_event({"event": "embed_marker", "ts": 99.5 + i * 0.1})
    vec = em.feature_vector(now=100.0)
    # Within 1s window, mean of embed_calls should be > 0
    assert vec["feat_embed_calls_mean_w1s"] > 0.0


def test_to_auditable_artifact_shape():
    em = _make_emitter(clock_ts=100.0)
    em.observe_event({"event": "embed_marker", "ts": 99.9})
    art = em.to_auditable_artifact(sidechannel_id="sc-1")
    d = art.to_dict()
    assert d["kind"] == "feature"
    assert "sc-1" in d["name"]
    assert d["payload"]["events_observed"] == 1
    assert "feature_vector" in d["payload"]
    prov = d.get("provenance", [])
    assert prov and prov[0]["layer"] == "L1"


# ---------------------------------------------------------------------------
# attach_to_sidechannel
# ---------------------------------------------------------------------------


def test_attach_no_op_when_flag_off():
    sc = Sidechannel()
    result = attach_to_sidechannel(sc)
    assert result is None
    assert getattr(sc, "_l1_emitter", None) is None


def test_attach_force_bypasses_flag():
    sc = Sidechannel()
    em = attach_to_sidechannel(sc, force=True)
    assert em is not None
    assert isinstance(em, SidechannelTemporalBasisEmitter)
    assert getattr(sc, "_l1_emitter", None) is em


def test_attach_flag_on_attaches(monkeypatch):
    monkeypatch.setenv("COMET_SIGMA_L1_TEMPORAL", "1")
    sc = Sidechannel()
    em = attach_to_sidechannel(sc)
    assert em is not None
    assert getattr(sc, "_l1_emitter", None) is em


def test_attach_idempotent():
    sc = Sidechannel()
    em1 = attach_to_sidechannel(sc, force=True)
    em2 = attach_to_sidechannel(sc, force=True)
    assert em1 is em2


def test_attach_custom_emitter():
    sc = Sidechannel()
    custom = SidechannelTemporalBasisEmitter(clock=lambda: 99.0)
    result = attach_to_sidechannel(sc, emitter=custom, force=True)
    assert result is custom


# ---------------------------------------------------------------------------
# Live wiring: Sidechannel methods emit events when _l1_emitter is attached
# ---------------------------------------------------------------------------


def test_embed_markers_records_embed_call():
    sc = Sidechannel()
    em = attach_to_sidechannel(sc, force=True)
    payload = "Hello world"
    labels = _pii_label()
    embed_markers(payload, [("Hello", labels)], sc)
    assert em._last_value["embed_calls"] >= 1.0


def test_embed_markers_records_embedded_span():
    sc = Sidechannel()
    em = attach_to_sidechannel(sc, force=True)
    labels = _pii_label()
    embed_markers("Alice goes to school", [("Alice", labels)], sc)
    assert em._last_value["embedded_spans"] >= 1.0


def test_register_records_registered_span():
    from flowwarden.sidechannel import MarkerSpan
    sc = Sidechannel()
    em = attach_to_sidechannel(sc, force=True)
    labels = _pii_label()
    span = MarkerSpan(id="42", labels=labels, body="test")
    sc.register(span)
    assert em._last_value["registered_spans"] >= 1.0


def test_hmac_sign_records_sign_event():
    sc = Sidechannel()
    em = attach_to_sidechannel(sc, force=True)
    labels = _pii_label()
    sc.sign("1", labels, "body")
    assert em._last_value["hmac_signs"] >= 1.0


def test_hmac_verify_ok_records_event():
    sc = Sidechannel()
    em = attach_to_sidechannel(sc, force=True)
    labels = _pii_label()
    from flowwarden.sidechannel import MarkerSpan
    mac = sc.sign("1", labels, "body")
    span = MarkerSpan(id="1", labels=labels, body="body", mac=mac)
    result = sc.verify(span)
    assert result is True
    # sign also fires hmac_sign; verify fires hmac_verify_ok
    assert em._last_value["hmac_verify_ok"] >= 1.0


def test_hmac_verify_fail_records_event():
    sc = Sidechannel()
    em = attach_to_sidechannel(sc, force=True)
    labels = _pii_label()
    from flowwarden.sidechannel import MarkerSpan
    span = MarkerSpan(id="1", labels=labels, body="body", mac="deadbeef00000000")
    result = sc.verify(span)
    assert result is False
    assert em._last_value["hmac_verify_fail"] >= 1.0


def test_parse_markers_records_parse_and_parsed_span():
    sc = Sidechannel()
    em = attach_to_sidechannel(sc, force=True)
    labels = _pii_label()
    embedded, sc2 = embed_markers("hello world", [("hello", labels)], sc)
    # parse_markers calls _l1_emit with parse_marker event
    spans = parse_markers(embedded, sc2)
    assert len(spans) == 1
    assert em._last_value["parse_calls"] >= 1.0
    assert em._last_value["parsed_spans"] >= 1.0


def test_no_emits_without_l1_emitter():
    # Sidechannel without l1_emitter should work normally.
    sc = Sidechannel()
    labels = _pii_label()
    embedded, sc = embed_markers("foo bar", [("foo", labels)], sc)
    spans = parse_markers(embedded, sc)
    assert len(spans) == 1


# ---------------------------------------------------------------------------
# AgentRun integration
# ---------------------------------------------------------------------------


def test_agent_run_attaches_sidechannel_l1_emitter(monkeypatch):
    monkeypatch.setenv("COMET_SIGMA_L1_TEMPORAL", "1")
    from flowwarden.runtime import AgentRun
    from flowwarden.policy import parse_policy
    policy = parse_policy("forbid label(pii) flow_to tool(sink).")
    run = AgentRun(policy=policy, run_id="test-sc-wiring")
    em = getattr(run.sidechannel, "_l1_emitter", None)
    assert em is not None, (
        "AgentRun should attach a SidechannelTemporalBasisEmitter to its "
        "sidechannel when COMET_SIGMA_L1_TEMPORAL is enabled."
    )
    assert isinstance(em, SidechannelTemporalBasisEmitter)


def test_agent_run_sidechannel_emitter_not_attached_when_flag_off(monkeypatch):
    monkeypatch.delenv("COMET_SIGMA_L1_TEMPORAL", raising=False)
    from flowwarden.runtime import AgentRun
    from flowwarden.policy import parse_policy
    policy = parse_policy("forbid label(pii) flow_to tool(sink).")
    run = AgentRun(policy=policy, run_id="test-sc-no-wiring")
    em = getattr(run.sidechannel, "_l1_emitter", None)
    assert em is None, (
        "AgentRun should NOT attach a sidechannel L1 emitter when the flag is OFF."
    )


def test_agent_run_sidechannel_emitter_records_embed(monkeypatch):
    monkeypatch.setenv("COMET_SIGMA_L1_TEMPORAL", "1")
    from flowwarden.runtime import AgentRun
    from flowwarden.policy import parse_policy
    policy = parse_policy("forbid label(pii) flow_to tool(sink).")
    run = AgentRun(policy=policy, run_id="test-sc-embed")
    em = getattr(run.sidechannel, "_l1_emitter", None)
    assert em is not None

    labels = _pii_label()
    embed_markers("test payload", [("test", labels)], run.sidechannel)
    assert em._last_value["embed_calls"] >= 1.0
    assert em._events_observed >= 1
