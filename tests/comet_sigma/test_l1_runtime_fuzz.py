"""Fuzz tests for step #10 of ``COMET_SIGMA_1000.md``.

    Fuzz the L1 emitter for flowwarden/runtime/__init__.py runtime
    middleware against malformed inputs.

The L1 ``temporal_basis`` emitter
(:class:`flowwarden.comet_sigma.l1_runtime.RuntimeTemporalBasisEmitter`)
sits on the runtime hot-path: every event a ``RunLog`` appends is fed
into ``observe_event``. To preserve the runtime's
*graceful-degradation* contract (see
``flowwarden/runtime/__init__.py``), the emitter MUST be robust against
arbitrary, possibly-adversarial event payloads — a corrupt or malicious
``RunLog`` event must never escape the emitter as an unhandled
exception, NaN/Inf feature value, mutated internal state, or schema
drift in the ``AuditableArtifact`` it produces.

This module fuzzes the emitter along three axes:

1. **Schema-respecting fuzz** — Hypothesis-generated dicts that look
   like ``RunLog`` events but with arbitrary keys, nested structures
   and pathological numeric values (NaN / Inf / huge / tiny / negative
   timestamps). The emitter must:

   - never raise from ``observe_event``;
   - leave ``feature_vector`` finite (no NaN / Inf) and non-negative
     for cumulative bases;
   - keep the per-base ``_last_value`` map monotone non-decreasing
     across the entire fuzz batch;
   - produce a serializable ``AuditableArtifact`` whose ``src_sha256``
     remains stable across malformed batches (the schema doesn't
     drift).

2. **Type-confused fuzz** — events whose ``event`` / ``decision``
   fields are integers, lists, dicts or ``None`` instead of strings,
   and whose ``ts`` is a string, list, ``None``, or non-finite float.
   The emitter must coerce gracefully and never propagate the bad
   value into the feature vector.

3. **Targeted bad-payload regression cases** — explicit, named inputs
   covering the categories an attacker might craft (case-mutated
   decisions, duplicate keys via ``__dict__``-style override, very
   large/small ``ts``, byte-string events, …). These are the
   non-Hypothesis sentinel cases callers can grep for when triaging
   regressions.

Together these guard step #10's contract: the L1 substrate stays a
*safe* feature emitter even when fed garbage by buggy or hostile
callers upstream.
"""
from __future__ import annotations

import math

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

from flowwarden.comet_sigma.l1_runtime import (
    BASE_FEATURE_NAMES,
    DEFAULT_WINDOWS_SECONDS,
    RuntimeTemporalBasisEmitter,
    base_feature_increments,
)


# ---------------------------------------------------------------------------
# Hypothesis strategies — deliberately *malformed*
# ---------------------------------------------------------------------------

# Anything that isn't a dict-with-event-key is technically out of
# contract, but the emitter still has to cope without raising. We mix
# legal, partly-legal and obviously-bad payloads here.

_SCALAR = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-(10**12), max_value=10**12),
    st.floats(allow_nan=True, allow_infinity=True),
    st.text(max_size=12),
    st.binary(max_size=8),
)


def _ts_strategy() -> st.SearchStrategy:
    """Timestamps: legal floats + every nasty alternative we can think of."""
    return st.one_of(
        st.floats(allow_nan=False, allow_infinity=False,
                  min_value=-1e6, max_value=1e9),
        st.floats(allow_nan=True, allow_infinity=True),  # NaN/Inf/-Inf
        st.integers(min_value=-(10**12), max_value=10**12),
        st.none(),
        st.text(max_size=8),
        st.lists(st.integers(), max_size=3),
        st.dictionaries(st.text(max_size=3), st.integers(), max_size=2),
    )


def _event_name_strategy() -> st.SearchStrategy:
    """``event`` field: legal names mixed with arbitrary garbage."""
    return st.one_of(
        st.sampled_from([
            "tool_call", "llm_call", "decision", "violation",
            "redaction", "agent_event",
            # Case-mutated / whitespaced — currently *not* matched, but
            # must not crash the emitter:
            "TOOL_CALL", "Tool_Call ", "  decision",
            "", "unknown_event",
        ]),
        _SCALAR,
        st.lists(st.text(max_size=4), max_size=3),
    )


def _decision_strategy() -> st.SearchStrategy:
    return st.one_of(
        st.sampled_from([
            "ALLOW", "FORBID", "REDACT", "REQUIRE_FAIL",
            "allow", "Forbid", "REDACT  ", "OTHER", "",
        ]),
        _SCALAR,
        st.lists(st.text(max_size=3), max_size=2),
    )


def _malformed_event_strategy() -> st.SearchStrategy:
    """Hypothesis strategy for arbitrarily-shaped, possibly-malformed events.

    Always returns a *dict* (the contract assumed by the emitter); the
    keys/values inside are unrestricted so the emitter is forced to
    handle everything from missing fields to deeply-nested payloads.
    """
    base = st.fixed_dictionaries(
        {},
        optional={
            "event": _event_name_strategy(),
            "decision": _decision_strategy(),
            "ts": _ts_strategy(),
            "tool": _SCALAR,
            "model": _SCALAR,
            "extra": st.dictionaries(st.text(max_size=3), _SCALAR, max_size=3),
            "nested": st.lists(_SCALAR, max_size=4),
            # Purposeful key collision attempts — emitter should ignore.
            "events": _SCALAR,
            "feature_vector": _SCALAR,
        },
    )
    # Occasionally append totally unrelated keys to provoke schema-drift bugs.
    extra_keys = st.dictionaries(
        st.text(min_size=1, max_size=6).filter(lambda s: s not in {"event", "ts", "decision"}),
        _SCALAR, max_size=4,
    )
    return st.builds(lambda a, b: {**b, **a}, base, extra_keys)


def _malformed_event_list(max_size: int = 30) -> st.SearchStrategy:
    return st.lists(_malformed_event_strategy(), max_size=max_size)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _fresh_emitter(now: float = 12345.0) -> RuntimeTemporalBasisEmitter:
    return RuntimeTemporalBasisEmitter(clock=lambda: now)


def _assert_finite_vector(fv: dict[str, float]) -> None:
    bad = [(k, v) for k, v in fv.items()
           if not isinstance(v, float) or not math.isfinite(v)]
    assert not bad, f"non-finite feature values produced by malformed inputs: {bad[:5]}"


def _assert_cumulative_nonneg(emitter: RuntimeTemporalBasisEmitter) -> None:
    for name, val in emitter._last_value.items():
        assert val >= 0.0, (
            f"cumulative base {name!r} went negative: {val!r}"
        )


# ---------------------------------------------------------------------------
# Property: observe_event never raises on arbitrary dict input
# ---------------------------------------------------------------------------

@settings(max_examples=200, deadline=None,
          suppress_health_check=[HealthCheck.too_slow,
                                 HealthCheck.filter_too_much])
@given(events=_malformed_event_list(max_size=40))
def test_observe_event_never_raises_on_malformed_dicts(events):
    em = _fresh_emitter()
    for ev in events:
        # Must not raise — the runtime treats observe_event as
        # best-effort and we contract that here.
        em.observe_event(ev)


# ---------------------------------------------------------------------------
# Property: feature_vector stays finite after any malformed batch
# ---------------------------------------------------------------------------

@settings(max_examples=120, deadline=None,
          suppress_health_check=[HealthCheck.too_slow,
                                 HealthCheck.filter_too_much])
@given(events=_malformed_event_list(max_size=30))
def test_feature_vector_finite_after_malformed_batch(events):
    em = _fresh_emitter()
    for ev in events:
        em.observe_event(ev)
    fv = em.feature_vector(now=99999.0)
    _assert_finite_vector(fv)
    _assert_cumulative_nonneg(em)


# ---------------------------------------------------------------------------
# Property: cumulative _last_value is monotone non-decreasing under fuzz
# ---------------------------------------------------------------------------

@settings(max_examples=80, deadline=None,
          suppress_health_check=[HealthCheck.too_slow,
                                 HealthCheck.filter_too_much])
@given(events=_malformed_event_list(max_size=40))
def test_last_value_monotone_under_fuzz(events):
    em = _fresh_emitter()
    prev = dict(em._last_value)
    for ev in events:
        em.observe_event(ev)
        for base in BASE_FEATURE_NAMES:
            assert em._last_value[base] >= prev[base], (
                f"{base} _last_value decreased under fuzz: "
                f"{prev[base]} -> {em._last_value[base]} for ev={ev!r}"
            )
        prev = dict(em._last_value)


# ---------------------------------------------------------------------------
# Property: AuditableArtifact stays serialisable and schema-stable under fuzz
# ---------------------------------------------------------------------------

@settings(max_examples=40, deadline=None,
          suppress_health_check=[HealthCheck.too_slow,
                                 HealthCheck.filter_too_much])
@given(events=_malformed_event_list(max_size=20))
def test_auditable_artifact_schema_stable_under_fuzz(events):
    """The emitter's src_sha256 must be a function of (base_features,
    windows_seconds) only — *not* of the event payloads. So a fuzzed
    batch must produce an artifact whose hash matches a clean
    artifact's hash.
    """
    clean = _fresh_emitter().to_auditable_artifact(run_id="clean")
    em = _fresh_emitter()
    for ev in events:
        em.observe_event(ev)
    fuzzed = em.to_auditable_artifact(run_id="fuzzed")
    assert fuzzed.src_sha256 == clean.src_sha256, (
        "AuditableArtifact src_sha256 drifted under malformed event input — "
        "the schema must be payload-independent."
    )
    # Must round-trip through to_dict() without raising.
    d = fuzzed.to_dict()
    assert isinstance(d, dict)
    assert d["src_sha256"] == fuzzed.src_sha256
    # And every feature in the payload must be a finite float.
    fv = d["payload"]["feature_vector"]
    _assert_finite_vector(fv)


# ---------------------------------------------------------------------------
# Property: base_feature_increments(ev) only ever maps to BASE_FEATURE_NAMES
# and only ever yields +1.0 (never negative, never NaN/Inf).
# ---------------------------------------------------------------------------

@settings(max_examples=200, deadline=None,
          suppress_health_check=[HealthCheck.too_slow,
                                 HealthCheck.filter_too_much])
@given(event=_malformed_event_strategy())
def test_base_feature_increments_safe_keys_and_values(event):
    deltas = base_feature_increments(event)
    assert isinstance(deltas, dict)
    # Every emitted delta must target a known base feature; no schema
    # drift from arbitrary user-supplied event names.
    for k, v in deltas.items():
        assert k in BASE_FEATURE_NAMES, (
            f"base_feature_increments emitted unknown base feature {k!r}"
        )
        assert isinstance(v, float) and math.isfinite(v) and v >= 0.0, (
            f"base_feature_increments emitted bad value {v!r} for key {k!r}"
        )
    # The "events" base should *always* be present — the runtime
    # observed an event, so the counter must tick.
    assert deltas.get("events") == 1.0


# ---------------------------------------------------------------------------
# Targeted regression cases — explicit malformed payloads we want to
# pin in CI even if Hypothesis happens to skip them.
# ---------------------------------------------------------------------------

_REGRESSION_BAD_EVENTS: tuple[dict, ...] = (
    # Empty / None-ish:
    {},
    {"event": None},
    {"event": ""},
    # Wrong type for "event":
    {"event": 42, "ts": 1.0},
    {"event": ["tool_call"], "ts": 1.0},
    {"event": {"nested": "tool_call"}, "ts": 1.0},
    {"event": b"tool_call", "ts": 1.0},  # bytes not str
    # Wrong type for "ts":
    {"event": "tool_call", "ts": "later"},
    {"event": "tool_call", "ts": None},
    {"event": "tool_call", "ts": [1, 2, 3]},
    {"event": "tool_call", "ts": float("nan")},
    {"event": "tool_call", "ts": float("inf")},
    {"event": "tool_call", "ts": -float("inf")},
    {"event": "tool_call", "ts": -1e15},
    {"event": "tool_call", "ts": 1e15},
    # Decision with wrong / weird casing / type:
    {"event": "decision", "decision": "allow", "ts": 1.0},  # lowercase: must still ALLOW
    {"event": "decision", "decision": "Forbid ", "ts": 1.0},
    {"event": "decision", "decision": 7, "ts": 1.0},
    {"event": "decision", "decision": None, "ts": 1.0},
    {"event": "decision", "decision": ["FORBID"], "ts": 1.0},
    {"event": "decision", "ts": 1.0},  # missing decision field
    # Schema-collision attack — payload tries to inject reserved keys:
    {"event": "tool_call", "ts": 1.0, "events": 999, "feature_vector": "x"},
    # Huge sentinel string:
    {"event": "tool_call" * 1000, "ts": 1.0},
)


@pytest.mark.parametrize("event", _REGRESSION_BAD_EVENTS)
def test_targeted_bad_event_does_not_break_emitter(event):
    em = _fresh_emitter()
    # Must not raise.
    em.observe_event(event)
    fv = em.feature_vector(now=99999.0)
    _assert_finite_vector(fv)
    _assert_cumulative_nonneg(em)
    # Recognised lowercase decisions are coerced via .upper(), so
    # "allow" and "Forbid " (after strip) hit the right counter. We
    # encode that as a separate, narrower regression below — here we
    # only assert the emitter survived.


def test_lowercase_decision_is_recognised_after_upper_coercion():
    """Decisions are matched case-insensitively (the emitter applies
    ``str(...).upper()``). A lowercase ``decision`` event must still
    bump ``allow_decisions`` so downstream policy analytics aren't
    blind to legitimate runtime traffic."""
    em = _fresh_emitter()
    em.observe_event({"event": "decision", "decision": "allow", "ts": 1.0})
    em.observe_event({"event": "decision", "decision": "FORBID", "ts": 1.0})
    em.observe_event({"event": "decision", "decision": "redact", "ts": 1.0})
    em.observe_event({"event": "decision", "decision": "REQUIRE_FAIL", "ts": 1.0})
    assert em._last_value["allow_decisions"] == 1.0
    assert em._last_value["forbid_decisions"] == 1.0
    assert em._last_value["redact_decisions"] == 1.0
    assert em._last_value["require_fail"] == 1.0
    assert em._last_value["decisions"] == 4.0


def test_bad_ts_falls_back_to_clock_or_skips_cleanly():
    """``ts`` that can't be coerced to float must not crash the
    emitter. Either the emitter falls back to its injected clock or
    skips the timestamp; in both cases later projections must remain
    finite and the cumulative counter must still tick."""
    now = 555.0
    em = RuntimeTemporalBasisEmitter(clock=lambda: now)
    em.observe_event({"event": "tool_call", "ts": "not-a-number"})
    em.observe_event({"event": "tool_call", "ts": None})
    em.observe_event({"event": "tool_call", "ts": float("nan")})
    em.observe_event({"event": "tool_call", "ts": float("inf")})
    fv = em.feature_vector(now=now + 1.0)
    _assert_finite_vector(fv)
    # The cumulative tool_calls counter must have ticked at least
    # once across the four bad events — the emitter mustn't silently
    # drop *all* events just because their ts is malformed.
    assert em._last_value["tool_calls"] >= 1.0


def test_emitter_is_isolated_across_malformed_batches():
    """Two emitters fed independently must not leak state via shared
    classvars or cached side effects when handed garbage."""
    em_a = _fresh_emitter()
    em_b = _fresh_emitter()
    for _ in range(50):
        em_a.observe_event({"event": "violation", "ts": float("nan")})
    for ev in _REGRESSION_BAD_EVENTS:
        em_b.observe_event(dict(ev))
    # _last_value snapshots must be independent.
    assert em_a._last_value is not em_b._last_value
    # And both must remain finite & non-negative.
    _assert_cumulative_nonneg(em_a)
    _assert_cumulative_nonneg(em_b)
    _assert_finite_vector(em_a.feature_vector(now=10.0))
    _assert_finite_vector(em_b.feature_vector(now=10.0))


def test_runtime_graceful_degradation_when_emitter_observes_garbage():
    """End-to-end: simulate the runtime hot-path passing garbage events
    into the emitter — analogous to a buggy upstream RunLog. The
    emitter must keep producing a valid AuditableArtifact whose
    serialised payload is JSON-friendly (no NaN/Inf leaks)."""
    import json

    em = _fresh_emitter()
    for ev in _REGRESSION_BAD_EVENTS:
        em.observe_event(dict(ev))
    art = em.to_auditable_artifact(run_id="runtime-fuzz-soak")
    d = art.to_dict()
    # Must be JSON-serialisable (json forbids NaN/Inf when
    # ``allow_nan=False``).
    blob = json.dumps(d, allow_nan=False, sort_keys=True, default=str)
    assert "NaN" not in blob and "Infinity" not in blob
