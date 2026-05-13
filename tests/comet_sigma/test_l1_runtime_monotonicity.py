"""Property tests for step #5 of ``COMET_SIGMA_1000.md``.

    Property-test temporal-basis monotonicity for
    flowwarden/runtime/__init__.py runtime middleware-derived features.

The :class:`flowwarden.comet_sigma.l1_runtime.RuntimeTemporalBasisEmitter`
maintains, per base feature, a *cumulative* counter (see
``base_feature_increments`` — every relevant base feature is incremented
by ``1.0`` when its trigger fires, never decremented). That gives us a
strong contract over the temporal-basis projection that we can check
property-style with Hypothesis:

* the per-base ``_last_value`` is monotonically non-decreasing in the
  number of observed events;
* within any sliding window the in-window samples are non-decreasing
  vs. observation order, hence:

  - ``range`` ≥ 0 and equals ``last - first``;
  - ``last_minus_first`` ≥ 0 and equals ``range``;
  - ``slope`` ≥ 0;
  - ``min`` (i.e. the first sample) ≤ ``mean`` ≤ ``max`` (i.e. the last
    sample);
  - the latest cumulative value (``_last_value``) is monotone in the
    sequence of feature-vector snapshots taken at increasing ``now``;

* widening the window monotonically grows ``range``,
  ``last_minus_first``, ``std`` and shrinks (≤) ``mean`` for these
  cumulative bases (because older samples are smaller).

These properties pin the *meaning* of the temporal-basis projection
even when the runtime emits arbitrary mixes of legal events. They
guard against regressions where, e.g., a future refactor accidentally
introduces a decrement, sample reordering, or window cutoff bug that
silently breaks the L2..L6 stages that consume the projection.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Sequence

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

from flowwarden.comet_sigma.l1_runtime import (
    BASE_FEATURE_NAMES,
    DEFAULT_WINDOWS_SECONDS,
    RuntimeTemporalBasisEmitter,
    base_feature_increments,
)
from flowwarden.comet_sigma.l1_runtime_projection import (
    AGGREGATE_NAMES,
    STANDARD_WINDOWS,
    TemporalProjection,
)


# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

# Each strategy returns a single legal RunLog-shaped event dict. The
# ``ts`` is intentionally drawn from a wide non-negative range so the
# emitter has to handle both "all in window" and "many out of window"
# regimes. We use a stable list of decision values so FORBID/ALLOW etc.
# all get exercised.

_DECISIONS = ("ALLOW", "FORBID", "REDACT", "REQUIRE_FAIL", "OTHER")


def _event_strategy() -> st.SearchStrategy[dict]:
    base = st.sampled_from([
        "tool_call", "llm_call", "decision", "violation",
        "redaction", "agent_event", "noop",
    ])
    return st.builds(
        lambda name, dec, ts: (
            {"event": name, "ts": float(ts)}
            if name != "decision"
            else {"event": "decision", "decision": dec, "ts": float(ts)}
        ),
        base,
        st.sampled_from(_DECISIONS),
        st.floats(min_value=0.0, max_value=1000.0,
                  allow_nan=False, allow_infinity=False),
    )


# Sort timestamps so observation order is monotone in time — that
# matches how the real RunLog appends events.
def _sorted_event_list_strategy(min_size: int = 0, max_size: int = 60):
    return st.lists(_event_strategy(), min_size=min_size, max_size=max_size).map(
        lambda evs: sorted(evs, key=lambda e: e["ts"])
    )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_emitter(now: float = 1e6) -> RuntimeTemporalBasisEmitter:
    """Emitter with a fixed clock — tests pin ``now`` explicitly."""
    return RuntimeTemporalBasisEmitter(clock=lambda: now)


def _all_zero(xs: Sequence[float]) -> bool:
    return all(x == 0.0 for x in xs)


# ---------------------------------------------------------------------------
# Property 1 — _last_value is monotone non-decreasing in observation count
# ---------------------------------------------------------------------------

@settings(max_examples=80, deadline=None,
          suppress_health_check=[HealthCheck.too_slow])
@given(events=_sorted_event_list_strategy(min_size=1, max_size=60))
def test_last_value_is_monotone_under_event_observation(events):
    em = _make_emitter()
    snapshots: list[dict[str, float]] = [dict(em._last_value)]
    for ev in events:
        em.observe_event(ev)
        snapshots.append(dict(em._last_value))
    for prev, curr in zip(snapshots, snapshots[1:]):
        for base in BASE_FEATURE_NAMES:
            assert curr[base] >= prev[base], (
                f"_last_value for {base!r} decreased: {prev[base]} -> {curr[base]}"
            )


# ---------------------------------------------------------------------------
# Property 2 — within any window, in-window samples are non-decreasing
# in observation order; hence range ≥ 0, slope ≥ 0, etc.
# ---------------------------------------------------------------------------

@settings(max_examples=80, deadline=None,
          suppress_health_check=[HealthCheck.too_slow])
@given(events=_sorted_event_list_strategy(min_size=1, max_size=60))
def test_window_samples_are_nondecreasing_and_aggregates_consistent(events):
    now = max(e["ts"] for e in events) + 1.0
    em = _make_emitter(now=now)
    for ev in events:
        em.observe_event(ev)

    for base in BASE_FEATURE_NAMES:
        for w in DEFAULT_WINDOWS_SECONDS:
            xs = em._window(base, w, now=now)
            # ts-monotone observations mean values are also monotone.
            for a, b in zip(xs, xs[1:]):
                assert b >= a, (
                    f"in-window samples for {base}/w{w}s decreased: {a} > {b}"
                )
            if xs:
                assert max(xs) - min(xs) >= 0.0
                # The last in-window sample equals the per-base max ≤ _last_value.
                assert xs[-1] <= em._last_value[base]


@settings(max_examples=80, deadline=None,
          suppress_health_check=[HealthCheck.too_slow])
@given(events=_sorted_event_list_strategy(min_size=1, max_size=60))
def test_aggregate_signs_for_monotone_values(events):
    """range, last_minus_first and last_minus_mean_prev are ≥ 0; slope ≥ 0
    when in-window values are monotone non-decreasing.
    """
    now = max(e["ts"] for e in events) + 1.0
    em = _make_emitter(now=now)
    for ev in events:
        em.observe_event(ev)
    fv = em.feature_vector(now=now)

    for base in BASE_FEATURE_NAMES:
        for w in DEFAULT_WINDOWS_SECONDS:
            w_int = int(w) if float(w).is_integer() else w
            assert fv[f"feat_{base}_range_w{w_int}s"] >= 0.0
            assert fv[f"feat_{base}_last_minus_first_w{w_int}s"] >= 0.0
            assert fv[f"feat_{base}_last_minus_mean_prev_w{w_int}s"] >= 0.0
            assert fv[f"feat_{base}_std_w{w_int}s"] >= 0.0
            assert fv[f"feat_{base}_slope_w{w_int}s"] >= 0.0
            # mean ≥ 0 for non-negative cumulative samples.
            assert fv[f"feat_{base}_mean_w{w_int}s"] >= 0.0


# ---------------------------------------------------------------------------
# Property 3 — feature_vector snapshots are monotone in the latest
# cumulative value (mean over an ever-growing window includes ever-larger
# samples last). We check the ``mean`` aggregate over the widest window
# is monotone non-decreasing as more events arrive at ``now``.
# ---------------------------------------------------------------------------

@settings(max_examples=60, deadline=None,
          suppress_health_check=[HealthCheck.too_slow])
@given(events=_sorted_event_list_strategy(min_size=2, max_size=30))
def test_widest_window_mean_is_monotone_in_arrival_order(events):
    # Use a ``now`` past the last event — so every observed sample stays
    # within the widest window (10m by default). For a non-decreasing
    # sample stream the mean is monotone non-decreasing.
    now = max(e["ts"] for e in events) + 0.5
    em = _make_emitter(now=now)
    widest = max(DEFAULT_WINDOWS_SECONDS)
    w_int = int(widest) if float(widest).is_integer() else widest

    seen_means: dict[str, float] = {b: 0.0 for b in BASE_FEATURE_NAMES}
    for ev in events:
        em.observe_event(ev)
        fv = em.feature_vector(now=now)
        for base in BASE_FEATURE_NAMES:
            cur = fv[f"feat_{base}_mean_w{w_int}s"]
            assert cur + 1e-9 >= seen_means[base], (
                f"mean for {base} regressed in widest window: "
                f"{seen_means[base]} -> {cur}"
            )
            seen_means[base] = cur


# ---------------------------------------------------------------------------
# Property 4 — wider windows dominate narrower ones for the cumulative
# bases (range, last_minus_first grow; mean shrinks).
# ---------------------------------------------------------------------------

@settings(max_examples=60, deadline=None,
          suppress_health_check=[HealthCheck.too_slow])
@given(events=_sorted_event_list_strategy(min_size=2, max_size=40))
def test_window_width_dominance(events):
    now = max(e["ts"] for e in events) + 0.5
    em = _make_emitter(now=now)
    for ev in events:
        em.observe_event(ev)

    widths_sorted = sorted(DEFAULT_WINDOWS_SECONDS)
    for base in BASE_FEATURE_NAMES:
        prev_range = -1.0
        prev_lmf = -1.0
        prev_mean: float | None = None
        for w in widths_sorted:
            xs = em._window(base, w, now=now)
            if not xs:
                continue
            r = max(xs) - min(xs)
            lmf = xs[-1] - xs[0]
            mean = sum(xs) / len(xs)
            # range/last_minus_first never decrease when widening the window.
            assert r + 1e-9 >= prev_range, (
                f"range for {base} shrank when widening window: "
                f"{prev_range} -> {r}"
            )
            assert lmf + 1e-9 >= prev_lmf
            # mean over wider window includes older (smaller) cumulative
            # samples → mean is non-increasing as window widens (when both
            # windows are non-empty).
            if prev_mean is not None:
                assert mean <= prev_mean + 1e-9, (
                    f"mean for {base} grew when widening window: "
                    f"{prev_mean} -> {mean}"
                )
            prev_range, prev_lmf, prev_mean = r, lmf, mean


# ---------------------------------------------------------------------------
# Property 5 — base_feature_increments is *idempotent in shape*: running
# the deltas through observe_event reproduces _last_value as the running
# sum.
# ---------------------------------------------------------------------------

@settings(max_examples=80, deadline=None,
          suppress_health_check=[HealthCheck.too_slow])
@given(events=_sorted_event_list_strategy(min_size=0, max_size=80))
def test_last_value_equals_running_sum_of_increments(events):
    em = _make_emitter()
    for ev in events:
        em.observe_event(ev)
    expected: dict[str, float] = {n: 0.0 for n in BASE_FEATURE_NAMES}
    for ev in events:
        for k, v in base_feature_increments(ev).items():
            if k in expected:
                expected[k] += v
    assert em._last_value == expected


# ---------------------------------------------------------------------------
# Property 6 — TemporalProjection inherits the same width-dominance and
# sign properties as the underlying emitter.
# ---------------------------------------------------------------------------

@settings(max_examples=40, deadline=None,
          suppress_health_check=[HealthCheck.too_slow])
@given(events=_sorted_event_list_strategy(min_size=1, max_size=40))
def test_projection_signs_and_width_dominance(events):
    now = max(e["ts"] for e in events) + 0.5
    em = _make_emitter(now=now)
    for ev in events:
        em.observe_event(ev)
    proj = TemporalProjection.from_emitter(em, run_id="prop-test", now=now)

    # Sign properties for every (base, window) cell.
    for wp in proj.projections:
        for base, ags in wp.aggregates.items():
            assert ags["range"] >= 0.0
            assert ags["last_minus_first"] >= 0.0
            assert ags["last_minus_mean_prev"] >= 0.0
            assert ags["std"] >= 0.0
            assert ags["slope"] >= 0.0
            assert ags["mean"] >= 0.0

    # Width dominance per base across the standard 1s/10s/1m/10m grid.
    ordered = sorted(STANDARD_WINDOWS, key=lambda w: w.seconds)
    for base in proj.base_features:
        prev_range = -1.0
        prev_lmf = -1.0
        prev_mean: float | None = None
        for w in ordered:
            ags = proj.for_window(w.label).aggregates[base]
            # range / last_minus_first are monotone non-decreasing with
            # window width unconditionally (a wider window can only add
            # samples, and added samples are ≤ the most recent one).
            assert ags["range"] + 1e-9 >= prev_range
            assert ags["last_minus_first"] + 1e-9 >= prev_lmf
            prev_range = ags["range"]
            prev_lmf = ags["last_minus_first"]
            # Mean dominance only holds when *both* windows are non-empty
            # — widening from an empty window to a non-empty one can grow
            # the mean from 0 to the cumulative value. We detect emptiness
            # via the underlying emitter, since the projection collapses
            # empty windows to all-zero cells.
            xs = em._window(base, w.seconds, now=now)
            if not xs:
                continue
            if prev_mean is not None:
                assert ags["mean"] <= prev_mean + 1e-9, (
                    f"mean for {base} grew when widening to {w.label}: "
                    f"{prev_mean} -> {ags['mean']}"
                )
            prev_mean = ags["mean"]


# ---------------------------------------------------------------------------
# Sanity: explicit, non-property regression for the minimum-size case.
# ---------------------------------------------------------------------------

def test_empty_emitter_is_all_zero_and_nonnegative():
    em = _make_emitter()
    fv = em.feature_vector(now=0.0)
    assert _all_zero(list(fv.values()))
    proj = TemporalProjection.from_emitter(em, run_id="empty", now=0.0)
    for wp in proj.projections:
        for ags in wp.aggregates.values():
            for ag in AGGREGATE_NAMES:
                assert ags[ag] == 0.0


def test_aggregates_are_finite_for_long_runs():
    """No NaN/inf even under many same-timestamp events."""
    em = _make_emitter(now=10.0)
    for i in range(200):
        em.observe_event({"event": "tool_call", "ts": float(i % 5)})
    fv = em.feature_vector(now=10.0)
    import math
    for k, v in fv.items():
        assert math.isfinite(v), f"{k} produced non-finite value {v!r}"
