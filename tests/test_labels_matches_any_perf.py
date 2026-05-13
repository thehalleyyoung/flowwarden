"""Regression test for Step 25: ``LabelSet.matches_any`` is O(n).

We verify two things:

1. *Correctness*: the optimised implementation still agrees with the
   per-label ``Label.matches`` predicate on a battery of inputs.
2. *Scaling*: across two large set sizes (``n`` and ``8n``), the wall
   time grows by less than the cubic-of-doubling factor we'd expect
   from a quadratic implementation. The threshold is loose enough to
   tolerate a noisy CI machine but tight enough to catch a real
   regression to ``O(n·m)`` or worse.
"""
from __future__ import annotations

import math
import statistics
import time

import pytest

from flowwarden.labels import Label, LabelSet


def _build(n: int) -> LabelSet:
    items = [Label(name=f"tag_{i}", attrs=(("idx", str(i)),)) for i in range(n - 1)]
    items.append(Label(name="hit", attrs=(("tenant", "acme"),)))
    return LabelSet(items)


def _median_call_us(s: LabelSet, pattern, reps: int = 5, inner: int = 50) -> float:
    samples = []
    for _ in range(reps):
        t0 = time.perf_counter()
        for _ in range(inner):
            s.matches_any(pattern)
        samples.append((time.perf_counter() - t0) / inner)
    return statistics.median(samples) * 1e6


def test_matches_any_agrees_with_per_label_predicate() -> None:
    s = _build(64)
    for pattern in [
        "hit",
        "tag_3",
        "never",
        "*",
        Label(name="hit", attrs=(("tenant", "acme"),)),
        Label(name="hit", attrs=(("tenant", "other"),)),
        Label(name="*", attrs=(("idx", "5"),)),
    ]:
        expected = any(l.matches(pattern) for l in s)
        assert s.matches_any(pattern) is expected, pattern


def test_matches_any_no_attr_pattern_uses_fast_path() -> None:
    # Empty LabelSet returns False even for the wildcard.
    assert LabelSet().matches_any("*") is False
    s = LabelSet([Label("a"), Label("b")])
    assert s.matches_any("*") is True
    assert s.matches_any("a") is True
    assert s.matches_any("z") is False


@pytest.mark.parametrize("pattern", ["never_present"])
def test_matches_any_scaling_is_linearish(pattern: str) -> None:
    """Empirical scaling check on the *miss* path, which traverses the
    full set deterministically.

    We compare ``n`` and ``8n``. A linear implementation should see
    roughly 8× more work; we allow up to 25× to absorb GC, JIT-warm,
    other tenants on the CI runner, etc. A genuinely quadratic
    implementation would see 64×, comfortably above the bound.

    The *hit* path is intentionally excluded from this assertion: it
    short-circuits on the first match, and ``frozenset`` iteration
    order is hash-driven, so the position of the matching label is
    not stable across set sizes — the timing therefore reflects hash
    placement rather than algorithmic complexity.
    """
    n_small, n_big = 1024, 8192
    s_small = _build(n_small)
    s_big = _build(n_big)

    # Warm up.
    for _ in range(50):
        s_small.matches_any(pattern)
        s_big.matches_any(pattern)

    t_small = _median_call_us(s_small, pattern)
    t_big = _median_call_us(s_big, pattern)

    # Guard against absurdly fast small-n times confusing the ratio.
    t_small = max(t_small, 0.5)
    ratio = t_big / t_small
    expected_linear = n_big / n_small  # 8x
    # Allow up to 25/8 ≈ 3.1x slack on the linear factor.
    assert ratio <= expected_linear * 3.125, (
        f"matches_any({pattern!r}) appears super-linear: "
        f"t({n_big})/t({n_small}) = {ratio:.2f}, expected ≈ {expected_linear:.1f}"
    )
    # And it should not be wildly sub-linear either (would indicate a
    # measurement bug or a bogus shortcut that returns the wrong answer).
    assert ratio >= 1.0, (
        f"unexpected sub-linear scaling: ratio={ratio:.2f} (n {n_small}->{n_big})"
    )


def test_matches_any_does_not_reparse_pattern_per_label(monkeypatch) -> None:
    """``Label.from_str`` must be called at most once per ``matches_any``."""
    import flowwarden.labels as labels_mod

    s = _build(256)
    original = labels_mod.Label.from_str
    counter = {"n": 0}

    def counting_from_str(cls, spec):
        counter["n"] += 1
        return original(spec)

    monkeypatch.setattr(
        labels_mod.Label, "from_str", classmethod(counting_from_str)
    )
    s.matches_any("hit")
    assert counter["n"] <= 1, (
        f"matches_any reparsed the pattern {counter['n']} times; "
        "expected at most 1 (Step 25)."
    )
