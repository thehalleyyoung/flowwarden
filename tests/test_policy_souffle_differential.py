"""Differential evaluator: pure-python skeleton evaluator vs Souffle.

This file implements ``docs/100_STEPS.md`` §55: cross-check the
authoritative Python evaluator (the reference) against a Datalog
encoding of the same semantics executed by the
`souffle <https://souffle-lang.github.io>`_ binary.

The Souffle backend lives in
:mod:`flowwarden.experimental.souffle_backend`.  Tests skip cleanly
when the binary is not on ``PATH``; the CI workflow ``souffle-diff``
ensures at least one leg of CI exercises this differential on every PR.
"""
from __future__ import annotations

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

from flowwarden.experimental.skeleton_policy import (
    SkeletonEffect,
    SkeletonPolicy,
    SkeletonRule,
)
from flowwarden.experimental.souffle_backend import (
    SouffleDecision,
    evaluate_with_souffle,
    souffle_available,
)

souffle_required = pytest.mark.skipif(
    not souffle_available(),
    reason="souffle binary not on PATH; install souffle-lang to enable §55 differential",
)


def _python_decision(policy: SkeletonPolicy, labels: list[str]) -> SouffleDecision:
    effect, matched = policy.evaluate(labels)
    return SouffleDecision(effect=effect, matched_rule=matched)


# ---------------------------------------------------------------------------
# Hand-written corpus — the same shape as the Rust/WASM differential so the
# four evaluators stay aligned line-for-line.
# ---------------------------------------------------------------------------

_HAND: list[tuple[SkeletonPolicy, list[str], SouffleDecision]] = [
    (SkeletonPolicy([]), [], SouffleDecision(SkeletonEffect.ALLOW, None)),
    (SkeletonPolicy([]), ["PII"], SouffleDecision(SkeletonEffect.ALLOW, None)),
    (
        SkeletonPolicy([SkeletonRule("d", "Secret", SkeletonEffect.DENY)]),
        ["Secret"],
        SouffleDecision(SkeletonEffect.DENY, "d"),
    ),
    (
        SkeletonPolicy([SkeletonRule("d", "Secret", SkeletonEffect.DENY)]),
        ["PII"],
        SouffleDecision(SkeletonEffect.ALLOW, None),
    ),
    (
        SkeletonPolicy(
            [
                SkeletonRule("a", "PII", SkeletonEffect.AUDIT),
                SkeletonRule("d", "Secret", SkeletonEffect.DENY),
            ]
        ),
        ["PII", "Secret"],
        SouffleDecision(SkeletonEffect.DENY, "d"),
    ),
    (
        SkeletonPolicy(
            [
                SkeletonRule("a", "PII", SkeletonEffect.AUDIT),
                SkeletonRule("d", "Secret", SkeletonEffect.DENY),
            ]
        ),
        ["PII"],
        SouffleDecision(SkeletonEffect.AUDIT, "a"),
    ),
    (
        SkeletonPolicy(
            [
                SkeletonRule("first", "X", SkeletonEffect.AUDIT),
                SkeletonRule("second", "X", SkeletonEffect.ALLOW),
            ]
        ),
        ["X"],
        SouffleDecision(SkeletonEffect.AUDIT, "first"),
    ),
    (
        SkeletonPolicy(
            [
                SkeletonRule("first-allow", "X", SkeletonEffect.ALLOW),
                SkeletonRule("second-audit", "X", SkeletonEffect.AUDIT),
            ]
        ),
        ["X"],
        SouffleDecision(SkeletonEffect.ALLOW, "first-allow"),
    ),
    (
        SkeletonPolicy([SkeletonRule("d", "Secret", SkeletonEffect.DENY)]),
        ["Secret", "Secret", "PII"],
        SouffleDecision(SkeletonEffect.DENY, "d"),
    ),
    # Two denies — first one (lowest declaration index) names the decision.
    (
        SkeletonPolicy(
            [
                SkeletonRule("d1", "X", SkeletonEffect.DENY),
                SkeletonRule("d2", "X", SkeletonEffect.DENY),
            ]
        ),
        ["X"],
        SouffleDecision(SkeletonEffect.DENY, "d1"),
    ),
    # Audit declared after a non-matching deny still wins.
    (
        SkeletonPolicy(
            [
                SkeletonRule("d", "Z", SkeletonEffect.DENY),
                SkeletonRule("a", "Y", SkeletonEffect.AUDIT),
            ]
        ),
        ["Y"],
        SouffleDecision(SkeletonEffect.AUDIT, "a"),
    ),
]


@pytest.mark.parametrize("fixture", _HAND, ids=[f"hand-{i}" for i in range(len(_HAND))])
def test_python_reference_hand(fixture):
    policy, labels, expected = fixture
    assert _python_decision(policy, labels) == expected


@souffle_required
@pytest.mark.parametrize("fixture", _HAND, ids=[f"hand-{i}" for i in range(len(_HAND))])
def test_souffle_matches_python_hand(fixture):
    policy, labels, expected = fixture
    got = evaluate_with_souffle(policy, labels)
    assert got == expected


# ---------------------------------------------------------------------------
# Hypothesis-driven differential.  We keep alphabets restricted to the
# characters Souffle accepts unquoted in TSV facts — the skeleton parsers
# already reject control characters, and tab/newline are encoded as the
# field/row delimiters by Souffle's input format.
# ---------------------------------------------------------------------------

_id = st.text(
    alphabet=st.characters(
        whitelist_categories=("Ll", "Lu", "Nd"),
        whitelist_characters="_-",
        max_codepoint=0x7E,
    ),
    min_size=1,
    max_size=6,
)
_effect = st.sampled_from(list(SkeletonEffect))


@st.composite
def _rule(draw) -> SkeletonRule:
    return SkeletonRule(name=draw(_id), if_label=draw(_id), effect=draw(_effect))


@st.composite
def _policy(draw) -> SkeletonPolicy:
    n = draw(st.integers(min_value=0, max_value=6))
    return SkeletonPolicy(rules=[draw(_rule()) for _ in range(n)])


_labels = st.lists(_id, max_size=5)


@souffle_required
@settings(
    max_examples=40,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture],
)
@given(policy=_policy(), labels=_labels)
def test_souffle_matches_python_generated(policy: SkeletonPolicy, labels: list[str]) -> None:
    assert evaluate_with_souffle(policy, labels) == _python_decision(policy, labels)


def test_souffle_unavailable_path_raises_clean_error():
    """Whether or not souffle is installed, the helper must signal availability
    without crashing on import or first use.  This keeps the §55 cross-check
    skippable on contributor machines without Souffle."""
    available = souffle_available()
    if available:
        # If souffle is present, we can at least round-trip the empty policy.
        decision = evaluate_with_souffle(SkeletonPolicy([]), [])
        assert decision == SouffleDecision(SkeletonEffect.ALLOW, None)
    else:
        from flowwarden.experimental.souffle_backend import (
            SouffleUnavailableError,
        )

        with pytest.raises(SouffleUnavailableError):
            evaluate_with_souffle(SkeletonPolicy([]), [])
