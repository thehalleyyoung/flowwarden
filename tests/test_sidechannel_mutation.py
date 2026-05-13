"""Mutation tests for the sidechannel marker verifier (100_STEPS.md §42).

The catalogue + killer fixtures live in
``flowwarden/_testing/mutation_sidechannel.py`` so they can be reused
by ``scripts/mutation_test_sidechannel.py``. This file just runs the
harness and asserts every mutation is killed by at least one fixture.

A surviving mutant is a real correctness gap. A mutation that fails to
apply (its needle is missing or non-unique) also fails the test — the
intentional signal that a refactor has eroded a guard the harness was
watching.
"""

from __future__ import annotations

from flowwarden._testing.mutation_sidechannel import (
    sidechannel_mutations,
    killer_fixtures,
    render_report,
    run_mutation_round,
)


def test_every_sidechannel_mutation_is_killed() -> None:
    reports = run_mutation_round()
    assert reports, "mutation harness produced zero reports"

    survivors = [r for r in reports if not r.killed and r.apply_error is None]
    apply_errors = [r for r in reports if r.apply_error is not None]

    if survivors or apply_errors:
        msg = render_report(reports)
        raise AssertionError(
            "sidechannel marker-verification mutation testing failed.\n" + msg
        )


def test_sidechannel_mutation_catalogue_is_non_trivial() -> None:
    # Step 42 names three classes of regression — make sure each is
    # represented so a stray ``return []`` from sidechannel_mutations()
    # cannot silently disable the harness.
    mutations = sidechannel_mutations()
    killers = killer_fixtures()
    assert len(mutations) >= 8, f"too few mutations defined: {len(mutations)}"
    assert len(killers) >= 10, f"too few killer fixtures defined: {len(killers)}"

    names = {m.name for m in mutations}
    expected = {
        # "removing hmac.compare_digest"
        "verify_strip_compare_digest_returns_true",
        # "accepting bad MACs"
        "verify_swap_ok_fail",
        "verify_accepts_unsigned_span",
        "sign_omits_id_enables_swap_attack",
        "sign_omits_labels_enables_label_downgrade",
        "sign_omits_body_enables_content_swap",
        # "ignoring nesting"
        "build_spans_drops_inner_append",
        "build_spans_invert_close_empty_guard",
    }
    missing = expected - names
    assert not missing, f"required mutations missing from catalogue: {missing}"
