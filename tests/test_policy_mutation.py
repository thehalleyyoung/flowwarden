"""Mutation tests for the policy evaluator (100_STEPS.md §41).

The harness lives in ``flowwarden/_testing/mutation_policy.py`` so the
catalogue of mutations and killer fixtures can be re-used by
``scripts/mutation_test_policy.py`` for ad-hoc CLI runs. This test file
just runs the harness and asserts every mutation is killed by at least
one fixture.

A surviving mutant is a real correctness gap: either (a) the test suite
needs a new fixture that detects the mutation, or (b) the source has
genuinely changed in a way that makes the mutation a no-op (in which
case the mutation should be removed from the catalogue). The error
message from the test prints the human-readable description of the
surviving mutation so the path forward is obvious.

A mutation that fails to apply (its needle is missing or non-unique)
also fails the test — that is the *intended* signal that a refactor
has eroded a guard the harness was watching.
"""

from __future__ import annotations

from flowwarden._testing.mutation_policy import (
    policy_mutations,
    killer_fixtures,
    render_report,
    run_mutation_round,
)


def test_every_policy_mutation_is_killed() -> None:
    reports = run_mutation_round()
    assert reports, "mutation harness produced zero reports"

    survivors = [r for r in reports if not r.killed and r.apply_error is None]
    apply_errors = [r for r in reports if r.apply_error is not None]

    if survivors or apply_errors:
        # Surface the full report so a CI failure tells the maintainer
        # exactly which mutant survived (or which needle drifted).
        msg = render_report(reports)
        raise AssertionError(
            "policy evaluator mutation testing failed.\n" + msg
        )


def test_mutation_catalogue_is_non_trivial() -> None:
    # Sanity check: 100_STEPS.md §41 calls out forbid/allow/redact
    # precedence specifically, and we want a baseline of coverage so a
    # stray ``return []`` from policy_mutations() does not silently
    # disable the harness.
    mutations = policy_mutations()
    killers = killer_fixtures()
    assert len(mutations) >= 10, f"too few mutations defined: {len(mutations)}"
    assert len(killers) >= 10, f"too few killer fixtures defined: {len(killers)}"

    names = {m.name for m in mutations}
    # At minimum we want explicit precedence-flip mutations.
    expected = {
        "combine_swap_forbid_allow_priority",
        "combine_redact_demoted_below_allow",
        "combine_empty_defaults_to_forbid",
        "eval_decision_map_swap_forbid_allow",
        "eval_invert_propagate_guard",
        "req_coverage_strict_inequality",
    }
    missing = expected - names
    assert not missing, f"required mutations missing from catalogue: {missing}"
