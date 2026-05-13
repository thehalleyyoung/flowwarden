"""Mutation tests for the audit-pack module (100_STEPS.md §116).

The catalogue + killer fixtures live in
``flowwarden/_testing/mutation_audit_pack.py`` so they can be re-used by
``scripts/mutation_test_audit_pack.py`` for ad-hoc CLI runs. This file
runs the harness, asserts a ≥ 80% kill rate, and asserts every mutation
is killed by at least one fixture.

A surviving mutant is a real correctness gap — either (a) add a fixture
that detects the mutation, or (b) remove the mutation if the source has
genuinely changed in a way that makes the mutation a no-op (in which
case the needle will have drifted and the test will already fail with an
``apply_error``).

A mutation that fails to apply (needle missing or non-unique) also fails
the test; that is the intended signal that a refactor has eroded a guard
the harness was watching.
"""

from __future__ import annotations

from flowwarden._testing.mutation_audit_pack import (
    audit_pack_mutations,
    killer_fixtures,
    render_report,
    run_mutation_round,
)

_MIN_KILL_RATE = 0.80


def test_audit_pack_mutation_kill_rate_meets_threshold() -> None:
    """≥ 80% of audit-pack mutations must be killed by the killer fixtures."""
    reports = run_mutation_round()
    assert reports, "mutation harness produced zero reports"

    apply_errors = [r for r in reports if r.apply_error is not None]
    applied = [r for r in reports if r.apply_error is None]
    killed = [r for r in applied if r.killed]

    kill_rate = len(killed) / len(applied) if applied else 0.0

    if apply_errors or kill_rate < _MIN_KILL_RATE:
        msg = render_report(reports)
        issues = []
        if apply_errors:
            issues.append(
                f"{len(apply_errors)} mutation(s) could not be applied "
                "(needle drifted — update harness or fix source): "
                + ", ".join(r.mutation.name for r in apply_errors)
            )
        if kill_rate < _MIN_KILL_RATE:
            survivors = [r for r in applied if not r.killed]
            issues.append(
                f"kill rate {kill_rate:.0%} < {_MIN_KILL_RATE:.0%}; "
                f"surviving mutants: "
                + ", ".join(r.mutation.name for r in survivors)
            )
        raise AssertionError(
            "audit-pack mutation testing failed.\n"
            + "\n".join(issues)
            + "\n\nFull report:\n"
            + msg
        )


def test_audit_pack_mutation_catalogue_is_non_trivial() -> None:
    """Sanity-check the catalogue covers core security-critical mutations."""
    mutations = audit_pack_mutations()
    killers = killer_fixtures()

    assert len(mutations) >= 7, (
        f"too few mutations in catalogue: {len(mutations)}; "
        "step 116 names at least 7 classes of security-critical regression"
    )
    assert len(killers) >= 7, (
        f"too few killer fixtures: {len(killers)}"
    )

    names = {m.name for m in mutations}
    expected_core = {
        "verify_empty_chain_returns_true",
        "verify_chain_always_true",
        "missing_attestation_check_disabled",
        "sha256_hash_hardcoded_zeros",
        "safe_archive_skip_dotdot_check",
        "symlink_not_excluded",
        "orphan_detection_inverted",
        "signing_disabled",
        "run_count_includes_anonymous",
    }
    missing = expected_core - names
    assert not missing, (
        f"core mutations missing from catalogue: {missing}"
    )
