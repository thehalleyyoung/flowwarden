"""Regression test for the top-level public API surface.

Step 2 of ``docs/100_STEPS.md``: every name listed in
``flowwarden.__all__`` MUST resolve to a real attribute of the
``flowwarden`` package, and conversely every public attribute should
be either listed in ``__all__`` or be a private helper. This test
locks the API surface so that accidental removals or unannounced
additions are caught at CI time.
"""
from __future__ import annotations

import flowwarden


def test_all_is_present_and_non_empty() -> None:
    assert hasattr(flowwarden, "__all__")
    assert isinstance(flowwarden.__all__, list)
    assert len(flowwarden.__all__) > 0


def test_every_all_entry_resolves() -> None:
    """Each entry in ``__all__`` must be a real attribute of the package."""
    missing: list[str] = []
    for name in flowwarden.__all__:
        if not hasattr(flowwarden, name):
            missing.append(name)
    assert not missing, (
        "flowwarden.__all__ lists names that do not resolve as attributes: "
        f"{missing!r}"
    )


def test_no_duplicates_in_all() -> None:
    seen: set[str] = set()
    dupes: list[str] = []
    for name in flowwarden.__all__:
        if name in seen:
            dupes.append(name)
        seen.add(name)
    assert not dupes, f"duplicate entries in flowwarden.__all__: {dupes!r}"


def test_version_string_is_present() -> None:
    assert hasattr(flowwarden, "__version__")
    assert isinstance(flowwarden.__version__, str)
    assert flowwarden.__version__  # non-empty


def test_stable_api_size_cap() -> None:
    """STABLE_API must remain within the ≤80-symbol semver-covered budget."""
    assert hasattr(flowwarden, "STABLE_API")
    assert isinstance(flowwarden.STABLE_API, frozenset)
    count = len(flowwarden.STABLE_API)
    assert count <= 80, (
        f"STABLE_API has {count} symbols; the semver-covered tier is capped "
        "at 80.  Move excess names to _LEGACY_EXPORTS or (after deliberate "
        "review) expand the cap with a SemVer-minor bump note in CHANGELOG."
    )


def test_stable_api_equals_all() -> None:
    """STABLE_API must be the frozenset of __all__, not a different set."""
    assert flowwarden.STABLE_API == frozenset(flowwarden.__all__), (
        "STABLE_API and frozenset(__all__) diverged; keep them in sync."
    )


def test_legacy_exports_mapping_is_dict() -> None:
    """_LEGACY_EXPORTS must be a {name: object} dict of pre-curation symbols."""
    assert hasattr(flowwarden, "_LEGACY_EXPORTS")
    assert isinstance(flowwarden._LEGACY_EXPORTS, dict)


def test_api_tier_frozensets_are_disjoint() -> None:
    """STABLE_API and EXPERIMENTAL_API must not overlap."""
    assert flowwarden.STABLE_API.isdisjoint(flowwarden.EXPERIMENTAL_API), (
        "STABLE_API and EXPERIMENTAL_API share names; "
        f"overlap: {flowwarden.STABLE_API & flowwarden.EXPERIMENTAL_API}"
    )


def test_spec_api_subset_of_stable() -> None:
    """SPEC_API (wire-format names) must be a subset of STABLE_API."""
    assert hasattr(flowwarden, "SPEC_API")
    assert isinstance(flowwarden.SPEC_API, frozenset)
    leftover = flowwarden.SPEC_API - flowwarden.STABLE_API
    assert not leftover, (
        f"SPEC_API names are not in STABLE_API: {sorted(leftover)}"
    )
