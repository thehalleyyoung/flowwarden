"""Tests for the ``flowwarden.stable`` semver-pinned import surface.

100_STEPS.md step 12: Add ``flowwarden.stable`` mirroring the curated surface
(``STABLE_API = tuple(flowwarden.__all__)``) so production code can
``from flowwarden.stable import …`` and pin the supported tier.
"""
from __future__ import annotations

import importlib

import pytest

import flowwarden
import flowwarden.stable as stable


# ── Basic module structure ────────────────────────────────────────────────────


def test_stable_module_importable():
    """``flowwarden.stable`` must be importable without error."""
    mod = importlib.import_module("flowwarden.stable")
    assert mod is not None


def test_stable_api_is_tuple():
    """``STABLE_API`` in the stable module is an ordered tuple."""
    assert isinstance(stable.STABLE_API, tuple)


def test_stable_api_set_is_frozenset():
    """``STABLE_API_SET`` is a frozenset of the same names."""
    assert isinstance(stable.STABLE_API_SET, frozenset)
    assert stable.STABLE_API_SET == frozenset(stable.STABLE_API)


def test_stable_api_matches_flowwarden_all():
    """``flowwarden.stable.STABLE_API`` must equal ``tuple(flowwarden.__all__)``."""
    assert stable.STABLE_API == tuple(flowwarden.__all__)


def test_stable_api_set_matches_flowwarden_stable_api():
    """``flowwarden.stable.STABLE_API_SET`` must equal ``flowwarden.STABLE_API``."""
    assert stable.STABLE_API_SET == flowwarden.STABLE_API


# ── All stable symbols are importable from flowwarden.stable ─────────────────


def test_every_stable_symbol_accessible_via_module():
    """Every name in STABLE_API must be a reachable attribute of the module."""
    missing = [n for n in stable.STABLE_API if not hasattr(stable, n)]
    assert not missing, (
        f"flowwarden.stable is missing these stable symbols: {missing}"
    )


def test_stable_symbols_are_same_objects_as_in_flowwarden():
    """Symbols re-exported from flowwarden.stable must be the *same* objects."""
    mismatched: list[str] = []
    for name in stable.STABLE_API:
        live = getattr(flowwarden, name)
        via_stable = getattr(stable, name)
        if live is not via_stable:
            mismatched.append(name)
    assert not mismatched, (
        f"flowwarden.stable exports different objects for: {mismatched}"
    )


# ── from flowwarden.stable import … style ────────────────────────────────────


def test_from_stable_import_label():
    """Canonical usage: ``from flowwarden.stable import Label`` works."""
    from flowwarden.stable import Label  # noqa: F401
    assert Label is flowwarden.Label


def test_from_stable_import_guard():
    from flowwarden.stable import guard  # noqa: F401
    assert guard is flowwarden.guard


def test_from_stable_import_policy():
    from flowwarden.stable import Policy  # noqa: F401
    assert Policy is flowwarden.Policy


def test_from_stable_import_errors():
    from flowwarden.stable import FlowwardenError  # noqa: F401
    assert FlowwardenError is flowwarden.FlowwardenError


# ── __all__ ───────────────────────────────────────────────────────────────────


def test_stable_module_has_all():
    assert hasattr(stable, "__all__")
    assert isinstance(stable.__all__, list)


def test_stable_all_contains_stable_api_names():
    """STABLE_API names must be in the module's __all__."""
    all_set = set(stable.__all__)
    missing = [n for n in stable.STABLE_API if n not in all_set]
    assert not missing, f"STABLE_API names missing from __all__: {missing}"


def test_stable_all_contains_meta_names():
    """STABLE_API and STABLE_API_SET must also appear in __all__."""
    assert "STABLE_API" in stable.__all__
    assert "STABLE_API_SET" in stable.__all__


def test_no_duplicates_in_stable_all():
    seen: set[str] = set()
    dups: list[str] = []
    for n in stable.__all__:
        if n in seen:
            dups.append(n)
        seen.add(n)
    assert not dups, f"duplicates in flowwarden.stable.__all__: {dups}"


# ── STABLE_API tuple ordering ─────────────────────────────────────────────────


def test_stable_api_order_matches_all():
    """STABLE_API preserves the same declaration order as __all__."""
    assert list(stable.STABLE_API) == flowwarden.__all__
