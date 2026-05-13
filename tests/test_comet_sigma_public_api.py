"""Backstops 100_STEPS.md item 174.

Asserts that all Comet-Σ L1 public symbols are importable directly from
the top-level ``flowwarden`` package and that they appear in the stable
public API snapshot at ``tests/fixtures/public_api/snapshot.json``.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

COMET_SIGMA_L1_SYMBOLS = [
    "RuntimeTemporalBasisEmitter",
    "L1EmissionStore",
    "TemporalProjection",
    "STANDARD_WINDOWS",
    "BASE_FEATURE_NAMES",
]

SNAPSHOT_PATH = Path(__file__).parent / "fixtures" / "public_api" / "snapshot.json"


def test_comet_sigma_symbols_importable_from_flowwarden():
    """Each symbol must be importable via ``from flowwarden import <name>``."""
    import flowwarden

    missing = [name for name in COMET_SIGMA_L1_SYMBOLS if not hasattr(flowwarden, name)]
    assert not missing, f"Not importable from flowwarden: {missing}"


def test_comet_sigma_symbols_in_all():
    """Each symbol must appear in ``flowwarden.__all__``."""
    import flowwarden

    missing = [name for name in COMET_SIGMA_L1_SYMBOLS if name not in flowwarden.__all__]
    assert not missing, f"Missing from flowwarden.__all__: {missing}"


def test_comet_sigma_symbols_in_api_snapshot():
    """Each symbol must appear in the stable API snapshot."""
    if not SNAPSHOT_PATH.exists():
        pytest.skip(f"Snapshot not found at {SNAPSHOT_PATH}")

    snapshot = json.loads(SNAPSHOT_PATH.read_text(encoding="utf-8"))
    all_names = set(snapshot.get("stable", {}).keys()) | set(snapshot.get("all", {}).keys())

    missing = [name for name in COMET_SIGMA_L1_SYMBOLS if name not in all_names]
    assert not missing, (
        f"Comet-Σ L1 symbols not in API snapshot: {missing}. "
        "Regenerate with: python3 scripts/regen_public_api_snapshot.py"
    )


def test_runtime_temporal_basis_emitter_is_class():
    """``RuntimeTemporalBasisEmitter`` must be a class, not a plain object."""
    from flowwarden import RuntimeTemporalBasisEmitter
    import inspect
    assert inspect.isclass(RuntimeTemporalBasisEmitter)


def test_l1_emission_store_is_class():
    """``L1EmissionStore`` must be a class."""
    from flowwarden import L1EmissionStore
    import inspect
    assert inspect.isclass(L1EmissionStore)


def test_temporal_projection_is_class():
    """``TemporalProjection`` must be a class."""
    from flowwarden import TemporalProjection
    import inspect
    assert inspect.isclass(TemporalProjection)


def test_standard_windows_is_tuple_of_window_specs():
    """``STANDARD_WINDOWS`` must be a non-empty tuple."""
    from flowwarden import STANDARD_WINDOWS
    assert isinstance(STANDARD_WINDOWS, tuple)
    assert len(STANDARD_WINDOWS) > 0


def test_base_feature_names_is_tuple_of_strings():
    """``BASE_FEATURE_NAMES`` must be a non-empty tuple of strings."""
    from flowwarden import BASE_FEATURE_NAMES
    assert isinstance(BASE_FEATURE_NAMES, tuple)
    assert len(BASE_FEATURE_NAMES) > 0
    assert all(isinstance(n, str) for n in BASE_FEATURE_NAMES)


def test_emitter_instantiation_and_basic_api():
    """``RuntimeTemporalBasisEmitter`` can be instantiated with no args."""
    from flowwarden import RuntimeTemporalBasisEmitter
    emitter = RuntimeTemporalBasisEmitter()
    assert hasattr(emitter, "observe_event")
    assert callable(emitter.observe_event)
    assert hasattr(emitter, "base_feature_names")


def test_l1_emission_store_instantiation():
    """``L1EmissionStore`` can be instantiated with a run_id."""
    from flowwarden import L1EmissionStore
    store = L1EmissionStore(run_id="test-run-001")
    assert hasattr(store, "record_snapshot")
    assert callable(store.record_snapshot)
