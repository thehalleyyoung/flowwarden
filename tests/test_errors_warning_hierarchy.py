"""Tests for ``FlowwardenWarning`` hierarchy (step #203).

Covers:
- FlowwardenWarning is a UserWarning subclass
- DeprecationFlowwardenWarning is a FlowwardenWarning and DeprecationWarning
- CalibrationDriftWarning is a FlowwardenWarning
- MarkerPreservationWarning is a FlowwardenWarning
- Each class has a stable ``warning_code`` attribute
- warnings.filterwarnings catches by FlowwardenWarning base class
- warnings.filterwarnings catches by specific sub-class
- All warning classes are exported in __all__
"""
from __future__ import annotations

import warnings

import pytest

from flowwarden.errors import (
    CalibrationDriftWarning,
    DeprecationFlowwardenWarning,
    FlowwardenWarning,
    MarkerPreservationWarning,
)


# ---------------------------------------------------------------------------
# Inheritance
# ---------------------------------------------------------------------------


def test_flowwarden_warning_is_user_warning():
    assert issubclass(FlowwardenWarning, UserWarning)


def test_deprecation_is_flowwarden_warning():
    assert issubclass(DeprecationFlowwardenWarning, FlowwardenWarning)


def test_deprecation_is_deprecation_warning():
    assert issubclass(DeprecationFlowwardenWarning, DeprecationWarning)


def test_calibration_drift_is_flowwarden_warning():
    assert issubclass(CalibrationDriftWarning, FlowwardenWarning)


def test_marker_preservation_is_flowwarden_warning():
    assert issubclass(MarkerPreservationWarning, FlowwardenWarning)


# ---------------------------------------------------------------------------
# Warning codes
# ---------------------------------------------------------------------------


def test_base_warning_code():
    assert FlowwardenWarning.warning_code == "FW-W00"


def test_deprecation_warning_code():
    assert DeprecationFlowwardenWarning.warning_code == "FW-W01"


def test_calibration_drift_warning_code():
    assert CalibrationDriftWarning.warning_code == "FW-W02"


def test_marker_preservation_warning_code():
    assert MarkerPreservationWarning.warning_code == "FW-W03"


# ---------------------------------------------------------------------------
# Emitting and catching with warnings.catch_warnings
# ---------------------------------------------------------------------------


def test_catch_flowwarden_warning_by_base_class():
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        warnings.warn("test drift", CalibrationDriftWarning)
    assert len(w) == 1
    assert issubclass(w[0].category, FlowwardenWarning)


def test_catch_calibration_drift_specifically():
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always", CalibrationDriftWarning)
        warnings.warn("drift detected", CalibrationDriftWarning)
    assert any(issubclass(rec.category, CalibrationDriftWarning) for rec in w)


def test_catch_deprecation_as_flowwarden_warning():
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        warnings.warn("deprecated API", DeprecationFlowwardenWarning)
    assert len(w) >= 1
    assert any(issubclass(rec.category, FlowwardenWarning) for rec in w)


def test_catch_marker_preservation_warning():
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        warnings.warn("marker dropped", MarkerPreservationWarning)
    assert any(issubclass(rec.category, MarkerPreservationWarning) for rec in w)


def test_filter_as_error_for_base_class():
    with warnings.catch_warnings():
        warnings.simplefilter("error", FlowwardenWarning)
        with pytest.raises(FlowwardenWarning):
            warnings.warn("oops", CalibrationDriftWarning)


def test_filter_as_error_for_specific_subclass():
    with warnings.catch_warnings():
        warnings.simplefilter("error", MarkerPreservationWarning)
        with pytest.raises(MarkerPreservationWarning):
            warnings.warn("marker lost", MarkerPreservationWarning)


def test_calibration_warning_does_not_trigger_marker_filter():
    """A CalibrationDriftWarning should NOT be caught by a MarkerPreservation filter."""
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        # Only filter MarkerPreservationWarning as error
        warnings.filterwarnings("error", category=MarkerPreservationWarning)
        # Emitting CalibrationDriftWarning should NOT raise
        warnings.warn("drift only", CalibrationDriftWarning)
    # If we reach here, no error was raised


# ---------------------------------------------------------------------------
# __all__ exports
# ---------------------------------------------------------------------------


def test_flowwarden_warning_in_errors_all():
    from flowwarden import errors
    assert "FlowwardenWarning" in errors.__all__


def test_deprecation_warning_in_errors_all():
    from flowwarden import errors
    assert "DeprecationFlowwardenWarning" in errors.__all__


def test_calibration_drift_in_errors_all():
    from flowwarden import errors
    assert "CalibrationDriftWarning" in errors.__all__


def test_marker_preservation_in_errors_all():
    from flowwarden import errors
    assert "MarkerPreservationWarning" in errors.__all__
