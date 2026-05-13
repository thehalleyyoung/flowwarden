"""Tests for FlowwardenError.from_dict() — step 255."""
from __future__ import annotations

import pytest

from flowwarden.errors import FlowwardenError, InvalidLabelName, PolicyError


def test_as_dict_has_required_keys():
    err = FlowwardenError("base error")
    d = err.as_dict()
    assert "error_code" in d
    assert "type" in d
    assert "message" in d
    assert "remediation" in d


def test_as_dict_message_matches_str():
    err = FlowwardenError("test msg")
    assert err.as_dict()["message"] == "test msg"


def test_from_dict_returns_instance():
    d = {"error_code": "FW-000", "type": "FlowwardenError", "message": "hi", "remediation": ""}
    obj = FlowwardenError.from_dict(d)
    assert isinstance(obj, FlowwardenError)


def test_from_dict_preserves_message():
    err = FlowwardenError("round-trip msg")
    d = err.as_dict()
    obj = FlowwardenError.from_dict(d)
    assert str(obj) == "round-trip msg"


def test_from_dict_subclass_by_type_name():
    d = {"error_code": "FW-P01", "type": "PolicyError", "message": "bad policy", "remediation": ""}
    obj = FlowwardenError.from_dict(d)
    assert isinstance(obj, PolicyError)


def test_from_dict_unknown_type_falls_back():
    d = {"error_code": "FW-ZZZ", "type": "NonExistentError", "message": "fallback", "remediation": ""}
    obj = FlowwardenError.from_dict(d)
    assert isinstance(obj, FlowwardenError)
    assert str(obj) == "fallback"


def test_round_trip_base_error():
    original = FlowwardenError("some error")
    d = original.as_dict()
    restored = FlowwardenError.from_dict(d)
    assert str(restored) == str(original)
    assert restored.error_code == original.error_code


def test_as_dict_subclass():
    from flowwarden.errors import PolicyError
    err = PolicyError("bad rule")
    d = err.as_dict()
    assert d["type"] == "PolicyError"
    assert d["error_code"] == "FW-P00"
