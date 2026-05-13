"""Tests for DeprecationFlowwardenWarning emission from deprecated APIs — step 221."""
from __future__ import annotations

import warnings

import pytest

from flowwarden.errors import DeprecationFlowwardenWarning
from flowwarden.labels import Label, LabelSet
from flowwarden.runlog import RunLog


# ---------------------------------------------------------------------------
# Label.from_str
# ---------------------------------------------------------------------------

def test_label_from_str_emits_deprecation_warning():
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        Label.from_str("pii")
    assert any(issubclass(x.category, DeprecationFlowwardenWarning) for x in w)


def test_label_from_str_warning_message():
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        Label.from_str("pii")
    dep_warnings = [x for x in w if issubclass(x.category, DeprecationFlowwardenWarning)]
    assert dep_warnings
    assert "Label.from_str()" in str(dep_warnings[0].message)
    assert "parse_strict" in str(dep_warnings[0].message)


def test_label_from_str_still_works():
    with warnings.catch_warnings(record=True):
        warnings.simplefilter("always")
        label = Label.from_str("pii")
    assert label.name == "pii"


def test_label_parse_strict_no_warning():
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        Label.parse_strict("pii")
    dep_warnings = [x for x in w if issubclass(x.category, DeprecationFlowwardenWarning)]
    assert not dep_warnings


# ---------------------------------------------------------------------------
# LabelSet.of
# ---------------------------------------------------------------------------

def test_labelset_of_emits_deprecation_warning():
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        LabelSet.of(Label("pii"))
    assert any(issubclass(x.category, DeprecationFlowwardenWarning) for x in w)


def test_labelset_of_warning_message():
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        LabelSet.of(Label("pii"))
    dep_warnings = [x for x in w if issubclass(x.category, DeprecationFlowwardenWarning)]
    assert dep_warnings
    assert "LabelSet.of()" in str(dep_warnings[0].message)


def test_labelset_of_returns_correct_labelset():
    with warnings.catch_warnings(record=True):
        warnings.simplefilter("always")
        ls = LabelSet.of(Label("pii"), Label("secret"))
    assert isinstance(ls, LabelSet)
    assert {l.name for l in ls} == {"pii", "secret"}


def test_labelset_of_empty():
    with warnings.catch_warnings(record=True):
        warnings.simplefilter("always")
        ls = LabelSet.of()
    assert len(ls) == 0


def test_labelset_constructor_no_warning():
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        LabelSet([Label("pii")])
    dep_warnings = [x for x in w if issubclass(x.category, DeprecationFlowwardenWarning)]
    assert not dep_warnings


# ---------------------------------------------------------------------------
# RunLog.entries
# ---------------------------------------------------------------------------

def test_runlog_entries_emits_deprecation_warning():
    log = RunLog()
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        _ = log.entries
    assert any(issubclass(x.category, DeprecationFlowwardenWarning) for x in w)


def test_runlog_entries_warning_message():
    log = RunLog()
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        _ = log.entries
    dep_warnings = [x for x in w if issubclass(x.category, DeprecationFlowwardenWarning)]
    assert dep_warnings
    assert "RunLog.entries" in str(dep_warnings[0].message)
    assert "RunLog.events" in str(dep_warnings[0].message)


def test_runlog_entries_returns_events():
    log = RunLog()
    log.append(event="tool_call", tool="foo")
    with warnings.catch_warnings(record=True):
        warnings.simplefilter("always")
        entries = log.entries
    assert entries is log.events
    assert len(entries) == 1


def test_runlog_events_no_warning():
    log = RunLog()
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        _ = log.events
    dep_warnings = [x for x in w if issubclass(x.category, DeprecationFlowwardenWarning)]
    assert not dep_warnings


# ---------------------------------------------------------------------------
# Category inheritance
# ---------------------------------------------------------------------------

def test_deprecation_warning_is_deprecation_warning_subclass():
    log = RunLog()
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        _ = log.entries
    dep_warnings = [x for x in w if issubclass(x.category, DeprecationWarning)]
    # DeprecationFlowwardenWarning should also be a DeprecationWarning
    assert dep_warnings
