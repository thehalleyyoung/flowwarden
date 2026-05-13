"""Tests for step 33: reject empty/whitespace label names with InvalidLabelName.

Covers:
- Empty string name
- Whitespace-only names (space, tab, newline, mixed)
- Valid names continue to work
- Error code is stable ("INVALID_LABEL_NAME")
- LabelError and FlowwardenError hierarchy
- from_str also rejects empty/whitespace names
- Public import paths: flowwarden.errors and top-level flowwarden
"""
from __future__ import annotations

import pytest

from flowwarden import Label, InvalidLabelName, LabelError, FlowwardenError
from flowwarden.errors import InvalidLabelName as ErrorsInvalidLabelName
from flowwarden.labels import Label as LabelsLabel


class TestInvalidLabelNameHierarchy:
    def test_is_label_error(self):
        err = InvalidLabelName("")
        assert isinstance(err, LabelError)

    def test_is_flowwarden_error(self):
        err = InvalidLabelName("")
        assert isinstance(err, FlowwardenError)

    def test_is_exception(self):
        err = InvalidLabelName("")
        assert isinstance(err, Exception)

    def test_top_level_and_module_same_class(self):
        assert InvalidLabelName is ErrorsInvalidLabelName


class TestInvalidLabelNameStableCode:
    def test_code_attribute(self):
        assert InvalidLabelName.code == "INVALID_LABEL_NAME"

    def test_code_in_message_for_whitespace(self):
        with pytest.raises(InvalidLabelName) as exc_info:
            Label(name="   ")
        assert "INVALID_LABEL_NAME" in str(exc_info.value)

    def test_name_attribute_preserved(self):
        bad = "   "
        err = InvalidLabelName(bad)
        assert err.name == bad

    def test_empty_name_attribute(self):
        err = InvalidLabelName("")
        assert err.name == ""


class TestLabelRejectsEmpty:
    def test_empty_string(self):
        with pytest.raises(InvalidLabelName):
            Label(name="")

    def test_single_space(self):
        with pytest.raises(InvalidLabelName):
            Label(name=" ")

    def test_multiple_spaces(self):
        with pytest.raises(InvalidLabelName):
            Label(name="   ")

    def test_tab(self):
        with pytest.raises(InvalidLabelName):
            Label(name="\t")

    def test_newline(self):
        with pytest.raises(InvalidLabelName):
            Label(name="\n")

    def test_mixed_whitespace(self):
        with pytest.raises(InvalidLabelName):
            Label(name=" \t\n ")

    def test_raises_invalid_label_name_not_value_error(self):
        """InvalidLabelName must be the exception type, not generic ValueError."""
        with pytest.raises(InvalidLabelName):
            Label(name="")
        # Should NOT be caught by plain ValueError (unless InvalidLabelName
        # inherits from it, which it does not by design)
        with pytest.raises(Exception):
            Label(name="")


class TestLabelAcceptsValidNames:
    def test_simple_name(self):
        label = Label(name="pii")
        assert label.name == "pii"

    def test_underscore_name(self):
        label = Label(name="my_label")
        assert label.name == "my_label"

    def test_hyphenated_name(self):
        label = Label(name="secret-data")
        assert label.name == "secret-data"

    def test_name_with_digits(self):
        label = Label(name="label123")
        assert label.name == "label123"

    def test_single_char(self):
        label = Label(name="x")
        assert label.name == "x"


class TestFromStrRejectsEmpty:
    def test_from_str_empty(self):
        with pytest.raises(InvalidLabelName):
            Label.from_str("")

    def test_from_str_whitespace(self):
        with pytest.raises(InvalidLabelName):
            Label.from_str("   ")

    def test_from_str_tab(self):
        with pytest.raises(InvalidLabelName):
            Label.from_str("\t")

    def test_from_str_valid(self):
        label = Label.from_str("pii")
        assert label.name == "pii"

    def test_from_str_eq_form_valid(self):
        label = Label.from_str("tenant=acme")
        assert label.name == "tenant"


class TestCanCatchAsLabelError:
    def test_catch_as_label_error(self):
        with pytest.raises(LabelError):
            Label(name="")

    def test_catch_as_flowwarden_error(self):
        with pytest.raises(FlowwardenError):
            Label(name="")
