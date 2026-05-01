"""Unit tests for label model + lattice."""
from __future__ import annotations

import pytest

from flowwarden import Label, LabelSet
from flowwarden.labels import Lattice


def test_label_levels_validated():
    Label("pii", level="confidential")
    with pytest.raises(ValueError):
        Label("pii", level="bogus")


def test_label_attrs_match():
    a = Label("tenant", attrs=(("tenant", "acme"),))
    assert a.matches("tenant=acme")
    assert not a.matches("tenant=globex")


def test_label_set_join_meet():
    a = Label("pii"); b = Label("secret", level="secret"); c = Label("public", level="public")
    s1 = LabelSet({a, b})
    s2 = LabelSet({b, c})
    assert (s1 | s2).names() == {"pii", "secret", "public"}
    assert s1.meet(s2).names() == {"secret"}


def test_lattice_flows_to_partial_order():
    lat = Lattice()
    pii = lat.register(Label("pii", level="confidential"))
    public = lat.register(Label("public", level="public"))
    secret = lat.register(Label("secret", level="secret"))
    assert lat.flows_to(public, pii)
    assert lat.flows_to(pii, secret)
    assert not lat.flows_to(secret, public)


def test_lattice_register_conflict():
    lat = Lattice()
    lat.register(Label("pii", level="confidential"))
    with pytest.raises(ValueError):
        lat.register(Label("pii", level="public"))
