"""Tests for the typed ``ToolResult`` passed to ``returns=`` callables."""
from __future__ import annotations

import pytest

import flowwarden
from flowwarden import Label, LabelSet, ToolResult, tool
from flowwarden.tools import clear_registry


PII = Label.from_str("pii")
SECRET = Label.from_str("secret")


@pytest.fixture(autouse=True)
def _registry():
    clear_registry()
    yield
    clear_registry()


def test_tool_result_exported_from_top_level():
    assert flowwarden.ToolResult is ToolResult


def test_returns_callable_arity_one_receives_tool_result():
    captured: list[ToolResult] = []

    def deriver(tr: ToolResult) -> Label:
        captured.append(tr)
        return PII

    @tool(returns=deriver)
    def lookup(customer_id: int, *, region: str = "us") -> dict:
        return {"id": customer_id, "region": region}

    spec = lookup.__flowwarden_tool__
    out = spec.labels_for_result((7,), {"region": "eu"}, {"id": 7, "region": "eu"})
    assert out == LabelSet({PII})

    assert len(captured) == 1
    tr = captured[0]
    assert tr.args == (7,)
    assert tr.kwargs == {"region": "eu"}
    assert tr.result == {"id": 7, "region": "eu"}
    # bound_signature provides name-based argument access
    assert tr.bound_signature is not None
    assert tr.bound_signature.arguments["customer_id"] == 7
    assert tr.bound_signature.arguments["region"] == "eu"


def test_tool_result_supports_keyed_access():
    seen: list[dict] = []

    def deriver(tr: ToolResult):
        seen.append({"args": tr["args"], "kwargs": tr["kwargs"], "result": tr["result"]})
        return [PII] if tr["result"].get("ssn") else []

    @tool(returns=deriver)
    def fetch(uid: int):
        return {}

    spec = fetch.__flowwarden_tool__
    labels = spec.labels_for_result((1,), {}, {"ssn": "123"})
    assert labels == LabelSet({PII})
    empty = spec.labels_for_result((2,), {}, {"name": "alice"})
    assert empty == LabelSet()

    assert seen[0] == {"args": (1,), "kwargs": {}, "result": {"ssn": "123"}}


def test_tool_result_is_a_mapping():
    tr = ToolResult(args=(1, 2), kwargs={"k": "v"}, result="r")
    assert dict(tr) == {"args": (1, 2), "kwargs": {"k": "v"}, "result": "r", "bound_signature": None}
    assert set(tr.keys()) == {"args", "kwargs", "result", "bound_signature"}
    assert tr["args"] == (1, 2)
    assert tr["bound_signature"] is None
    with pytest.raises(KeyError):
        _ = tr["nope"]


def test_tool_result_kwargs_view_is_read_only_and_isolated():
    """Mutations on the live kwargs dict must not leak into the ToolResult.

    The kwargs surfaced on ``ToolResult`` should be a read-only snapshot
    so user callables can't accidentally corrupt the live invocation.
    """
    captured: dict = {}

    def deriver(tr: ToolResult):
        captured["kwargs"] = tr.kwargs
        with pytest.raises(TypeError):
            tr.kwargs["mutated"] = True  # read-only mapping
        return PII

    @tool(returns=deriver)
    def fetch(uid, **opts):
        return None

    live_kwargs = {"region": "us"}
    spec = fetch.__flowwarden_tool__
    spec.labels_for_result((1,), live_kwargs, None)

    live_kwargs["region"] = "eu"
    assert captured["kwargs"]["region"] == "us"


def test_returns_callable_three_arg_still_supported_for_back_compat():
    @tool(returns=lambda args, kwargs, result: PII if kwargs.get("flag") else [])
    def fetch(uid, *, flag=False):
        return None

    spec = fetch.__flowwarden_tool__
    assert spec.labels_for_result((1,), {"flag": True}, None) == LabelSet({PII})
    assert spec.labels_for_result((1,), {"flag": False}, None) == LabelSet()


def test_returns_callable_two_arg_still_supported_for_back_compat():
    @tool(returns=lambda args, result: PII if result else [])
    def fetch(uid):
        return None

    spec = fetch.__flowwarden_tool__
    assert spec.labels_for_result((1,), {}, "x") == LabelSet({PII})
    assert spec.labels_for_result((1,), {}, None) == LabelSet()


def test_tool_result_frozen():
    tr = ToolResult(args=(), kwargs={}, result=None)
    with pytest.raises(Exception):
        tr.args = (1,)  # type: ignore[misc]


def test_tool_result_bound_signature_keyed_access():
    """bound_signature is accessible via both attribute and mapping access."""
    captured: list[ToolResult] = []

    def deriver(tr: ToolResult) -> list[Label]:
        captured.append(tr)
        # Access an argument by name via bound_signature
        uid = tr.bound_signature.arguments["uid"]  # type: ignore[union-attr]
        return [PII] if str(uid).startswith("cust_") else []

    @tool(returns=deriver)
    def fetch(uid: str, *, flag: bool = False) -> dict:
        return {}

    spec = fetch.__flowwarden_tool__

    # Positional call → bound_signature resolves uid by name
    labels = spec.labels_for_result(("cust_007",), {}, {})
    assert labels == LabelSet({PII})

    # Key-style access works too
    assert captured[-1]["bound_signature"] is not None
    assert captured[-1]["bound_signature"].arguments["uid"] == "cust_007"

    # Default is applied by apply_defaults()
    assert captured[-1].bound_signature.arguments["flag"] is False


def test_tool_result_bound_signature_keyed_access_kwonly():
    """Keyword arguments are also accessible via bound_signature."""
    captured: list[ToolResult] = []

    def deriver(tr: ToolResult) -> list[Label]:
        captured.append(tr)
        return [SECRET] if tr.bound_signature.arguments.get("region") == "eu" else []  # type: ignore[union-attr]

    @tool(returns=deriver)
    def lookup(x: int, *, region: str = "us") -> str:
        return ""

    spec = lookup.__flowwarden_tool__

    labels = spec.labels_for_result((1,), {"region": "eu"}, "")
    assert labels == LabelSet({SECRET})

    labels_us = spec.labels_for_result((1,), {}, "")
    assert labels_us == LabelSet()


def test_tool_result_bound_signature_none_when_bind_fails():
    """bound_signature is None when args/kwargs don't match the signature."""

    def deriver(tr: ToolResult) -> list[Label]:
        return [PII] if tr.bound_signature is None else []

    @tool(returns=deriver)
    def strict(x: int, y: int) -> int:
        return x + y

    spec = strict.__flowwarden_tool__
    # Pass wrong number of args to trigger bind failure
    labels = spec.labels_for_result((1, 2, 3), {}, 6)
    # bound_signature is None, so deriver returns [PII]
    assert labels == LabelSet({PII})


def test_tool_result_bound_signature_none_for_direct_construction():
    """ToolResult can be constructed directly without bound_signature."""
    tr = ToolResult(args=(1,), kwargs={}, result="r")
    assert tr.bound_signature is None
    assert tr["bound_signature"] is None
    assert tr.get("bound_signature") is None
