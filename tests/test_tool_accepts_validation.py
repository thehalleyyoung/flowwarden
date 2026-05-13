"""Regression tests for step #26 in docs/100_STEPS.md.

The ``@tool`` decorator must reject ``accepts={...}`` keys that do not
correspond to a real parameter of the decorated callable, raising a
``TypeError`` at decoration time so that typos surface as soon as the
module is imported rather than silently at runtime.
"""
from __future__ import annotations

import pytest

from flowwarden import tool
from flowwarden.labels import Label


PII = Label("pii")


def test_accepts_key_matching_param_is_accepted() -> None:
    @tool(accepts={"x": PII})
    def f(x):  # pragma: no cover - body unused
        return x

    assert hasattr(f, "__flowwarden_tool__")


def test_accepts_typo_raises_at_decoration_time() -> None:
    with pytest.raises(TypeError, match=r"unknown parameter"):
        @tool(accepts={"xx": PII})
        def f(x):  # pragma: no cover - never built
            return x


def test_accepts_typo_message_lists_known_parameters() -> None:
    with pytest.raises(TypeError) as exc:
        @tool(accepts={"recipient": PII})  # 'recpient' typo case below
        def send(to, body):  # pragma: no cover
            return None

    msg = str(exc.value)
    assert "'recipient'" in msg
    assert "to" in msg and "body" in msg


def test_accepts_var_keyword_allows_any_key() -> None:
    @tool(accepts={"anything": PII, "else": PII})
    def f(**kw):  # pragma: no cover
        return kw

    assert hasattr(f, "__flowwarden_tool__")


def test_accepts_var_positional_only_does_not_whitelist_arbitrary_keys() -> None:
    with pytest.raises(TypeError):
        @tool(accepts={"x": PII})
        def f(*args):  # pragma: no cover
            return args


def test_accepts_keyword_only_param_is_recognised() -> None:
    @tool(accepts={"y": PII})
    def f(x, *, y):  # pragma: no cover
        return (x, y)

    assert hasattr(f, "__flowwarden_tool__")


def test_accepts_empty_or_none_is_a_noop() -> None:
    @tool()
    def f(x):  # pragma: no cover
        return x

    @tool(accepts={})
    def g(x):  # pragma: no cover
        return x

    assert hasattr(f, "__flowwarden_tool__")
    assert hasattr(g, "__flowwarden_tool__")


def test_uninspectable_callable_does_not_raise() -> None:
    # ``print`` is a builtin whose signature inspect cannot reliably read
    # on every Python version; the validator must degrade gracefully
    # rather than crash decoration of opaque callables.
    decorated = tool(accepts={"sep": PII})(print)
    assert callable(decorated)


def test_dunder_metadata_keys_are_reserved_and_allowed() -> None:
    # ``__attrs__`` is used by adapters and the runtime to carry
    # tool-level metadata (tenant, adapter_source, …). Such reserved
    # ``__name__``-style keys must bypass parameter-name validation.
    @tool(accepts={"query": PII, "__attrs__": {"tenant": "acme"}})
    def search(query):  # pragma: no cover
        return query

    assert hasattr(search, "__flowwarden_tool__")
    assert search.__flowwarden_tool__.accepts["__attrs__"] == {"tenant": "acme"}
