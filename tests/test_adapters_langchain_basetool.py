"""Comprehensive tests for the LangChain ``BaseTool.invoke`` shim.

Targets task #61: shimming the full BaseTool surface — ``invoke`` /
``ainvoke`` / ``run`` / ``arun`` / ``_run`` / ``_arun``, ``args_schema``
validation, and transport kwargs (``config``, ``callbacks``, ``tags``,
``metadata``) — with policy enforcement preserved across each path.
"""
from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any, Mapping

import pytest

from flowwarden import (
    FlowViolation,
    Label,
    install,
    wrap_langchain_tool,
)
from flowwarden.adapters import LangChainToolBinding
from flowwarden.tools import clear_registry, get_tool_registry


PII = Label("pii", level="confidential")


def _policy() -> str:
    return (Path(__file__).parent / "fixtures" / "policy.fw").read_text(encoding="utf-8")


@pytest.fixture(autouse=True)
def _isolate_registry():
    clear_registry()
    yield
    clear_registry()


# ---------------------------------------------------------------------------
# .invoke(input, config=None) -- the canonical BaseTool surface
# ---------------------------------------------------------------------------

class _SyncInvokeTool:
    name = "lookup"
    description = "look up customer"

    def __init__(self) -> None:
        self.last_config: Any = None

    def invoke(self, payload, config=None):
        self.last_config = config
        if isinstance(payload, str):
            payload = {"customer_id": payload}
        return f"Customer {payload['customer_id']}: ssn 123-45-6789"


def test_invoke_accepts_dict_positional():
    raw = _SyncInvokeTool()
    binding = wrap_langchain_tool(raw, returns=PII)
    assert binding({"customer_id": "c-1"}).startswith("Customer c-1")
    assert raw.last_config is None


def test_invoke_accepts_string_positional():
    raw = _SyncInvokeTool()
    binding = wrap_langchain_tool(raw, returns=PII)
    assert "c-2" in binding("c-2")


def test_invoke_accepts_flat_kwargs():
    raw = _SyncInvokeTool()
    binding = wrap_langchain_tool(raw, returns=PII)
    assert binding(customer_id="c-3").startswith("Customer c-3")


def test_invoke_forwards_config_kwarg_separately():
    raw = _SyncInvokeTool()
    binding = wrap_langchain_tool(raw, returns=PII)
    cfg = {"tags": ["a"], "callbacks": []}
    out = binding(customer_id="c-4", config=cfg)
    # config must reach the underlying invoke as the second positional,
    # NOT be folded into the input payload.
    assert raw.last_config is cfg
    assert "c-4" in out


def test_binding_metadata_records_chosen_method():
    binding = wrap_langchain_tool(_SyncInvokeTool(), returns=PII)
    assert binding.method_name == "invoke"
    assert binding.is_async_native is False
    reg = get_tool_registry()
    attrs = reg["lookup"].accepts["__attrs__"]
    assert attrs["langchain_method"] == "invoke"
    assert attrs["langchain_async_native"] is False
    assert attrs["adapter_source"] == "langchain"


# ---------------------------------------------------------------------------
# Async paths: ainvoke / arun / _arun
# ---------------------------------------------------------------------------

class _AsyncInvokeTool:
    name = "alookup"
    description = "async lookup"

    async def ainvoke(self, payload, config=None):
        await asyncio.sleep(0)
        if isinstance(payload, str):
            payload = {"customer_id": payload}
        return f"Customer {payload['customer_id']}: ssn 999-99-9999"


def test_async_only_tool_callable_synchronously():
    binding = wrap_langchain_tool(_AsyncInvokeTool(), returns=PII)
    assert binding.method_name == "ainvoke"
    assert binding.is_async_native is True
    out = binding(customer_id="c-5")
    assert "c-5" in out


def test_async_only_tool_callable_via_ainvoke():
    binding = wrap_langchain_tool(_AsyncInvokeTool(), returns=PII)

    async def _go():
        return await binding.ainvoke(customer_id="c-6")

    out = asyncio.run(_go())
    assert "c-6" in out


class _SyncWithAsyncSibling:
    """BaseTool that defines BOTH sync invoke and async ainvoke."""

    name = "dual"
    description = "dual"

    def invoke(self, payload, config=None):
        return f"sync:{payload}"

    async def ainvoke(self, payload, config=None):
        await asyncio.sleep(0)
        return f"async:{payload}"


def test_dual_method_prefers_sync_for_sync_call():
    binding = wrap_langchain_tool(_SyncWithAsyncSibling())
    assert binding.method_name == "invoke"
    assert binding.is_async_native is True  # async sibling exists
    assert binding("hello").startswith("sync:")


def test_dual_method_routes_ainvoke_through_async_path_outside_run():
    binding = wrap_langchain_tool(_SyncWithAsyncSibling())

    async def _go():
        return await binding.ainvoke("hello")

    assert asyncio.run(_go()).startswith("async:")


# ---------------------------------------------------------------------------
# .run / _run paths
# ---------------------------------------------------------------------------

class _RunOnlyTool:
    name = "runner"
    description = "run only"

    def run(self, tool_input, **transport):
        if isinstance(tool_input, Mapping):
            return f"ran({tool_input.get('x')})"
        return f"ran({tool_input})"


class _RunUnderscoreTool:
    name = "underscore"
    description = "underscore"

    def _run(self, x, y):
        return x + y


def test_run_method_used_when_invoke_missing():
    binding = wrap_langchain_tool(_RunOnlyTool())
    assert binding.method_name == "run"
    assert binding(x=1) == "ran(1)"
    assert binding("scalar") == "ran(scalar)"


def test_underscore_run_supports_native_kwargs():
    binding = wrap_langchain_tool(_RunUnderscoreTool())
    assert binding.method_name == "_run"
    assert binding(x=2, y=3) == 5


# ---------------------------------------------------------------------------
# args_schema validation (duck-typed, no pydantic dependency)
# ---------------------------------------------------------------------------

class _SchemaModel:
    """Minimal pydantic-shaped validator."""

    def __init__(self, **data):
        if "customer_id" not in data:
            raise ValueError("customer_id required")
        self.data = {"customer_id": str(data["customer_id"])}

    @classmethod
    def model_validate(cls, payload):
        return cls(**payload)

    def model_dump(self):
        return dict(self.data)

    @classmethod
    def model_json_schema(cls):
        return {
            "type": "object",
            "properties": {"customer_id": {"type": "string"}},
            "required": ["customer_id"],
        }


class _SchemaTool:
    name = "schema_tool"
    description = "schema-validated tool"
    args_schema = _SchemaModel

    def invoke(self, payload, config=None):
        # The schema must have stringified the id by the time we get it.
        assert isinstance(payload["customer_id"], str)
        return f"out:{payload['customer_id']}"


def test_args_schema_validates_and_normalises_payload():
    binding = wrap_langchain_tool(_SchemaTool())
    # Numeric input is normalised to string by the schema.
    assert binding(customer_id=42) == "out:42"
    # Schema is surfaced through binding.schema for downstream introspection.
    assert binding.schema["args_schema"]["type"] == "object"


def test_args_schema_rejects_missing_required_field():
    binding = wrap_langchain_tool(_SchemaTool())
    with pytest.raises(ValueError, match="customer_id required"):
        binding()


# ---------------------------------------------------------------------------
# Transport kwargs are stripped from the input payload
# ---------------------------------------------------------------------------

class _TransportProbe:
    name = "probe"
    description = "probe"

    def __init__(self) -> None:
        self.last_payload: Any = None

    def invoke(self, payload, config=None):
        self.last_payload = payload
        return "ok"


def test_transport_kwargs_never_leak_into_payload():
    raw = _TransportProbe()
    binding = wrap_langchain_tool(raw)
    binding(
        x=1,
        y=2,
        config={"tags": ["t"]},
        callbacks=[],
        tags=["t1"],
        metadata={"m": 1},
        run_name="r",
        run_id="42",
        verbose=True,
    )
    assert raw.last_payload == {"x": 1, "y": 2}


# ---------------------------------------------------------------------------
# Policy still fires across the BaseTool boundary
# ---------------------------------------------------------------------------

class _Email:
    name = "send_email"
    description = "send mail"

    def invoke(self, payload, config=None):
        return {"sent": True, "to": payload["to"]}


def test_policy_blocks_async_pii_through_basetool_invoke():
    lookup = wrap_langchain_tool(_AsyncInvokeTool(), returns=PII)
    sender = wrap_langchain_tool(
        _Email(), accepts={"to": "external", "body": "external"}
    )
    with install(_policy()) as run:
        record = lookup(customer_id="c-7")
        rewritten = run.llm_call(
            f"Email body: {record}",
            model="gpt-4o-2026-03",
            rewrite=lambda t: t,
        )
        with pytest.raises(FlowViolation):
            sender(to="x@example.com", body=rewritten)
    nodes = [n for n in run.graph.nodes if n.kind == "tool_call"]
    assert {n.name for n in nodes} == {"alookup", "send_email"}


# ---------------------------------------------------------------------------
# Negative: an object that exposes neither sync nor async methods
# ---------------------------------------------------------------------------

def test_unrunnable_object_raises_typeerror():
    class _Bad:
        name = "bad"
        description = "bad"

    with pytest.raises(TypeError, match="invoke"):
        wrap_langchain_tool(_Bad())


def test_anonymous_or_blank_name_rejected():
    class _Blank:
        name = "   "

        def invoke(self, p, config=None):
            return p

    with pytest.raises(ValueError, match="cannot determine name"):
        wrap_langchain_tool(_Blank())


# ---------------------------------------------------------------------------
# The binding type is what the v0.1 public API promises
# ---------------------------------------------------------------------------

def test_binding_is_public_type():
    binding = wrap_langchain_tool(_SyncInvokeTool())
    assert isinstance(binding, LangChainToolBinding)
    assert binding.name == "lookup"
    assert callable(binding.invoke)
    assert callable(binding.ainvoke)
