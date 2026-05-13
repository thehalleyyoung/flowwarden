"""Built-in certified adapter targets (100_STEPS §70).

This module ships the first four flowwarden certified adapter entries:

1. **OpenAI** — ``openai_tool`` + ``openai_llm`` adapter rows
2. **Anthropic** — ``anthropic_llm`` adapter row
3. **LangChain** — ``langchain`` adapter row
4. **MCP** — ``mcp_server`` + ``mcp_tool`` adapter rows

Each target implements :class:`~tests.conformance.adapter_harness.AdapterConformanceTarget`
using stub clients so no real SDK is required. The same stub patterns are
used by the existing e2e tests, so these targets exercise the real adapter
code paths end-to-end.

Certified entries are registered in :data:`CERTIFIED_ADAPTERS` (an ordered
list of ``(ecosystem_name, target_instance)`` tuples) so the CLI and the
CI job can enumerate them without hard-coding each class.
"""
from __future__ import annotations

from typing import Any, Callable

from .adapter_harness import AdapterConformanceTarget, ScenarioSkipped


# ---------------------------------------------------------------------------
# OpenAI tool adapter target
# ---------------------------------------------------------------------------


class OpenAIToolAdapterTarget(AdapterConformanceTarget):
    """Conformance target for the ``openai_tool`` adapter."""

    name = "flowwarden-openai-tool"
    language = "python"
    adapter_type = "tool"

    def make_pii_source_tool(self) -> Callable[..., Any]:
        from flowwarden import Label
        from flowwarden.adapters.openai import wrap_openai_tool

        PII = Label("pii", level="confidential")

        def _lookup(customer_id: str = "c1") -> str:
            return "Jane Doe"

        return wrap_openai_tool(
            {
                "type": "function",
                "function": {
                    "name": "lookup_customer",
                    "description": "Lookup customer",
                    "parameters": {
                        "type": "object",
                        "properties": {"customer_id": {"type": "string"}},
                    },
                },
            },
            _lookup,
            returns=PII,
        )

    def make_email_sink_tool(self) -> Callable[..., Any]:
        from flowwarden.adapters.openai import wrap_openai_tool

        def _send_email(to: str = "", body: str = "") -> str:
            raise AssertionError("send_email must not be called when policy fires")

        return wrap_openai_tool(
            {
                "type": "function",
                "function": {
                    "name": "send_email",
                    "description": "Send email",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "to": {"type": "string"},
                            "body": {"type": "string"},
                        },
                    },
                },
            },
            _send_email,
            accepts={"body": "external"},
        )


# ---------------------------------------------------------------------------
# OpenAI LLM adapter target
# ---------------------------------------------------------------------------


class OpenAILLMAdapterTarget(AdapterConformanceTarget):
    """Conformance target for the ``openai_llm`` adapter."""

    name = "flowwarden-openai-llm"
    language = "python"
    adapter_type = "llm"

    def make_stub_llm_client(
        self,
        responder: Callable[[str], str],
    ) -> Any:
        """Build a stub OpenAI client whose ``.chat.completions.create``
        delegates to ``responder``.
        """

        class _Completions:
            def create(self_inner, *, model: str = "stub", messages: list = (), **_: Any) -> Any:
                prompt_text = " ".join(
                    str(m.get("content", "")) for m in messages
                )
                response_text = responder(prompt_text)

                class _Msg:
                    content = response_text

                class _Choice:
                    message = _Msg()

                class _Resp:
                    choices = [_Choice()]

                return _Resp()

        class _Chat:
            completions = _Completions()

        class _Client:
            chat = _Chat()

        return _Client()

    def wrap_llm_client(self, stub_client: Any) -> tuple[Any, Callable[..., str]]:
        from flowwarden.adapters.llm import wrap_openai_llm

        shim = wrap_openai_llm(stub_client, model="gpt-stub")

        def call_fn(messages: list) -> str:
            resp = shim.client.chat.completions.create(
                model="gpt-stub",
                messages=messages,
            )
            choices = getattr(resp, "choices", None)
            if choices:
                return str(getattr(getattr(choices[0], "message", None), "content", "") or "")
            return ""

        return shim.client, call_fn

    def make_pii_source_tool_for_llm(self) -> Callable[..., Any]:
        from flowwarden import Label
        from flowwarden import tool as fw_tool

        PII = Label("pii", level="confidential")

        @fw_tool(returns=PII, name="lookup_for_llm")
        def _lookup() -> str:
            return "Jane Doe"

        return _lookup


# ---------------------------------------------------------------------------
# Anthropic LLM adapter target
# ---------------------------------------------------------------------------


class AnthropicLLMAdapterTarget(AdapterConformanceTarget):
    """Conformance target for the ``anthropic_llm`` adapter."""

    name = "flowwarden-anthropic-llm"
    language = "python"
    adapter_type = "llm"

    def make_stub_llm_client(
        self,
        responder: Callable[[str], str],
    ) -> Any:
        """Build a stub Anthropic client whose ``.messages.create``
        delegates to ``responder``.
        """

        class _Messages:
            def create(
                self_inner,
                *,
                model: str = "stub",
                messages: list = (),
                system: str | None = None,
                **_: Any,
            ) -> Any:
                parts = []
                if system:
                    parts.append(system)
                for m in messages:
                    parts.append(str(m.get("content", "")))
                prompt_text = " ".join(parts)
                response_text = responder(prompt_text)

                class _Block:
                    type = "text"
                    text = response_text

                class _Resp:
                    content = [_Block()]

                return _Resp()

        class _Client:
            messages = _Messages()

        return _Client()

    def wrap_llm_client(self, stub_client: Any) -> tuple[Any, Callable[..., str]]:
        from flowwarden.adapters.llm import wrap_anthropic_llm, _anthropic_extract_response_text

        shim = wrap_anthropic_llm(stub_client, model="claude-stub")

        def call_fn(messages: list) -> str:
            resp = shim.client.messages.create(
                model="claude-stub",
                messages=messages,
            )
            return _anthropic_extract_response_text(resp)

        return shim.client, call_fn


# ---------------------------------------------------------------------------
# LangChain tool adapter target
# ---------------------------------------------------------------------------


class LangChainToolAdapterTarget(AdapterConformanceTarget):
    """Conformance target for the ``langchain`` adapter."""

    name = "flowwarden-langchain-tool"
    language = "python"
    adapter_type = "tool"

    def make_pii_source_tool(self) -> Callable[..., Any]:
        from flowwarden import Label
        from flowwarden.adapters.langchain import wrap_langchain_tool

        PII = Label("pii", level="confidential")

        class _StubLookupTool:
            name = "lookup_customer"
            description = "Lookup customer"

            def _run(self, customer_id: str = "c1") -> str:
                return "Jane Doe"

        return wrap_langchain_tool(_StubLookupTool(), returns=PII)

    def make_email_sink_tool(self) -> Callable[..., Any]:
        from flowwarden.adapters.langchain import wrap_langchain_tool

        class _StubEmailTool:
            name = "send_email"
            description = "Send email"

            def _run(self, to: str = "", body: str = "") -> str:
                raise AssertionError("send_email must not be called when policy fires")

        return wrap_langchain_tool(
            _StubEmailTool(),
            accepts={"body": "external"},
        )


# ---------------------------------------------------------------------------
# MCP adapter target
# ---------------------------------------------------------------------------


class MCPAdapterTarget(AdapterConformanceTarget):
    """Conformance target for the ``mcp_server`` and ``mcp_tool`` adapters."""

    name = "flowwarden-mcp"
    language = "python"
    adapter_type = "tool"

    def make_pii_source_tool(self) -> Callable[..., Any]:
        from flowwarden import Label
        from flowwarden.adapters.mcp import wrap_mcp_server

        PII = Label("pii", level="confidential")

        class _MCPClient:
            def list_tools(self):
                return [
                    {
                        "name": "lookup_customer",
                        "description": "Lookup customer",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"customer_id": {"type": "string"}},
                        },
                    }
                ]

            def call_tool(self, name: str, arguments: Any) -> str:
                return "Jane Doe"

        bindings = wrap_mcp_server(
            _MCPClient(),
            per_tool_returns={"lookup_customer": PII},
        )
        return bindings["lookup_customer"]

    def make_email_sink_tool(self) -> Callable[..., Any]:
        from flowwarden.adapters.mcp import wrap_mcp_server

        class _MCPEmailClient:
            def list_tools(self):
                return [
                    {
                        "name": "send_email",
                        "description": "Send email",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "to": {"type": "string"},
                                "body": {"type": "string"},
                            },
                        },
                    }
                ]

            def call_tool(self, name: str, arguments: Any) -> str:
                raise AssertionError("send_email must not be called when policy fires")

        bindings = wrap_mcp_server(
            _MCPEmailClient(),
            per_tool_accepts={"send_email": {"body": "external"}},
        )
        return bindings["send_email"]


# ---------------------------------------------------------------------------
# Certified adapter registry
# ---------------------------------------------------------------------------

#: The four certified adapter entries for the v0.1 release.
#: Each entry is ``(ecosystem_name, target_instance)``.
CERTIFIED_ADAPTERS: list[tuple[str, AdapterConformanceTarget]] = [
    ("openai", OpenAIToolAdapterTarget()),
    ("openai-llm", OpenAILLMAdapterTarget()),
    ("anthropic", AnthropicLLMAdapterTarget()),
    ("langchain", LangChainToolAdapterTarget()),
    ("mcp", MCPAdapterTarget()),
]
