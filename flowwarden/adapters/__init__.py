"""Adapters that wrap external tool ecosystems into flowwarden ToolSpecs.

The README v0.1 spec calls out three target ecosystems:

* **OpenAI tools** — the dict schema attached to ``chat.completions``
  requests (``{"type": "function", "function": {"name", "description",
  "parameters"}}``), with a Python callable that implements it.
* **LangChain tools** — duck-typed ``BaseTool`` / ``StructuredTool``
  objects exposing ``.name``, ``.description``, and ``.invoke()`` /
  ``.run()`` / ``._run()``. We do NOT import langchain.
* **MCP servers** — a remote (or in-process) server exposing a
  ``list_tools()`` schema list plus a ``call_tool(name, arguments)``
  transport. We do NOT import any MCP SDK; we duck-type the contract
  so a stub server, ``mcp`` SDK client, or ``fastmcp`` server all
  work interchangeably.

Each adapter:

1. Builds a :class:`flowwarden.tools.ToolSpec` carrying the external
   tool's name, plus flowwarden ``returns=`` / ``accepts=`` label
   declarations supplied by the policy author.
2. Returns a Python callable that, when invoked inside an active
   ``AgentRun``, routes through ``current_run().invoke_tool(spec, ...)``
   so the policy DSL applies (FORBID / ALLOW / REDACT) and the
   provenance graph records the call.
3. Registers the spec in the global registry so static analysis and
   :func:`flowwarden.get_tool_registry` see external tools alongside
   ``@tool``-decorated Python tools.

Outside an ``AgentRun`` the wrapper falls through to the original
callable, so adapter-wrapped tools remain usable in unit tests that
don't install a flowwarden policy.
"""
from __future__ import annotations

from .openai import (
    OpenAIToolBinding,
    wrap_openai_tool,
    wrap_openai_tools,
    discover_openai_tools,
)
from .langchain import (
    LangChainToolBinding,
    wrap_langchain_tool,
    wrap_langchain_tools,
)
from .mcp import (
    MCPToolBinding,
    wrap_mcp_server,
    wrap_mcp_tool,
)
from .crewai import (
    CrewAIToolBinding,
    wrap_crewai_tool,
    wrap_crewai_tools,
    wrap_crewai_agent,
)
from .autogen import (
    AutoGenToolBinding,
    wrap_autogen_tool,
    wrap_autogen_tools,
    wrap_autogen_agent,
)
from .llm import (
    LLMShim,
    wrap_openai_llm,
    wrap_anthropic_llm,
    wrap_bedrock_llm,
    wrap_vllm_llm,
)

__all__ = [
    "OpenAIToolBinding",
    "wrap_openai_tool",
    "wrap_openai_tools",
    "discover_openai_tools",
    "LangChainToolBinding",
    "wrap_langchain_tool",
    "wrap_langchain_tools",
    "MCPToolBinding",
    "wrap_mcp_server",
    "wrap_mcp_tool",
    "CrewAIToolBinding",
    "wrap_crewai_tool",
    "wrap_crewai_tools",
    "wrap_crewai_agent",
    "AutoGenToolBinding",
    "wrap_autogen_tool",
    "wrap_autogen_tools",
    "wrap_autogen_agent",
    "LLMShim",
    "wrap_openai_llm",
    "wrap_anthropic_llm",
    "wrap_bedrock_llm",
    "wrap_vllm_llm",
]
