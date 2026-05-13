"""Single source of truth for the adapter conformance matrix.

Each :class:`ConformanceRow` documents what a given flowwarden adapter
wrapper supports across the six runtime capabilities that the conformance
matrix tracks. The :data:`ADAPTER_CONFORMANCE_MATRIX` list is consumed by:

* :mod:`scripts.regen_adapter_conformance` — regenerates the
  ``<!-- BEGIN ADAPTER CONFORMANCE --> … <!-- END ADAPTER CONFORMANCE -->``
  block in ``docs/cli-compatibility.md``.
* :mod:`tests.test_adapter_conformance_matrix` — verifies structural
  integrity and that each "yes" claim is observable at runtime.

**Capability definitions:**

``tool_return_tagging``
    The adapter wraps tool invocations so that, when a flowwarden
    :class:`~flowwarden.runtime.AgentRun` is active, the declared ``returns=``
    label set is attached to the tool's return value in the provenance graph.
    Value is ``"n/a"`` for LLM shims (which wrap model calls, not tools).

``marker_injection``
    The adapter injects ``<fw:span id="…" labels="…">…</fw:span>`` markers
    into outbound prompts before they reach the model. Value is ``"n/a"`` for
    tool adapters (which do not generate prompts).

``marker_parse``
    The adapter parses ``<fw:span>`` markers from model responses and
    propagates the recovered labels through the provenance graph.  Value is
    ``"n/a"`` for tool adapters.

``policy_enforcement``
    The adapter enforces the active policy at sinks: when a rule fires, the
    adapter raises :class:`~flowwarden.errors.FlowViolation` before the
    underlying call completes.  All adapters that route through
    :meth:`~flowwarden.runtime.AgentRun.invoke_tool` or
    :meth:`~flowwarden.runtime.AgentRun.llm_call` inherit this automatically.

``streaming``
    The adapter supports incremental streaming responses (server-sent-event
    or async-generator shapes). ``"no"`` means the shim currently collects the
    complete response before returning; streaming support is roadmap.
    Value is ``"n/a"`` for tool adapters (whose results are always atomic).

``structured_errors``
    Policy-denial errors are raised as structured
    :class:`~flowwarden.errors.FlowViolation` instances carrying ``rule``,
    ``source``, ``sink``, and ``labels`` fields rather than plain
    ``RuntimeError``.  Adapter setup errors (e.g., bad schema shape) are
    ``TypeError`` / ``ValueError`` and are *not* structured.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

ConformanceStatus = Literal["yes", "no", "n/a"]

_STATUS_SYMBOL: dict[str, str] = {
    "yes": "✓",
    "no": "✗",
    "n/a": "—",
}


@dataclass(frozen=True)
class ConformanceRow:
    """Conformance record for one adapter wrapper.

    Attributes:
        adapter_id:       Machine-readable identifier (snake_case).
        display_name:     Human-readable name for the matrix heading.
        adapter_type:     ``"tool"`` for tool-invocation adapters;
                          ``"llm"``  for LLM-call shims.
        primary_wrap_fn:  Dotted import path of the primary public
                          ``wrap_*`` function that creates this adapter.
        tool_return_tagging: See module docstring.
        marker_injection:    See module docstring.
        marker_parse:        See module docstring.
        policy_enforcement:  See module docstring.
        streaming:           See module docstring.
        structured_errors:   See module docstring.
        notes:            Optional free-text clarifications.
    """

    adapter_id: str
    display_name: str
    adapter_type: Literal["tool", "llm"]
    primary_wrap_fn: str

    tool_return_tagging: ConformanceStatus
    marker_injection: ConformanceStatus
    marker_parse: ConformanceStatus
    policy_enforcement: ConformanceStatus
    streaming: ConformanceStatus
    structured_errors: ConformanceStatus

    notes: str = ""


#: The canonical conformance matrix — one row per adapter wrapper.
#: Update this list (and rerun ``scripts/regen_adapter_conformance.py``)
#: whenever an adapter's capabilities change.
ADAPTER_CONFORMANCE_MATRIX: list[ConformanceRow] = [
    # ------------------------------------------------------------------
    # Tool adapters
    # ------------------------------------------------------------------
    ConformanceRow(
        adapter_id="openai_tool",
        display_name="OpenAI tool",
        adapter_type="tool",
        primary_wrap_fn="flowwarden.adapters.openai.wrap_openai_tool",
        tool_return_tagging="yes",
        marker_injection="n/a",
        marker_parse="n/a",
        policy_enforcement="yes",
        streaming="n/a",
        structured_errors="yes",
        notes="Supports dispatch_tool_call() for direct wire-format dispatch.",
    ),
    ConformanceRow(
        adapter_id="langchain",
        display_name="LangChain tool",
        adapter_type="tool",
        primary_wrap_fn="flowwarden.adapters.langchain.wrap_langchain_tool",
        tool_return_tagging="yes",
        marker_injection="n/a",
        marker_parse="n/a",
        policy_enforcement="yes",
        streaming="n/a",
        structured_errors="yes",
        notes="Duck-typed; works with BaseTool, StructuredTool, and plain callables.",
    ),
    ConformanceRow(
        adapter_id="mcp_server",
        display_name="MCP server",
        adapter_type="tool",
        primary_wrap_fn="flowwarden.adapters.mcp.wrap_mcp_server",
        tool_return_tagging="yes",
        marker_injection="n/a",
        marker_parse="n/a",
        policy_enforcement="yes",
        streaming="n/a",
        structured_errors="yes",
        notes="Async call_tool() is driven synchronously via asyncio.run.",
    ),
    ConformanceRow(
        adapter_id="mcp_tool",
        display_name="MCP tool (single)",
        adapter_type="tool",
        primary_wrap_fn="flowwarden.adapters.mcp.wrap_mcp_tool",
        tool_return_tagging="yes",
        marker_injection="n/a",
        marker_parse="n/a",
        policy_enforcement="yes",
        streaming="n/a",
        structured_errors="yes",
        notes="Single-tool variant of wrap_mcp_server; same conformance.",
    ),
    ConformanceRow(
        adapter_id="crewai",
        display_name="CrewAI tool",
        adapter_type="tool",
        primary_wrap_fn="flowwarden.adapters.crewai.wrap_crewai_tool",
        tool_return_tagging="yes",
        marker_injection="n/a",
        marker_parse="n/a",
        policy_enforcement="yes",
        streaming="n/a",
        structured_errors="yes",
        notes="Supports BaseTool subclasses and @tool-decorated functions.",
    ),
    ConformanceRow(
        adapter_id="autogen",
        display_name="AutoGen tool",
        adapter_type="tool",
        primary_wrap_fn="flowwarden.adapters.autogen.wrap_autogen_tool",
        tool_return_tagging="yes",
        marker_injection="n/a",
        marker_parse="n/a",
        policy_enforcement="yes",
        streaming="n/a",
        structured_errors="yes",
        notes="Supports AutoGen 0.2 (pyautogen) and 0.4+ (autogen-core) shapes.",
    ),
    # ------------------------------------------------------------------
    # LLM shims
    # ------------------------------------------------------------------
    ConformanceRow(
        adapter_id="openai_llm",
        display_name="OpenAI chat completions",
        adapter_type="llm",
        primary_wrap_fn="flowwarden.adapters.llm.wrap_openai_llm",
        tool_return_tagging="n/a",
        marker_injection="yes",
        marker_parse="yes",
        policy_enforcement="yes",
        streaming="no",
        structured_errors="yes",
        notes=(
            "Wraps client.chat.completions.create(). "
            "Streaming (stream=True) is not yet intercepted; roadmap."
        ),
    ),
    ConformanceRow(
        adapter_id="anthropic_llm",
        display_name="Anthropic Messages",
        adapter_type="llm",
        primary_wrap_fn="flowwarden.adapters.llm.wrap_anthropic_llm",
        tool_return_tagging="n/a",
        marker_injection="yes",
        marker_parse="yes",
        policy_enforcement="yes",
        streaming="no",
        structured_errors="yes",
        notes=(
            "Wraps client.messages.create(). "
            "thinking blocks are extracted alongside text blocks."
        ),
    ),
    ConformanceRow(
        adapter_id="bedrock_llm",
        display_name="AWS Bedrock",
        adapter_type="llm",
        primary_wrap_fn="flowwarden.adapters.llm.wrap_bedrock_llm",
        tool_return_tagging="n/a",
        marker_injection="yes",
        marker_parse="yes",
        policy_enforcement="yes",
        streaming="no",
        structured_errors="yes",
        notes=(
            "Wraps client.invoke_model(). "
            "Supports Claude-on-Bedrock, Titan, and generic prompt/completion shapes."
        ),
    ),
    ConformanceRow(
        adapter_id="vllm_llm",
        display_name="vLLM (OpenAI-compatible)",
        adapter_type="llm",
        primary_wrap_fn="flowwarden.adapters.llm.wrap_vllm_llm",
        tool_return_tagging="n/a",
        marker_injection="yes",
        marker_parse="yes",
        policy_enforcement="yes",
        streaming="no",
        structured_errors="yes",
        notes=(
            "Alias of wrap_openai_llm with ecosystem='vllm' for provenance tagging."
        ),
    ),
]

#: Ordered list of capability column ids (for consistent table rendering).
CAPABILITY_COLUMNS: list[str] = [
    "tool_return_tagging",
    "marker_injection",
    "marker_parse",
    "policy_enforcement",
    "streaming",
    "structured_errors",
]

#: Human-readable headers for each capability column.
CAPABILITY_HEADERS: dict[str, str] = {
    "tool_return_tagging": "Tool-return tagging",
    "marker_injection": "Marker injection",
    "marker_parse": "Marker parse",
    "policy_enforcement": "Policy enforcement at sinks",
    "streaming": "Streaming",
    "structured_errors": "Structured errors",
}


def render_markdown_table() -> str:
    """Render the conformance matrix as a GitHub-flavoured Markdown table.

    Returns the table block as a single string (no trailing newline).
    """
    headers = ["Adapter", "Type"] + [CAPABILITY_HEADERS[c] for c in CAPABILITY_COLUMNS]
    sep = [":---"] + [":---"] + [":---:"] * len(CAPABILITY_COLUMNS)

    rows: list[list[str]] = []
    for row in ADAPTER_CONFORMANCE_MATRIX:
        cells = [row.display_name, row.adapter_type]
        for cap in CAPABILITY_COLUMNS:
            status: ConformanceStatus = getattr(row, cap)
            symbol = _STATUS_SYMBOL[status]
            cells.append(symbol)
        rows.append(cells)

    def _fmt_row(cells: list[str]) -> str:
        return "| " + " | ".join(cells) + " |"

    lines = [
        _fmt_row(headers),
        _fmt_row(sep),
    ]
    for cells in rows:
        lines.append(_fmt_row(cells))

    # Notes section (only non-empty notes).
    note_lines: list[str] = []
    for row in ADAPTER_CONFORMANCE_MATRIX:
        if row.notes:
            note_lines.append(f"**{row.display_name}**: {row.notes}")

    if note_lines:
        lines.append("")
        lines.append("**Notes:**")
        lines.append("")
        for note in note_lines:
            lines.append(f"- {note}")

    return "\n".join(lines)
