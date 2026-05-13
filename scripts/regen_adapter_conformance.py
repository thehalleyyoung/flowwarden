#!/usr/bin/env python3
"""Regenerate the adapter conformance section inside docs/cli-compatibility.md.

The section is bounded by HTML-comment markers::

    <!-- BEGIN ADAPTER CONFORMANCE -->
    …generated table…
    <!-- END ADAPTER CONFORMANCE -->

Usage::

    python scripts/regen_adapter_conformance.py          # rewrite in-place
    python scripts/regen_adapter_conformance.py --check  # exit non-zero if stale

The ``--check`` mode is wired into CI so any capability change that is not
reflected in the committed docs fails the build.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Allow running from the repo root without installing the package.
_REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO_ROOT))

from flowwarden.adapters._conformance import (  # noqa: E402
    ADAPTER_CONFORMANCE_MATRIX,
    CAPABILITY_COLUMNS,
    CAPABILITY_HEADERS,
    render_markdown_table,
)

_TARGET_DOC = _REPO_ROOT / "docs" / "cli-compatibility.md"
_BEGIN_MARKER = "<!-- BEGIN ADAPTER CONFORMANCE -->"
_END_MARKER = "<!-- END ADAPTER CONFORMANCE -->"


def _build_legend() -> str:
    """Build a capability key/legend block."""
    lines = [
        "### Capability key",
        "",
        "| Symbol | Meaning |",
        "|:---:|:---|",
        "| ✓ | Supported and tested |",
        "| ✗ | Not yet implemented (roadmap) |",
        "| — | Not applicable to this adapter type |",
        "",
    ]
    for col in CAPABILITY_COLUMNS:
        defn = _CAPABILITY_DEFINITIONS[col]
        lines.append(f"**{CAPABILITY_HEADERS[col]}**: {defn}")
        lines.append("")
    return "\n".join(lines)


_CAPABILITY_DEFINITIONS: dict[str, str] = {
    "tool_return_tagging": (
        "The adapter attaches the declared `returns=` label set to the tool's "
        "return value in the provenance graph when an `AgentRun` is active. "
        "Applies to tool adapters only."
    ),
    "marker_injection": (
        "The shim injects `<fw:span id=\"…\" labels=\"…\">…</fw:span>` markers "
        "into outbound prompts before they reach the model. "
        "Applies to LLM shims only."
    ),
    "marker_parse": (
        "The shim parses `<fw:span>` markers from model responses and "
        "propagates the recovered labels through the provenance graph. "
        "Applies to LLM shims only."
    ),
    "policy_enforcement": (
        "Raises `FlowViolation` before the underlying call completes whenever "
        "a `forbid` rule in the active policy fires."
    ),
    "streaming": (
        "Supports incremental streaming responses (SSE / async-generator). "
        "`✗` means the shim collects the complete response before returning; "
        "streaming interception is on the roadmap."
    ),
    "structured_errors": (
        "Policy-denial errors are structured `FlowViolation` instances "
        "carrying `rule`, `source`, `sink`, and `labels` fields — not plain "
        "`RuntimeError`. Note: adapter *setup* errors (bad schema etc.) are "
        "still `TypeError` / `ValueError`."
    ),
}


def _generate_section() -> str:
    """Return the full text that should appear between the begin/end markers."""
    adapter_count = len(ADAPTER_CONFORMANCE_MATRIX)
    tool_count = sum(1 for r in ADAPTER_CONFORMANCE_MATRIX if r.adapter_type == "tool")
    llm_count = sum(1 for r in ADAPTER_CONFORMANCE_MATRIX if r.adapter_type == "llm")

    header = (
        f"## § Adapter conformance matrix\n\n"
        f"This section is **auto-generated** from "
        f"`flowwarden/adapters/_conformance.py` by "
        f"`scripts/regen_adapter_conformance.py`. "
        f"Edit the source module and re-run the script; never edit this "
        f"block by hand.\n\n"
        f"flowwarden ships **{adapter_count} adapters** "
        f"({tool_count} tool-invocation + {llm_count} LLM-call shims), "
        f"each verified against the six runtime capabilities below.\n\n"
    )
    table = render_markdown_table()
    legend = "\n\n" + _build_legend()
    note = (
        "\n\nTo regenerate after editing `_conformance.py`:\n\n"
        "```bash\n"
        "python scripts/regen_adapter_conformance.py\n"
        "```\n\n"
        "CI enforces freshness via:\n\n"
        "```bash\n"
        "python scripts/regen_adapter_conformance.py --check\n"
        "```"
    )
    return header + table + legend + note


def _rewrite(doc_path: Path) -> tuple[str, str]:
    """Return ``(old_text, new_text)`` with the section regenerated."""
    old_text = doc_path.read_text(encoding="utf-8")
    new_section = _generate_section()
    new_block = f"{_BEGIN_MARKER}\n{new_section}\n{_END_MARKER}"

    if _BEGIN_MARKER in old_text and _END_MARKER in old_text:
        before = old_text[: old_text.index(_BEGIN_MARKER)]
        after = old_text[old_text.index(_END_MARKER) + len(_END_MARKER):]
        new_text = before + new_block + after
    else:
        # Append if no marker found (first run).
        new_text = old_text.rstrip("\n") + "\n\n" + new_block + "\n"

    return old_text, new_text


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help=(
            "Exit non-zero if the committed doc is out of date with "
            "_conformance.py. No files are modified."
        ),
    )
    parser.add_argument(
        "--doc",
        default=str(_TARGET_DOC),
        help="Path to the target Markdown doc (default: docs/cli-compatibility.md).",
    )
    args = parser.parse_args(argv)

    doc_path = Path(args.doc)
    if not doc_path.exists():
        print(f"error: {doc_path} not found", file=sys.stderr)
        return 1

    old_text, new_text = _rewrite(doc_path)

    if args.check:
        if old_text == new_text:
            print(f"ok: {doc_path} is up to date.")
            return 0
        print(
            f"FAIL: {doc_path} is stale.\n"
            "Run `python scripts/regen_adapter_conformance.py` to regenerate.",
            file=sys.stderr,
        )
        return 1

    if old_text != new_text:
        doc_path.write_text(new_text, encoding="utf-8")
        print(f"updated: {doc_path}")
    else:
        print(f"ok: {doc_path} already up to date.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
