"""Markdown diff table for PR comments comparing two SARIF baselines.

This module formats a PR comment body that shows the **delta** between
a *before* SARIF (e.g. the base branch) and an *after* SARIF (e.g. the
PR branch):

* **New violations** — findings in *after* that are not in *before*.
* **Resolved violations** — findings in *before* that are absent from *after*.
* **Unchanged violations** — findings present in both (optional section).

Entry-point::

    from flowwarden.ci.pr_diff_comment import format_diff_comment

    md = format_diff_comment(before_sarif, after_sarif)
    Path("pr_comment.md").write_text(md)
"""
from __future__ import annotations

from typing import Any

from .sarif import fingerprint_result, iter_results, add_partial_fingerprints

_PR_DIFF_MARKER = "<!-- flowwarden-pr-diff-comment -->"

_LEVEL_ICON: dict[str, str] = {
    "error": "🔴",
    "warning": "🟡",
    "note": "🔵",
}


def _index_sarif(sarif: dict) -> dict[str, dict[str, Any]]:
    """Return ``{fingerprint: result}`` for every result in a SARIF."""
    sarif = add_partial_fingerprints(sarif)
    index: dict[str, dict[str, Any]] = {}
    for r in iter_results(sarif):
        fp = (r.get("partialFingerprints") or {}).get("flowwardenV1", "")
        if fp:
            index[fp] = r
    return index


def _result_row(result: dict[str, Any]) -> str:
    """Format one SARIF result as a Markdown table row."""
    rule = result.get("ruleId", "FW?")
    lvl = result.get("level") or "warning"
    icon = _LEVEL_ICON.get(lvl, "•")
    locs = result.get("locations") or []
    uri = ""
    line = 0
    if locs:
        pl = locs[0].get("physicalLocation") or {}
        uri = (pl.get("artifactLocation") or {}).get("uri", "") or ""
        line = (pl.get("region") or {}).get("startLine", 0) or 0
    loc = f"`{uri}:{line}`" if uri else "—"
    msg = (result.get("message") or {}).get("text", "") or ""
    return f"| {icon} | `{rule}` | {loc} | {msg} |"


def format_diff_comment(
    before_sarif: dict,
    after_sarif: dict,
    *,
    show_unchanged: bool = False,
) -> str:
    """Return a Markdown body summarising new and resolved violations.

    Parameters
    ----------
    before_sarif:
        SARIF from the base branch (or previous pipeline run).
    after_sarif:
        SARIF from the PR branch (or current pipeline run).
    show_unchanged:
        If *True*, also emit a collapsible section for unchanged findings.
    """
    before = _index_sarif(before_sarif)
    after = _index_sarif(after_sarif)

    new_fps = sorted(set(after) - set(before))
    resolved_fps = sorted(set(before) - set(after))
    unchanged_fps = sorted(set(before) & set(after))

    new_results = [after[fp] for fp in new_fps]
    resolved_results = [before[fp] for fp in resolved_fps]
    unchanged_results = [after[fp] for fp in unchanged_fps]

    lines: list[str] = [_PR_DIFF_MARKER, "## flowwarden — policy diff", ""]

    # Summary line
    parts = []
    if new_results:
        parts.append(f"**{len(new_results)} new** 🔴")
    if resolved_results:
        parts.append(f"**{len(resolved_results)} resolved** ✅")
    if not new_results and not resolved_results:
        parts.append("no change in violations")
    unchanged_note = f" ({len(unchanged_results)} unchanged)" if unchanged_results else ""
    lines.append(", ".join(parts) + unchanged_note)
    lines.append("")

    _TABLE_HEADER = (
        "| | Rule | Location | Message |\n"
        "|---|---|---|---|"
    )

    if new_results:
        lines.append("### 🔴 New violations")
        lines.append("")
        lines.append(_TABLE_HEADER)
        for r in new_results:
            lines.append(_result_row(r))
        lines.append("")

    if resolved_results:
        lines.append("### ✅ Resolved violations")
        lines.append("")
        lines.append(_TABLE_HEADER)
        for r in resolved_results:
            lines.append(_result_row(r))
        lines.append("")

    if show_unchanged and unchanged_results:
        lines.append("<details>")
        lines.append(f"<summary>Unchanged violations ({len(unchanged_results)})</summary>")
        lines.append("")
        lines.append(_TABLE_HEADER)
        for r in unchanged_results:
            lines.append(_result_row(r))
        lines.append("")
        lines.append("</details>")
        lines.append("")

    return "\n".join(lines) + "\n"


def diff_stats(before_sarif: dict, after_sarif: dict) -> dict[str, int]:
    """Return a machine-readable ``{new, resolved, unchanged}`` count dict."""
    before = _index_sarif(before_sarif)
    after = _index_sarif(after_sarif)
    return {
        "new": len(set(after) - set(before)),
        "resolved": len(set(before) - set(after)),
        "unchanged": len(set(before) & set(after)),
    }
