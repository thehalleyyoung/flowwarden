"""GitHub Actions / GitLab CI integration helpers.

* :func:`to_workflow_commands` — emit GitHub Actions workflow
  commands (``::error file=...,line=...::message``) so violations show
  up as in-line annotations on the PR's Files Changed view.
* :func:`to_step_summary` — render a markdown table suitable for
  ``$GITHUB_STEP_SUMMARY``.
* :func:`to_pr_comment` — render a richer markdown body suitable for
  posting as a PR comment (e.g. by
  ``actions/github-script`` or ``marocchino/sticky-pull-request-comment``).
* :func:`to_gitlab_codequality` — convert the SARIF results to the
  Code Climate JSON schema GitLab CI's Code Quality widget reads.
* :data:`ACTION_YML` — composite GitHub Action manifest.
* :data:`GITLAB_CI_YML` — GitLab CI snippet.
"""
from __future__ import annotations

import hashlib
import importlib.resources as _resources
from typing import Iterable

from .sarif import iter_results, summarise


# ---------------------------------------------------------------------------
# GitHub workflow commands
# ---------------------------------------------------------------------------


_WORKFLOW_LEVELS = {
    "error": "error",
    "warning": "warning",
    "note": "notice",  # GitHub uses 'notice', not 'note'
}


def _escape_workflow_data(s: str) -> str:
    # https://docs.github.com/actions/reference/workflow-commands-for-github-actions
    return (
        s.replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
    )


def _escape_workflow_property(s: str) -> str:
    return (
        _escape_workflow_data(s)
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def to_workflow_commands(sarif: dict) -> list[str]:
    """Emit one GitHub Actions workflow command per SARIF result.

    Suitable for printing to stdout from inside a workflow step. Each
    line looks like::

        ::error file=src/x.py,line=42,title=FW0010::PII -> send_email
    """
    cmds: list[str] = []
    for r in iter_results(sarif):
        lvl_in = r.get("level") or "warning"
        cmd_kind = _WORKFLOW_LEVELS.get(lvl_in, "warning")
        locs = r.get("locations") or []
        uri = ""
        line = 0
        if locs:
            pl = locs[0].get("physicalLocation") or {}
            uri = (pl.get("artifactLocation") or {}).get("uri", "") or ""
            line = (pl.get("region") or {}).get("startLine", 0) or 0
        rid = r.get("ruleId", "FW")
        msg = (r.get("message") or {}).get("text", "")
        props = []
        if uri:
            props.append(f"file={_escape_workflow_property(uri)}")
        if line:
            props.append(f"line={int(line)}")
        props.append(f"title={_escape_workflow_property(rid)}")
        cmds.append(
            f"::{cmd_kind} {','.join(props)}::{_escape_workflow_data(msg)}"
        )
    return cmds


# ---------------------------------------------------------------------------
# Markdown renderers
# ---------------------------------------------------------------------------


_LEVEL_ICON = {"error": "🛑", "warning": "⚠️", "note": "ℹ️"}


def to_step_summary(sarif: dict) -> str:
    """Compact markdown table for GitHub's job step summary."""
    summary = summarise(sarif)
    total = summary["total"]
    by_level = summary["by_level"]

    lines: list[str] = []
    lines.append("# flowwarden CI report")
    lines.append("")
    lines.append(
        f"**Total findings:** {total}  •  "
        f"errors: {by_level['error']}  •  "
        f"warnings: {by_level['warning']}  •  "
        f"notes: {by_level['note']}"
    )
    if summary["new"] or summary["unchanged"]:
        lines.append(
            f"**Baseline:** new {summary['new']} • "
            f"unchanged {summary['unchanged']}"
        )
    lines.append("")
    lines.append("| Sev | Rule | File:Line | Message |")
    lines.append("| --- | ---- | --------- | ------- |")
    for r in iter_results(sarif):
        lvl = r.get("level") or "warning"
        icon = _LEVEL_ICON.get(lvl, "•")
        rid = r.get("ruleId", "")
        locs = r.get("locations") or []
        uri = ""
        line = 0
        if locs:
            pl = locs[0].get("physicalLocation") or {}
            uri = (pl.get("artifactLocation") or {}).get("uri", "") or ""
            line = (pl.get("region") or {}).get("startLine", 0) or 0
        msg = (r.get("message") or {}).get("text", "")
        msg = msg.replace("|", "\\|").replace("\n", " ")
        loc = f"`{uri}:{line}`" if uri else "—"
        lines.append(f"| {icon} {lvl} | `{rid}` | {loc} | {msg} |")
    return "\n".join(lines) + "\n"


_PR_COMMENT_MARKER = "<!-- flowwarden-ci-comment -->"


def to_pr_comment(sarif: dict, *, repo: str | None = None) -> str:
    """Render a markdown body suitable for a sticky PR comment.

    Includes a hidden HTML-comment marker so a sticky-comment action
    can find and edit the same comment on each push instead of
    spamming the PR.
    """
    summary = summarise(sarif)
    total = summary["total"]
    by_level = summary["by_level"]
    out = [_PR_COMMENT_MARKER, "## flowwarden — dataflow policy report", ""]
    if total == 0:
        out.append("✅ **No policy violations detected.**")
        return "\n".join(out) + "\n"

    out.append(
        f"Found **{total}** finding(s): "
        f"{by_level['error']} error / {by_level['warning']} warning / "
        f"{by_level['note']} note"
    )
    if summary["new"] or summary["unchanged"]:
        out.append("")
        out.append(
            f"Compared to baseline: **{summary['new']} new**, "
            f"{summary['unchanged']} unchanged."
        )
    out.append("")

    by_rule: dict[str, list[dict]] = {}
    for r in iter_results(sarif):
        by_rule.setdefault(r.get("ruleId", "FW"), []).append(r)

    for rid in sorted(by_rule):
        rs = by_rule[rid]
        out.append(f"### `{rid}` — {len(rs)} finding(s)")
        for r in rs:
            lvl = r.get("level") or "warning"
            icon = _LEVEL_ICON.get(lvl, "•")
            locs = r.get("locations") or []
            uri = ""
            line = 0
            if locs:
                pl = locs[0].get("physicalLocation") or {}
                uri = (pl.get("artifactLocation") or {}).get("uri", "") or ""
                line = (pl.get("region") or {}).get("startLine", 0) or 0
            msg = (r.get("message") or {}).get("text", "")
            state = r.get("baselineState")
            tag = " **(new)**" if state == "new" else ""
            loc = f"`{uri}:{line}`" if uri else ""
            out.append(f"- {icon} {loc} — {msg}{tag}")
        out.append("")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# GitLab Code Quality
# ---------------------------------------------------------------------------


_GITLAB_SEVERITY = {
    "error": "major",
    "warning": "minor",
    "note": "info",
}


def to_gitlab_codequality(sarif: dict) -> list[dict]:
    """Convert SARIF results to the GitLab Code Climate JSON schema.

    See https://docs.gitlab.com/ee/ci/testing/code_quality.html . Each
    issue must have a stable ``fingerprint`` so the GitLab MR widget
    can dedupe across pipelines; we reuse the SARIF fingerprint when
    present, else compute one on the fly.
    """
    out: list[dict] = []
    for r in iter_results(sarif):
        locs = r.get("locations") or []
        path = ""
        line = 1
        if locs:
            pl = locs[0].get("physicalLocation") or {}
            path = (pl.get("artifactLocation") or {}).get("uri", "") or ""
            line = (pl.get("region") or {}).get("startLine", 1) or 1
        msg = (r.get("message") or {}).get("text", "")
        rid = r.get("ruleId", "FW")
        lvl = r.get("level") or "warning"
        fp = (r.get("partialFingerprints") or {}).get("flowwardenV1")
        if not fp:
            raw = f"{rid}|{path}|{line}|{msg}".encode()
            fp = hashlib.sha256(raw).hexdigest()[:16]
        out.append(
            {
                "description": msg,
                "check_name": rid,
                "fingerprint": fp,
                "severity": _GITLAB_SEVERITY.get(lvl, "minor"),
                "location": {
                    "path": path,
                    "lines": {"begin": int(line)},
                },
            }
        )
    return out


# ---------------------------------------------------------------------------
# Bundled templates
# ---------------------------------------------------------------------------


def _read_template(name: str) -> str:
    return (_resources.files(__package__) / "templates" / name).read_text(
        encoding="utf-8"
    )


ACTION_YML: str = _read_template("action.yml")
GITLAB_CI_YML: str = _read_template("gitlab-ci.yml")


__all__ = [
    "ACTION_YML",
    "GITLAB_CI_YML",
    "to_workflow_commands",
    "to_step_summary",
    "to_pr_comment",
    "to_gitlab_codequality",
]
