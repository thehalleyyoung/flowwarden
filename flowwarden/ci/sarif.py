"""SARIF post-processing: fingerprints, baselining, severity gating.

The static analyser already emits SARIF 2.1.0
(:func:`flowwarden.static.to_sarif`). For CI consumption we need three
things on top of that:

1. **Stable per-result fingerprints.** SARIF `partialFingerprints` let
   downstream tools (GitHub Code Scanning, sarif-tools) deduplicate
   results across runs. We compute a fingerprint from the rule id,
   source/sink tools, label set, and source-file path — *not* the line
   number, so trivial code reflows don't churn the baseline.
2. **Baseline / diff.** A "baseline" is just the set of fingerprints
   we have *accepted* for now. ``diff_against_baseline`` annotates
   each result with ``baselineState`` (``new`` / ``unchanged`` /
   ``absent``) and optionally drops everything that isn't ``new``.
3. **Severity gating.** ``severity_filter`` keeps only results at or
   above a configured floor (note < warning < error).

These three primitives are what every "CI gate" recipe needs. The
:mod:`flowwarden.ci.github_action` module is built on top of them.
"""
from __future__ import annotations

import copy
import hashlib
import json
from typing import Iterable, Iterator


SARIF_LEVELS: tuple[str, ...] = ("note", "warning", "error")
_LEVEL_RANK = {lvl: i for i, lvl in enumerate(SARIF_LEVELS)}


# ---------------------------------------------------------------------------
# Iteration helpers
# ---------------------------------------------------------------------------


def iter_results(sarif: dict) -> Iterator[dict]:
    """Yield each result dict from every run in a SARIF document."""
    for run in sarif.get("runs", []) or []:
        for r in run.get("results", []) or []:
            yield r


def _result_uri(result: dict) -> str:
    locs = result.get("locations") or []
    if not locs:
        return ""
    pl = locs[0].get("physicalLocation") or {}
    return (pl.get("artifactLocation") or {}).get("uri", "") or ""


def _result_props(result: dict) -> dict:
    return result.get("properties") or {}


# ---------------------------------------------------------------------------
# Fingerprinting
# ---------------------------------------------------------------------------


def fingerprint_result(result: dict) -> str:
    """Return a stable fingerprint string for a SARIF result.

    Combines rule id, source/sink/sink_arg/labels (from properties),
    and the source-file URI. Deliberately **excludes** the line number
    so cosmetic edits don't churn the baseline. Two findings that
    differ only by where they appear in the same file collapse to the
    same fingerprint — which is what you want for an IFC violation
    where "the file ships PII to email" is the bug, not "line 42".
    """
    p = _result_props(result)
    parts = [
        result.get("ruleId", ""),
        _result_uri(result),
        str(p.get("source_tool", "")),
        str(p.get("sink_tool", "")),
        str(p.get("sink_arg", "")),
        ",".join(sorted(p.get("labels") or [])),
    ]
    raw = "|".join(parts).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def add_partial_fingerprints(sarif: dict) -> dict:
    """Annotate every result with ``partialFingerprints.flowwardenV1``.

    Returns a deep copy; the input is not mutated.
    """
    out = copy.deepcopy(sarif)
    for r in iter_results(out):
        fp = fingerprint_result(r)
        pf = r.setdefault("partialFingerprints", {})
        pf["flowwardenV1"] = fp
    return out


# ---------------------------------------------------------------------------
# Severity gating
# ---------------------------------------------------------------------------


def severity_filter(sarif: dict, min_level: str = "warning") -> dict:
    """Return a SARIF document keeping only results >= ``min_level``."""
    if min_level not in _LEVEL_RANK:
        raise ValueError(
            f"min_level must be one of {SARIF_LEVELS}, got {min_level!r}"
        )
    floor = _LEVEL_RANK[min_level]
    out = copy.deepcopy(sarif)
    for run in out.get("runs", []) or []:
        kept = []
        for r in run.get("results", []) or []:
            lvl = r.get("level") or "warning"
            if _LEVEL_RANK.get(lvl, 0) >= floor:
                kept.append(r)
        run["results"] = kept
    return out


# ---------------------------------------------------------------------------
# Baseline / diff
# ---------------------------------------------------------------------------


_BASELINE_VERSION = 1


def extract_baseline(sarif: dict) -> dict:
    """Build a baseline blob from the current SARIF.

    The baseline is just a deduplicated list of fingerprints (with a
    representative ruleId / message / uri for each, so a human can
    audit the baseline file in code review). It is intentionally
    JSON-stable — sort keys, sorted entries — so diffs against a
    checked-in baseline are minimal.
    """
    seen: dict[str, dict] = {}
    for r in iter_results(sarif):
        fp = fingerprint_result(r)
        if fp in seen:
            continue
        seen[fp] = {
            "fingerprint": fp,
            "ruleId": r.get("ruleId"),
            "level": r.get("level", "warning"),
            "uri": _result_uri(r),
            "message": (r.get("message") or {}).get("text", ""),
        }
    entries = sorted(seen.values(), key=lambda e: e["fingerprint"])
    return {
        "schema": "flowwarden-ci-baseline",
        "version": _BASELINE_VERSION,
        "tool": "flowwarden",
        "count": len(entries),
        "entries": entries,
    }


def _baseline_fingerprints(baseline: dict) -> set[str]:
    if not baseline:
        return set()
    if "entries" not in baseline:
        raise ValueError(
            "baseline does not look like a flowwarden CI baseline "
            "(missing 'entries' key)"
        )
    return {e["fingerprint"] for e in baseline.get("entries", [])}


def diff_against_baseline(
    sarif: dict,
    baseline: dict | None,
    *,
    only_new: bool = False,
) -> dict:
    """Annotate each SARIF result with ``baselineState`` from baseline.

    Each result gains:

      * ``baselineState``: ``"new"`` if its fingerprint is not in the
        baseline, otherwise ``"unchanged"``.
      * ``partialFingerprints.flowwardenV1`` (added if missing).

    A synthetic top-level ``properties.flowwardenBaseline`` summary is
    also attached to each run (``new_count`` / ``unchanged_count`` /
    ``absent_count``), where ``absent_count`` is the number of
    fingerprints present in the baseline but missing from the current
    SARIF (i.e. fixed findings).

    If ``only_new`` is true, results with ``baselineState ==
    "unchanged"`` are dropped from the output.
    """
    base_fps = _baseline_fingerprints(baseline) if baseline else set()
    out = add_partial_fingerprints(sarif)

    for run in out.get("runs", []) or []:
        kept: list[dict] = []
        new_c = 0
        unchanged_c = 0
        seen_fps: set[str] = set()
        for r in run.get("results", []) or []:
            fp = r.get("partialFingerprints", {}).get("flowwardenV1")
            seen_fps.add(fp)
            if fp in base_fps:
                r["baselineState"] = "unchanged"
                unchanged_c += 1
                if not only_new:
                    kept.append(r)
            else:
                r["baselineState"] = "new"
                new_c += 1
                kept.append(r)
        absent_c = len(base_fps - seen_fps)
        run["results"] = kept
        props = run.setdefault("properties", {})
        props["flowwardenBaseline"] = {
            "new_count": new_c,
            "unchanged_count": unchanged_c,
            "absent_count": absent_c,
            "baseline_total": len(base_fps),
        }
    return out


# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------


def summarise(sarif: dict) -> dict:
    """Cheap overview suitable for CI logs / exit-code decisions."""
    by_level: dict[str, int] = {lvl: 0 for lvl in SARIF_LEVELS}
    by_rule: dict[str, int] = {}
    new_count = 0
    unchanged_count = 0
    total = 0
    for r in iter_results(sarif):
        total += 1
        lvl = r.get("level") or "warning"
        if lvl in by_level:
            by_level[lvl] += 1
        rid = r.get("ruleId", "")
        by_rule[rid] = by_rule.get(rid, 0) + 1
        st = r.get("baselineState")
        if st == "new":
            new_count += 1
        elif st == "unchanged":
            unchanged_count += 1
    return {
        "total": total,
        "by_level": by_level,
        "by_rule": dict(sorted(by_rule.items())),
        "new": new_count,
        "unchanged": unchanged_count,
    }


__all__ = [
    "SARIF_LEVELS",
    "iter_results",
    "fingerprint_result",
    "add_partial_fingerprints",
    "severity_filter",
    "extract_baseline",
    "diff_against_baseline",
    "summarise",
]
