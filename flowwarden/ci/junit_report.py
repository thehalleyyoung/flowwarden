"""Convert a SARIF 2.1.0 document to a JUnit XML report.

JUnit XML is widely consumed by CI systems (Jenkins, TeamCity, Azure
DevOps, GitHub Actions test-reporter actions, etc.).  This module
produces a standards-compatible ``<testsuites>`` document from a
flowwarden SARIF run.

Mapping rules
-------------
* Each SARIF ``result`` becomes one ``<testcase>``.
* Results with level ``"error"`` or ``"warning"`` become ``<failure>``
  elements inside their testcase.
* Results with level ``"note"`` (or no level) are treated as passing
  testcases (no ``<failure>`` child).
* Testcases are grouped into ``<testsuite>`` elements by *rule ID*.
* The optional ``min_level`` parameter drops results below the given
  severity before conversion (default: ``"note"`` — keep everything).

The returned string is valid XML with a UTF-8 declaration and can be
written directly to a ``.xml`` file.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from xml.dom import minidom

from .sarif import SARIF_LEVELS, _LEVEL_RANK, iter_results


def sarif_to_junit(
    sarif: dict,
    *,
    suite_name: str = "flowwarden",
    min_level: str = "note",
) -> str:
    """Convert a SARIF 2.1.0 document to a JUnit XML string.

    Parameters
    ----------
    sarif:
        A SARIF document (already loaded from JSON).
    suite_name:
        The ``name`` attribute on the root ``<testsuites>`` element.
    min_level:
        Drop SARIF results whose level is strictly below this value
        (``"note"`` → keep all; ``"error"`` → keep only errors).

    Returns
    -------
    str
        A UTF-8 JUnit XML string (with the ``<?xml …?>`` declaration).
    """
    if min_level not in _LEVEL_RANK:
        raise ValueError(
            f"min_level must be one of {SARIF_LEVELS}, got {min_level!r}"
        )
    floor = _LEVEL_RANK[min_level]

    # Collect results that meet the severity floor.
    results: list[dict] = []
    for r in iter_results(sarif):
        lvl = r.get("level") or "note"
        if _LEVEL_RANK.get(lvl, 0) >= floor:
            results.append(r)

    # Group by rule ID.
    by_rule: dict[str, list[dict]] = {}
    for r in results:
        rid = r.get("ruleId") or "(no-rule)"
        by_rule.setdefault(rid, []).append(r)

    total_tests = len(results)
    total_failures = sum(
        1 for r in results
        if _LEVEL_RANK.get(r.get("level") or "note", 0) >= _LEVEL_RANK["warning"]
    )

    root = ET.Element("testsuites", {
        "name": suite_name,
        "tests": str(total_tests),
        "failures": str(total_failures),
        "errors": "0",
        "time": "0",
    })

    for rule_id, rule_results in sorted(by_rule.items()):
        suite_failures = sum(
            1 for r in rule_results
            if _LEVEL_RANK.get(r.get("level") or "note", 0)
            >= _LEVEL_RANK["warning"]
        )
        suite_el = ET.SubElement(root, "testsuite", {
            "name": rule_id,
            "tests": str(len(rule_results)),
            "failures": str(suite_failures),
            "errors": "0",
            "time": "0",
        })

        for r in rule_results:
            name = _result_name(r)
            classname = rule_id.replace("/", ".")
            tc = ET.SubElement(suite_el, "testcase", {
                "name": name,
                "classname": classname,
                "time": "0",
            })
            lvl = r.get("level") or "note"
            if _LEVEL_RANK.get(lvl, 0) >= _LEVEL_RANK["warning"]:
                msg_text = (r.get("message") or {}).get("text", "")
                failure = ET.SubElement(tc, "failure", {
                    "message": msg_text,
                    "type": rule_id,
                })
                failure.text = _result_detail(r)

    # Pretty-print via minidom for human-readable output.
    rough = ET.tostring(root, encoding="unicode")
    reparsed = minidom.parseString(rough)
    return reparsed.toprettyxml(indent="  ", encoding=None)


# ---------------------------------------------------------------------------
# Private helpers
# ---------------------------------------------------------------------------


def _result_name(result: dict) -> str:
    """Return a human-readable testcase name: ``uri:line`` or ``(no-location)``."""
    locs = result.get("locations") or []
    if not locs:
        return "(no-location)"
    pl = locs[0].get("physicalLocation") or {}
    uri = (pl.get("artifactLocation") or {}).get("uri", "") or ""
    region = pl.get("region") or {}
    line = region.get("startLine")
    if uri and line is not None:
        return f"{uri}:{line}"
    if uri:
        return uri
    return "(no-location)"


def _result_detail(result: dict) -> str:
    """Return a multi-line detail string for a failing testcase."""
    lines: list[str] = []
    msg_text = (result.get("message") or {}).get("text", "")
    if msg_text:
        lines.append(msg_text)
    props = result.get("properties") or {}
    source = props.get("source_tool")
    sink = props.get("sink_tool")
    labels = props.get("labels")
    if source:
        lines.append(f"source: {source}")
    if sink:
        lines.append(f"sink: {sink}")
    if labels:
        lines.append(f"labels: {', '.join(sorted(labels))}")
    locs = result.get("locations") or []
    if locs:
        pl = locs[0].get("physicalLocation") or {}
        uri = (pl.get("artifactLocation") or {}).get("uri", "")
        region = pl.get("region") or {}
        line = region.get("startLine")
        if uri:
            loc_str = f"{uri}:{line}" if line is not None else uri
            lines.append(f"location: {loc_str}")
    return "\n".join(lines)


__all__ = ["sarif_to_junit"]
