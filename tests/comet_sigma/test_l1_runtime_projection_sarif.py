"""Tests for TemporalProjection.to_sarif() — step 186 of 100_STEPS.md.

Covers:
- Basic SARIF 2.1.0 structure (schema, version, runs, tool driver).
- Severity routing: note / warning / error per threshold.
- Multiple distinct rule IDs produce one rules entry each.
- Thresholds for missing windows/features are silently skipped.
- Thresholds not exceeded produce no results.
- Golden snapshot regression for the full document shape.
"""
from __future__ import annotations

import json
import pathlib

import pytest

from flowwarden.comet_sigma.l1_runtime import RuntimeTemporalBasisEmitter
from flowwarden.comet_sigma.l1_runtime_projection import (
    AnomalyThreshold,
    TemporalProjection,
)

_GOLDEN = (
    pathlib.Path(__file__).parent / "golden" / "l1_projection_sarif.golden.json"
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_NOW = 10000.0


def _make_emitter() -> RuntimeTemporalBasisEmitter:
    """Return a populated emitter with deterministic event timestamps."""
    em = RuntimeTemporalBasisEmitter(clock=lambda: _NOW)
    # 5 events within the 10m window only
    for t in [9400.0, 9500.0, 9600.0, 9700.0, 9800.0]:
        em.observe_event({"event": "tool_call", "decision": "ALLOW", "ts": t})
    # 5 events within the 1m window
    for t in [9941.0, 9961.0, 9981.0, 9991.0, 9996.0]:
        em.observe_event({"event": "tool_call", "decision": "ALLOW", "ts": t})
    # 1 event within the 10s window
    em.observe_event({"event": "tool_call", "decision": "FORBID", "ts": 9995.0})
    # 1 event within the 1s window
    em.observe_event({"event": "tool_call", "decision": "FORBID", "ts": 9999.5})
    return em


def _make_projection(run_id: str = "golden-run-001") -> TemporalProjection:
    em = _make_emitter()
    return TemporalProjection.from_emitter(em, run_id=run_id, now=_NOW)


# ---------------------------------------------------------------------------
# SARIF 2.1.0 structural checks
# ---------------------------------------------------------------------------


def test_to_sarif_returns_valid_sarif_schema_keys():
    proj = _make_projection()
    sarif = proj.to_sarif([])
    assert sarif["version"] == "2.1.0"
    assert "$schema" in sarif
    assert "runs" in sarif
    assert len(sarif["runs"]) == 1
    run = sarif["runs"][0]
    assert "tool" in run
    assert "results" in run
    driver = run["tool"]["driver"]
    assert driver["name"] == "flowwarden-comet-sigma"
    assert "rules" in driver


def test_empty_thresholds_produces_no_results():
    proj = _make_projection()
    sarif = proj.to_sarif([])
    assert sarif["runs"][0]["results"] == []
    assert sarif["runs"][0]["tool"]["driver"]["rules"] == []


def test_run_uri_stored_in_run_properties():
    proj = _make_projection()
    sarif = proj.to_sarif([], run_uri="file:///tmp/run.runlog")
    assert sarif["runs"][0]["properties"]["run_uri"] == "file:///tmp/run.runlog"


# ---------------------------------------------------------------------------
# Severity routing
# ---------------------------------------------------------------------------


def test_threshold_not_exceeded_produces_no_result():
    em = RuntimeTemporalBasisEmitter(clock=lambda: 100.0)
    proj = TemporalProjection.from_emitter(em, run_id="r", now=100.0)
    # All aggregates on an empty emitter are 0.0; thresholds well above that.
    thresholds = [
        AnomalyThreshold("tool_calls", "mean", "1s", note_above=999.0),
        AnomalyThreshold("tool_calls", "ewma", "10m", warn_above=999.0),
    ]
    sarif = proj.to_sarif(thresholds)
    assert sarif["runs"][0]["results"] == []


def test_note_severity_when_only_note_above_breached():
    proj = _make_projection()
    t = AnomalyThreshold("tool_calls", "ewma", "10m", note_above=-1.0)
    sarif = proj.to_sarif([t])
    results = sarif["runs"][0]["results"]
    assert len(results) == 1
    assert results[0]["level"] == "note"
    assert results[0]["ruleId"] == "CS-L1-001"


def test_warning_severity_when_warn_above_breached():
    proj = _make_projection()
    # ewma in 1s window is very high (all 1s events counted), set warn_above low
    t = AnomalyThreshold("tool_calls", "ewma", "1s", note_above=-1.0, warn_above=0.1)
    sarif = proj.to_sarif([t])
    results = sarif["runs"][0]["results"]
    assert len(results) == 1
    assert results[0]["level"] in {"warning", "error"}


def test_error_severity_when_error_above_breached():
    proj = _make_projection()
    # ewma in 1s window is high; error_above just above note threshold
    t = AnomalyThreshold(
        "tool_calls", "ewma", "1s",
        note_above=-1.0, warn_above=-0.5, error_above=0.0,
    )
    sarif = proj.to_sarif([t])
    results = sarif["runs"][0]["results"]
    assert len(results) == 1
    assert results[0]["level"] == "error"


def test_highest_severity_wins():
    """If error_above is breached, result is 'error' not 'warning' or 'note'."""
    proj = _make_projection()
    t = AnomalyThreshold(
        "tool_calls", "ewma", "1s",
        note_above=-2.0, warn_above=-1.0, error_above=-0.5,
    )
    sarif = proj.to_sarif([t])
    assert sarif["runs"][0]["results"][0]["level"] == "error"


# ---------------------------------------------------------------------------
# Result properties payload
# ---------------------------------------------------------------------------


def test_result_properties_contain_expected_fields():
    proj = _make_projection(run_id="props-test")
    t = AnomalyThreshold("tool_calls", "ewma", "1s", note_above=-1.0)
    result = proj.to_sarif([t])["runs"][0]["results"][0]
    props = result["properties"]
    assert props["base_feature"] == "tool_calls"
    assert props["aggregate"] == "ewma"
    assert props["window"] == "1s"
    assert isinstance(props["observed_value"], float)
    assert props["run_id"] == "props-test"
    assert props["events_observed"] == 12
    assert props["projection_now"] == _NOW


def test_custom_description_in_message():
    proj = _make_projection()
    t = AnomalyThreshold(
        "tool_calls", "mean", "10m",
        note_above=0.05,
        description="High call rate alert",
    )
    sarif = proj.to_sarif([t])
    message = sarif["runs"][0]["results"][0]["message"]["text"]
    assert "High call rate alert" in message


# ---------------------------------------------------------------------------
# Multiple thresholds and rules
# ---------------------------------------------------------------------------


def test_multiple_thresholds_produce_multiple_results():
    proj = _make_projection()
    thresholds = [
        AnomalyThreshold("tool_calls", "ewma", "1s", note_above=-1.0),
        AnomalyThreshold("tool_calls", "mean", "10m", note_above=0.05),
    ]
    sarif = proj.to_sarif(thresholds)
    assert len(sarif["runs"][0]["results"]) == 2


def test_distinct_rule_ids_each_appear_once_in_driver_rules():
    proj = _make_projection()
    thresholds = [
        AnomalyThreshold("tool_calls", "ewma", "1s", note_above=-1.0, rule_id="CS-L1-001"),
        AnomalyThreshold("tool_calls", "mean", "10m", note_above=0.05, rule_id="CS-L1-002"),
        AnomalyThreshold("tool_calls", "ewma", "10m", note_above=-1.0, rule_id="CS-L1-001"),
    ]
    sarif = proj.to_sarif(thresholds)
    rule_ids = [r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]]
    assert rule_ids.count("CS-L1-001") == 1
    assert rule_ids.count("CS-L1-002") == 1


# ---------------------------------------------------------------------------
# Missing window / feature graceful skip
# ---------------------------------------------------------------------------


def test_missing_window_is_skipped_silently():
    proj = _make_projection()
    t = AnomalyThreshold("tool_calls", "ewma", "99s", note_above=-1.0)
    sarif = proj.to_sarif([t])
    assert sarif["runs"][0]["results"] == []


def test_missing_base_feature_is_skipped_silently():
    proj = _make_projection()
    t = AnomalyThreshold("nonexistent_feature", "ewma", "1s", note_above=-1.0)
    sarif = proj.to_sarif([t])
    assert sarif["runs"][0]["results"] == []


# ---------------------------------------------------------------------------
# AnomalyThreshold validation
# ---------------------------------------------------------------------------


def test_anomaly_threshold_rejects_empty_base():
    with pytest.raises(ValueError, match="base"):
        AnomalyThreshold("", "mean", "1s")


def test_anomaly_threshold_rejects_empty_aggregate():
    with pytest.raises(ValueError, match="aggregate"):
        AnomalyThreshold("tool_calls", "", "1s")


def test_anomaly_threshold_rejects_empty_window():
    with pytest.raises(ValueError, match="window"):
        AnomalyThreshold("tool_calls", "mean", "")


def test_anomaly_threshold_rejects_empty_rule_id():
    with pytest.raises(ValueError, match="rule_id"):
        AnomalyThreshold("tool_calls", "mean", "1s", rule_id="")


def test_effective_level_none_when_no_threshold_exceeded():
    t = AnomalyThreshold("tool_calls", "mean", "1s", warn_above=100.0)
    assert t.effective_level(0.0) is None


def test_effective_level_note():
    t = AnomalyThreshold("tool_calls", "mean", "1s", note_above=1.0)
    assert t.effective_level(1.5) == "note"


def test_effective_level_warning():
    t = AnomalyThreshold("tool_calls", "mean", "1s", note_above=1.0, warn_above=2.0)
    assert t.effective_level(2.5) == "warning"


def test_effective_level_error():
    t = AnomalyThreshold(
        "tool_calls", "mean", "1s",
        note_above=1.0, warn_above=2.0, error_above=3.0,
    )
    assert t.effective_level(4.0) == "error"


# ---------------------------------------------------------------------------
# Golden snapshot
# ---------------------------------------------------------------------------


def _canonical_thresholds() -> list[AnomalyThreshold]:
    return [
        AnomalyThreshold(
            "tool_calls", "ewma", "1s",
            note_above=-1.0, warn_above=0.4, error_above=0.8,
        ),
        AnomalyThreshold(
            "violations", "ewma", "10s",
            note_above=-1.0, warn_above=0.4, error_above=0.8,
        ),
        AnomalyThreshold(
            "tool_calls", "mean", "10m",
            note_above=0.05,
            description="High tool call rate over 10m",
        ),
        AnomalyThreshold(
            "tool_calls", "mean", "1s",
            note_above=0.999, warn_above=1.999,
        ),
    ]


def test_golden_sarif_snapshot():
    """Byte-identical SARIF output for the canonical threshold set."""
    proj = _make_projection()
    sarif = proj.to_sarif(_canonical_thresholds(), run_uri="file:///tmp/golden.runlog")
    golden = json.loads(_GOLDEN.read_text())
    assert sarif == golden, (
        "SARIF output changed. If this is intentional, regenerate the golden "
        "fixture by running:\n"
        "  python3 -c \"from tests.comet_sigma.test_l1_runtime_projection_sarif "
        "import _make_projection, _canonical_thresholds; import json; "
        "f=open('tests/comet_sigma/golden/l1_projection_sarif.golden.json','w'); "
        "json.dump(_make_projection().to_sarif(_canonical_thresholds(), "
        "run_uri='file:///tmp/golden.runlog'), f, indent=2); f.write('\\\\n')\""
    )
