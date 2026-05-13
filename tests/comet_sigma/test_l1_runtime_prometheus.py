"""Tests for the L1 ``temporal_basis`` Prometheus exporter (step #9).

Covers:

* The exporter is OFF by default and only activates when
  ``COMET_SIGMA_L1_PROMETHEUS`` is set.
* The gauge family has stable, deterministic shape:
  one gauge per ``(base_feature, aggregate)`` exposed under a single
  metric name, with the four 1 s / 10 s / 1 m / 10 m windows carried
  as a ``window`` label.
* Updating from a live emitter populates every timeseries and the
  rendered Prometheus text matches the projected aggregates exactly.
* The exposition text is valid Prometheus 0.0.4 (HELP/TYPE/sample
  triples, labels properly quoted) and parses round-trip.
* The AuditableArtifact carries a stable schema_id and ``src_sha256``
  identity that changes if the schema (windows / base features /
  aggregates / namespace) changes.
* The CLI subcommand is wired and honours the flag.

These tests *do not* require ``prometheus_client`` to be installed —
the in-tree fallback registry implements the same semantics. When the
upstream package *is* available the tests exercise it as well.
"""
from __future__ import annotations

import io
import json
import re
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import pytest

from flowwarden.cli import main as cli_main
from flowwarden.comet_sigma.l1_runtime import (
    BASE_FEATURE_NAMES,
    RuntimeTemporalBasisEmitter,
)
from flowwarden.comet_sigma.l1_runtime_projection import (
    AGGREGATE_NAMES,
    STANDARD_WINDOWS,
    TemporalProjection,
)
from flowwarden.comet_sigma.l1_runtime_prometheus import (
    COMET_SIGMA_L1_PROMETHEUS_FLAG,
    DEFAULT_NAMESPACE,
    RuntimePrometheusExporter,
    exporter_from_emitter,
    gauge_name,
    is_l1_prometheus_enabled,
    _FallbackRegistry,
    _prometheus_client_modules,
)


# ---------------------------------------------------------------------------
# Fixtures / helpers
# ---------------------------------------------------------------------------


def _make_emitter() -> RuntimeTemporalBasisEmitter:
    em = RuntimeTemporalBasisEmitter(clock=lambda: 100.0)
    em.observe_event({"event": "tool_call", "ts": 99.5})
    em.observe_event({"event": "llm_call", "ts": 99.6})
    em.observe_event({"event": "decision", "decision": "FORBID", "ts": 99.7})
    em.observe_event({"event": "decision", "decision": "ALLOW", "ts": 99.8})
    em.observe_event({"event": "violation", "ts": 99.9})
    return em


_LINE_RE = re.compile(
    r"^(?P<name>[A-Za-z_:][A-Za-z0-9_:]*)"
    r"(?:\{(?P<labels>[^}]*)\})?\s+(?P<value>\S+)$"
)


def _parse_exposition(text: str) -> dict[tuple[str, frozenset[tuple[str, str]]], float]:
    """Parse a Prometheus 0.0.4 text exposition into a {(name,labels): float}."""
    out: dict[tuple[str, frozenset[tuple[str, str]]], float] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _LINE_RE.match(line)
        assert m, f"unparseable exposition line: {line!r}"
        name = m.group("name")
        labels_raw = m.group("labels") or ""
        labels: list[tuple[str, str]] = []
        if labels_raw:
            # naive but sufficient for our quoted-string label values
            for kv in re.findall(r'(\w+)="((?:[^"\\]|\\.)*)"', labels_raw):
                labels.append((kv[0], kv[1].replace('\\"', '"')))
        value = float(m.group("value"))
        out[(name, frozenset(labels))] = value
    return out


# ---------------------------------------------------------------------------
# Flag gating
# ---------------------------------------------------------------------------


def test_flag_default_off(monkeypatch):
    monkeypatch.delenv(COMET_SIGMA_L1_PROMETHEUS_FLAG, raising=False)
    assert is_l1_prometheus_enabled() is False


@pytest.mark.parametrize("v", ["1", "true", "yes", "on", "TRUE", "On"])
def test_flag_env_truthy(monkeypatch, v):
    monkeypatch.setenv(COMET_SIGMA_L1_PROMETHEUS_FLAG, v)
    assert is_l1_prometheus_enabled() is True


@pytest.mark.parametrize("v", ["", "0", "false", "no", "off", "bogus"])
def test_flag_env_falsy(monkeypatch, v):
    monkeypatch.setenv(COMET_SIGMA_L1_PROMETHEUS_FLAG, v)
    assert is_l1_prometheus_enabled() is False


# ---------------------------------------------------------------------------
# Schema shape
# ---------------------------------------------------------------------------


def test_gauge_name_is_stable():
    assert gauge_name("forbid_decisions", "mean") == \
        "flowwarden_l1_temporal_basis_forbid_decisions_mean"
    assert gauge_name("violations", "ewma", namespace="x") == "x_violations_ewma"


def test_expected_counts_match_schema():
    em = _make_emitter()
    exp = exporter_from_emitter(em, run_id="r1")
    # one gauge name per (base, aggregate) + 3 extras
    assert exp.expected_gauge_count() == \
        len(BASE_FEATURE_NAMES) * len(AGGREGATE_NAMES) + 3
    assert len(exp.gauge_names()) == exp.expected_gauge_count()
    # one timeseries per (base, aggregate, window) + 3 scalar/info rows
    assert exp.expected_timeseries_count() == \
        len(BASE_FEATURE_NAMES) * len(AGGREGATE_NAMES) * len(STANDARD_WINDOWS) + 3


def test_exposition_round_trips_emitter_values():
    em = _make_emitter()
    exp = exporter_from_emitter(em, run_id="r1")
    text = exp.render()
    samples = _parse_exposition(text)
    proj = TemporalProjection.from_emitter(em, run_id="r1", now=100.0)
    # Spot-check a handful of (base, aggregate, window) cells.
    for base in ("forbid_decisions", "events", "tool_calls"):
        for ag in ("mean", "slope", "range"):
            for w in STANDARD_WINDOWS:
                expected = proj.feature(base, ag, w.label)
                key = (
                    gauge_name(base, ag),
                    frozenset({("window", w.label)}),
                )
                assert key in samples, f"missing sample {key}"
                assert samples[key] == pytest.approx(expected)
    # Scalar gauges
    assert samples[(f"{DEFAULT_NAMESPACE}_events_observed", frozenset())] == 5.0


def test_exposition_total_timeseries_count():
    em = _make_emitter()
    exp = exporter_from_emitter(em, run_id="r1")
    samples = _parse_exposition(exp.render())
    assert len(samples) == exp.expected_timeseries_count()


def test_exposition_has_help_and_type_lines():
    em = _make_emitter()
    exp = exporter_from_emitter(em, run_id="r1")
    text = exp.render()
    # Every gauge name should have a HELP and TYPE comment.
    for name in exp.gauge_names():
        assert f"# HELP {name} " in text
        assert f"# TYPE {name} gauge" in text
    assert text.endswith("\n")


def test_window_subset_narrows_timeseries():
    em = _make_emitter()
    exp = RuntimePrometheusExporter(
        run_id="r1",
        windows=(STANDARD_WINDOWS[0], STANDARD_WINDOWS[2]),  # 1s + 1m only
        base_features=BASE_FEATURE_NAMES,
    )
    exp.update_from_emitter(em, now=100.0)
    samples = _parse_exposition(exp.render())
    # 11 base × 7 ag × 2 windows + 3 extras
    assert len(samples) == len(BASE_FEATURE_NAMES) * len(AGGREGATE_NAMES) * 2 + 3
    label_windows = {
        dict(lbl)["window"]
        for (name, lbl) in samples
        if name.startswith(DEFAULT_NAMESPACE) and "window" in dict(lbl)
    }
    assert label_windows == {"1s", "1m"}


# ---------------------------------------------------------------------------
# Schema identity
# ---------------------------------------------------------------------------


def test_schema_sha_identity_stable_across_calls():
    em = _make_emitter()
    exp1 = exporter_from_emitter(em, run_id="r1")
    exp2 = exporter_from_emitter(em, run_id="r2")  # different run_id
    # run_id is *not* in the schema src — the schema identity is data-free.
    assert exp1._schema_sha256() == exp2._schema_sha256()


def test_schema_sha_changes_when_schema_changes():
    em = _make_emitter()
    base_exp = exporter_from_emitter(em, run_id="r1")
    alt_exp = RuntimePrometheusExporter(
        run_id="r1",
        windows=(STANDARD_WINDOWS[0],),  # narrowed
        base_features=BASE_FEATURE_NAMES,
    )
    alt_exp.update_from_emitter(em, now=100.0)
    assert base_exp._schema_sha256() != alt_exp._schema_sha256()


def test_to_auditable_artifact_payload_shape():
    em = _make_emitter()
    exp = exporter_from_emitter(em, run_id="run-A")
    art = exp.to_auditable_artifact()
    d = art.to_dict()
    assert d["kind"] == "metric"
    assert d["name"].endswith("run-A")
    assert d["payload"]["events_observed"] == 5
    assert d["payload"]["namespace"] == DEFAULT_NAMESPACE
    assert "exposition" in d["payload"]
    assert d["receipt_schema"]["id"] == \
        "flowwarden_runtime_l1_temporal_basis_prometheus_v1"
    # provenance entry is present (structural fallback or upstream)
    prov = d.get("provenance") or []
    assert prov, "expected at least one provenance entry"
    assert prov[0]["layer"] == "L1"


# ---------------------------------------------------------------------------
# Backend selection
# ---------------------------------------------------------------------------


def test_fallback_backend_selected_when_lib_absent(monkeypatch):
    monkeypatch.setattr(
        "flowwarden.comet_sigma.l1_runtime_prometheus._prometheus_client_modules",
        lambda: (None, None),
    )
    em = _make_emitter()
    exp = exporter_from_emitter(em, run_id="r1")
    assert exp._backend == "fallback"
    assert isinstance(exp.registry, _FallbackRegistry)
    text = exp.render()
    assert text.startswith("# HELP ")


def test_prometheus_client_backend_when_present():
    prom, _ = _prometheus_client_modules()
    if prom is None:
        pytest.skip("prometheus_client not installed")
    em = _make_emitter()
    exp = exporter_from_emitter(em, run_id="r1")
    assert exp._backend == "prometheus_client"
    text = exp.render()
    samples = _parse_exposition(text)
    proj = TemporalProjection.from_emitter(em, run_id="r1", now=100.0)
    expected = proj.feature("violations", "mean", "10s")
    assert samples[
        (gauge_name("violations", "mean"), frozenset({("window", "10s")}))
    ] == pytest.approx(expected)


# ---------------------------------------------------------------------------
# Update-twice idempotence (for live exposition)
# ---------------------------------------------------------------------------


def test_double_update_does_not_grow_timeseries():
    em = _make_emitter()
    exp = exporter_from_emitter(em, run_id="r1")
    n1 = len(_parse_exposition(exp.render()))
    em.observe_event({"event": "tool_call", "ts": 100.0})
    exp.update_from_emitter(em, now=100.0)
    n2 = len(_parse_exposition(exp.render()))
    assert n1 == n2


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def test_constructor_rejects_empty_inputs():
    with pytest.raises(ValueError):
        RuntimePrometheusExporter(run_id="r", windows=())
    with pytest.raises(ValueError):
        RuntimePrometheusExporter(run_id="r", base_features=())
    with pytest.raises(ValueError):
        RuntimePrometheusExporter(run_id="r", aggregate_names=())


def test_fallback_gauge_label_validation():
    reg = _FallbackRegistry()
    g = reg.register_gauge("x_y", "doc", ("window",))
    with pytest.raises(ValueError):
        g.set(1.0)  # has labels; bare set() should fail
    with pytest.raises(ValueError):
        g.labels()  # missing label values


# ---------------------------------------------------------------------------
# CLI integration
# ---------------------------------------------------------------------------


def _runlog_jsonl(tmp_path: Path) -> Path:
    p = tmp_path / "run.jsonl"
    events = [
        {"event": "run_start", "run_id": "cli-run", "ts": 0.0},
        {"event": "tool_call", "ts": 0.1},
        {"event": "decision", "decision": "FORBID", "ts": 0.2},
    ]
    p.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
    return p


def test_cli_subcommand_registered():
    # Smoke-test: invoking with --help should exit 0 (argparse convention).
    with pytest.raises(SystemExit) as exc:
        cli_main(["comet-sigma", "l1", "runtime-metrics", "--help"])
    assert exc.value.code == 0


def test_cli_flag_off_short_circuits(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv(COMET_SIGMA_L1_PROMETHEUS_FLAG, raising=False)
    rc = cli_main([
        "comet-sigma", "l1", "runtime-metrics",
        "--runlog", str(_runlog_jsonl(tmp_path)),
    ])
    captured = capsys.readouterr()
    assert rc == 0
    assert "COMET_SIGMA_L1_PROMETHEUS is OFF" in captured.err
    assert captured.out == ""


def test_cli_runs_with_ignore_flag(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv(COMET_SIGMA_L1_PROMETHEUS_FLAG, raising=False)
    rc = cli_main([
        "comet-sigma", "l1", "runtime-metrics",
        "--runlog", str(_runlog_jsonl(tmp_path)),
        "--ignore-flag",
    ])
    text = capsys.readouterr().out
    assert rc == 0
    assert "# HELP flowwarden_l1_temporal_basis_events_observed" in text
    assert 'flowwarden_l1_temporal_basis_forbid_decisions_mean{window="10s"}' in text


def test_cli_json_format(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv(COMET_SIGMA_L1_PROMETHEUS_FLAG, raising=False)
    rc = cli_main([
        "comet-sigma", "l1", "runtime-metrics",
        "--runlog", str(_runlog_jsonl(tmp_path)),
        "--ignore-flag", "--format", "json",
    ])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema"] == "flowwarden.comet_sigma.cli/l1_runtime_prometheus.v1"
    assert payload["run_id"] == "cli-run"
    assert payload["events_observed"] == 3  # run_start + tool_call + decision
    assert payload["namespace"] == DEFAULT_NAMESPACE
    assert payload["expected_timeseries_count"] == \
        len(BASE_FEATURE_NAMES) * len(AGGREGATE_NAMES) * len(STANDARD_WINDOWS) + 3
    assert "exposition" in payload["artifact"]["payload"]


def test_cli_persist_writes_file(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv(COMET_SIGMA_L1_PROMETHEUS_FLAG, raising=False)
    out_file = tmp_path / "out.prom"
    rc = cli_main([
        "comet-sigma", "l1", "runtime-metrics",
        "--runlog", str(_runlog_jsonl(tmp_path)),
        "--ignore-flag", "--persist", str(out_file),
    ])
    assert rc == 0
    assert out_file.exists()
    text = out_file.read_text(encoding="utf-8")
    assert "# TYPE flowwarden_l1_temporal_basis_events_observed gauge" in text
