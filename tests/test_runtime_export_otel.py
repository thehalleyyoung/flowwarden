"""Tests for AgentRun.export_otel() — step 232."""
from __future__ import annotations

import dataclasses
import json

import pytest

from flowwarden import Label, tool, install
from flowwarden.policy import parse_policy
from flowwarden.runtime import AgentRun


@pytest.fixture()
def simple_run():
    policy = parse_policy("allow label(pii) flow_to tool(sink).\n")
    run = AgentRun(policy=policy, run_id="testrun01")
    run.runlog.append(event="tool_call", step=1, node_id="n1", name="source",
                      labels_in=[], labels_out=["pii"], policy_decision="ALLOW")
    run.runlog.append(event="tool_call", step=2, node_id="n2", name="sink",
                      labels_in=["pii"], labels_out=[], policy_decision="FORBID")
    run.finish()
    return run


def test_export_otel_returns_dict(simple_run):
    otel = simple_run.export_otel()
    assert isinstance(otel, dict)


def test_export_otel_has_resource_spans(simple_run):
    otel = simple_run.export_otel()
    assert "resourceSpans" in otel
    assert len(otel["resourceSpans"]) == 1


def test_export_otel_resource_has_service_name(simple_run):
    otel = simple_run.export_otel()
    attrs = {a["key"]: a["value"]["stringValue"]
             for a in otel["resourceSpans"][0]["resource"]["attributes"]}
    assert attrs.get("service.name") == "flowwarden"


def test_export_otel_has_scope_spans(simple_run):
    otel = simple_run.export_otel()
    scope_spans = otel["resourceSpans"][0]["scopeSpans"]
    assert len(scope_spans) == 1
    assert scope_spans[0]["scope"]["name"] == "flowwarden.runtime"


def test_export_otel_has_root_span(simple_run):
    otel = simple_run.export_otel()
    spans = otel["resourceSpans"][0]["scopeSpans"][0]["spans"]
    root = next((s for s in spans if s["name"] == "fw.agent_run"), None)
    assert root is not None


def test_export_otel_tool_calls_become_child_spans(simple_run):
    otel = simple_run.export_otel()
    spans = otel["resourceSpans"][0]["scopeSpans"][0]["spans"]
    tool_spans = [s for s in spans if s["name"].startswith("fw.tool_call/")]
    assert len(tool_spans) == 2


def test_export_otel_child_spans_have_parent(simple_run):
    otel = simple_run.export_otel()
    spans = otel["resourceSpans"][0]["scopeSpans"][0]["spans"]
    root = next(s for s in spans if s["name"] == "fw.agent_run")
    child = next(s for s in spans if s["name"] == "fw.tool_call/source")
    assert child["parentSpanId"] == root["spanId"]


def test_export_otel_forbid_span_has_error_status(simple_run):
    otel = simple_run.export_otel()
    spans = otel["resourceSpans"][0]["scopeSpans"][0]["spans"]
    forbid_span = next(s for s in spans if s["name"] == "fw.tool_call/sink")
    assert forbid_span["status"]["code"] == 2  # ERROR


def test_export_otel_is_json_serialisable(simple_run):
    otel = simple_run.export_otel()
    dumped = json.dumps(otel)
    reloaded = json.loads(dumped)
    assert reloaded["resourceSpans"][0]["scopeSpans"][0]["spans"]


def test_export_otel_run_id_in_trace_id(simple_run):
    otel = simple_run.export_otel()
    spans = otel["resourceSpans"][0]["scopeSpans"][0]["spans"]
    root = spans[0]
    assert "testrun01" in root["traceId"] or root["traceId"].startswith("testrun")
