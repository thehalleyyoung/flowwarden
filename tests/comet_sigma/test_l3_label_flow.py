"""Unit tests for :mod:`flowwarden.comet_sigma.l3_label_flow` (step #180).

Covers:
- ``is_l3_flows_enabled()`` flag mechanics
- ``_slugify()`` label-name normalisation
- ``LabelFlowPath`` dataclass behaviour
- ``LabelFlowEmitter``: observe_graph, paths, paths_for_label, unique_labels,
  summary, feature_vector, reset
- Empty / trivial graph cases (no source nodes, no sink nodes, no labels)
- Graph with labels on nodes only, edges only, and both
- Multi-hop paths (source → intermediate → sink)
- Cycle-safety guard (max_depth)
- ``register_l3_flows_subcommand`` CLI wiring
- ``cmd_l3_flows`` table and JSON output modes (offline, --ignore-flag)
"""
from __future__ import annotations

import argparse
import json
import os
from io import StringIO
from unittest.mock import patch

import pytest

from flowwarden.comet_sigma.l3_label_flow import (
    LabelFlowEmitter,
    LabelFlowPath,
    _slugify,
    is_l3_flows_enabled,
)
from flowwarden.provenance.graph import (
    ProvenanceEdge,
    ProvenanceGraph,
    ProvenanceNode,
)
from flowwarden.labels import Label, LabelSet


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _env(**kw):
    return patch.dict(os.environ, {k: str(v) for k, v in kw.items()}, clear=False)


def _label(name: str) -> Label:
    return Label(name)


def _labelset(*names: str) -> LabelSet:
    return LabelSet(_label(n) for n in names)


def _simple_graph(
    *,
    source_labels: tuple[str, ...] = ("pii",),
    edge_labels: tuple[str, ...] = (),
    sink_labels: tuple[str, ...] = (),
) -> ProvenanceGraph:
    """Build a minimal source → sink provenance graph."""
    g = ProvenanceGraph(run_id="test-run")
    src = ProvenanceNode(
        id="src1",
        kind="input",
        name="user_query",
        labels_out=_labelset(*source_labels),
    )
    snk = ProvenanceNode(
        id="snk1",
        kind="sink",
        name="email_send",
        labels_in=_labelset(*sink_labels),
    )
    g.add_node(src)
    g.add_node(snk)
    g.add_edge(ProvenanceEdge(
        src="src1",
        dst="snk1",
        labels=_labelset(*edge_labels),
        channel="default",
    ))
    return g


def _multi_hop_graph() -> ProvenanceGraph:
    """Build a source → intermediate → sink provenance graph."""
    g = ProvenanceGraph(run_id="test-run")
    g.add_node(ProvenanceNode(id="src", kind="input", name="query",
                              labels_out=_labelset("pii", "secret")))
    g.add_node(ProvenanceNode(id="mid", kind="tool_call", name="llm_call"))
    g.add_node(ProvenanceNode(id="snk", kind="sink", name="db_write"))
    g.add_edge(ProvenanceEdge(src="src", dst="mid", labels=_labelset("pii"), channel="chan1"))
    g.add_edge(ProvenanceEdge(src="mid", dst="snk", labels=_labelset(), channel="chan2"))
    return g


# ---------------------------------------------------------------------------
# is_l3_flows_enabled
# ---------------------------------------------------------------------------

class TestIsL3FlowsEnabled:
    def test_off_by_default(self):
        with _env(COMET_SIGMA_L3_FLOWS=""):
            assert is_l3_flows_enabled() is False

    def test_enabled_by_1(self):
        with _env(COMET_SIGMA_L3_FLOWS="1"):
            assert is_l3_flows_enabled() is True

    def test_enabled_by_true(self):
        with _env(COMET_SIGMA_L3_FLOWS="true"):
            assert is_l3_flows_enabled() is True

    def test_enabled_by_yes(self):
        with _env(COMET_SIGMA_L3_FLOWS="yes"):
            assert is_l3_flows_enabled() is True

    def test_enabled_by_on(self):
        with _env(COMET_SIGMA_L3_FLOWS="on"):
            assert is_l3_flows_enabled() is True

    def test_disabled_by_0(self):
        with _env(COMET_SIGMA_L3_FLOWS="0"):
            assert is_l3_flows_enabled() is False

    def test_disabled_by_false(self):
        with _env(COMET_SIGMA_L3_FLOWS="false"):
            assert is_l3_flows_enabled() is False


# ---------------------------------------------------------------------------
# _slugify
# ---------------------------------------------------------------------------

class TestSlugify:
    def test_simple_name(self):
        assert _slugify("pii") == "pii"

    def test_spaces_become_underscores(self):
        assert _slugify("pii data") == "pii_data"

    def test_special_chars(self):
        assert _slugify("pii:email/v1") == "pii_email_v1"

    def test_truncation(self):
        long_name = "a" * 100
        assert len(_slugify(long_name, max_len=48)) == 48

    def test_empty_string(self):
        assert _slugify("") == ""


# ---------------------------------------------------------------------------
# LabelFlowPath
# ---------------------------------------------------------------------------

class TestLabelFlowPath:
    def test_hop_count_direct(self):
        p = LabelFlowPath(
            source_id="a", sink_id="b",
            label_name="pii",
            path=("a", "b"),
            edge_channels=("default",),
        )
        assert p.hop_count == 1

    def test_hop_count_multi_hop(self):
        p = LabelFlowPath(
            source_id="a", sink_id="c",
            label_name="pii",
            path=("a", "b", "c"),
            edge_channels=("c1", "c2"),
        )
        assert p.hop_count == 2

    def test_hop_count_single_node(self):
        p = LabelFlowPath(
            source_id="a", sink_id="a",
            label_name="pii",
            path=("a",),
            edge_channels=(),
        )
        assert p.hop_count == 0

    def test_frozen(self):
        p = LabelFlowPath(
            source_id="a", sink_id="b",
            label_name="pii",
            path=("a", "b"),
            edge_channels=("default",),
        )
        with pytest.raises((AttributeError, TypeError)):
            p.label_name = "other"  # type: ignore[misc]


# ---------------------------------------------------------------------------
# LabelFlowEmitter — basic
# ---------------------------------------------------------------------------

class TestLabelFlowEmitterBasic:
    def test_empty_by_default(self):
        e = LabelFlowEmitter()
        assert e.paths() == []
        assert e.unique_labels() == []
        assert e.feature_vector() == {
            "feat_l3_total_paths": 0.0,
            "feat_l3_unique_labels": 0.0,
        }

    def test_observe_simple_graph_source_labels(self):
        e = LabelFlowEmitter()
        e.observe_graph(_simple_graph(source_labels=("pii",)))
        paths = e.paths()
        assert len(paths) == 1
        p = paths[0]
        assert p.source_id == "src1"
        assert p.sink_id == "snk1"
        assert p.label_name == "pii"

    def test_observe_simple_graph_edge_labels(self):
        e = LabelFlowEmitter()
        # No source labels — only edge labels travel.
        e.observe_graph(_simple_graph(source_labels=(), edge_labels=("secret",)))
        paths = e.paths()
        assert len(paths) == 1
        assert paths[0].label_name == "secret"

    def test_observe_graph_no_labels_no_paths(self):
        e = LabelFlowEmitter()
        e.observe_graph(_simple_graph(source_labels=(), edge_labels=()))
        assert e.paths() == []

    def test_observe_graph_no_sink_no_paths(self):
        g = ProvenanceGraph(run_id="test-run")
        g.add_node(ProvenanceNode(id="src", kind="input", name="q",
                                  labels_out=_labelset("pii")))
        e = LabelFlowEmitter()
        e.observe_graph(g)
        assert e.paths() == []

    def test_observe_graph_no_source_no_paths(self):
        g = ProvenanceGraph(run_id="test-run")
        g.add_node(ProvenanceNode(id="snk", kind="sink", name="out"))
        e = LabelFlowEmitter()
        e.observe_graph(g)
        assert e.paths() == []

    def test_reset_clears_paths(self):
        e = LabelFlowEmitter()
        e.observe_graph(_simple_graph())
        assert len(e.paths()) == 1
        e.reset()
        assert e.paths() == []


# ---------------------------------------------------------------------------
# LabelFlowEmitter — multi-hop and multiple labels
# ---------------------------------------------------------------------------

class TestLabelFlowEmitterMultiHop:
    def test_multi_hop_path(self):
        e = LabelFlowEmitter()
        e.observe_graph(_multi_hop_graph())
        paths = e.paths()
        # pii travels source→mid→sink (via source labels_out + edge label)
        pii_paths = [p for p in paths if p.label_name == "pii"]
        assert any(p.hop_count == 2 for p in pii_paths)

    def test_secret_travels_from_source(self):
        e = LabelFlowEmitter()
        e.observe_graph(_multi_hop_graph())
        secret_paths = [p for p in e.paths() if p.label_name == "secret"]
        # "secret" is on source labels_out; the path to snk via mid is 2 hops
        assert any(p.source_id == "src" and p.sink_id == "snk" for p in secret_paths)

    def test_paths_for_label_filter(self):
        e = LabelFlowEmitter()
        e.observe_graph(_multi_hop_graph())
        pii_only = e.paths_for_label("pii")
        assert all(p.label_name == "pii" for p in pii_only)

    def test_unique_labels(self):
        e = LabelFlowEmitter()
        e.observe_graph(_multi_hop_graph())
        labels = e.unique_labels()
        assert "pii" in labels
        assert "secret" in labels
        assert labels == sorted(labels)

    def test_multiple_source_labels(self):
        e = LabelFlowEmitter()
        g = _simple_graph(source_labels=("pii", "secret", "internal"))
        e.observe_graph(g)
        assert set(e.unique_labels()) == {"pii", "secret", "internal"}


# ---------------------------------------------------------------------------
# LabelFlowEmitter — summary and feature vector
# ---------------------------------------------------------------------------

class TestLabelFlowEmitterSummaryFeatures:
    def test_summary_rows(self):
        e = LabelFlowEmitter()
        e.observe_graph(_simple_graph(source_labels=("pii",)))
        s = e.summary()
        assert len(s) == 1
        row = s[0]
        assert row["label"] == "pii"
        assert row["path_count"] == 1
        assert row["unique_sources"] == 1
        assert row["unique_sinks"] == 1
        assert row["avg_hops"] >= 1.0

    def test_feature_vector_keys(self):
        e = LabelFlowEmitter()
        e.observe_graph(_simple_graph(source_labels=("pii",)))
        vec = e.feature_vector()
        assert "feat_l3_total_paths" in vec
        assert "feat_l3_unique_labels" in vec
        assert "feat_l3_pii_path_count" in vec
        assert "feat_l3_pii_unique_sources" in vec
        assert "feat_l3_pii_unique_sinks" in vec

    def test_feature_vector_values(self):
        e = LabelFlowEmitter()
        e.observe_graph(_simple_graph(source_labels=("pii",)))
        vec = e.feature_vector()
        assert vec["feat_l3_total_paths"] == 1.0
        assert vec["feat_l3_unique_labels"] == 1.0
        assert vec["feat_l3_pii_path_count"] == 1.0

    def test_feature_vector_two_graphs(self):
        e = LabelFlowEmitter()
        e.observe_graph(_simple_graph(source_labels=("pii",)))
        e.observe_graph(_simple_graph(source_labels=("pii",)))
        vec = e.feature_vector()
        assert vec["feat_l3_total_paths"] == 2.0
        assert vec["feat_l3_pii_path_count"] == 2.0

    def test_summary_sorted_by_label(self):
        e = LabelFlowEmitter()
        e.observe_graph(_simple_graph(source_labels=("zzz", "aaa")))
        labels = [row["label"] for row in e.summary()]
        assert labels == sorted(labels)


# ---------------------------------------------------------------------------
# LabelFlowEmitter — cycle safety
# ---------------------------------------------------------------------------

class TestLabelFlowEmitterCycleSafety:
    def test_max_depth_respected(self):
        """A long linear chain beyond max_depth does not produce paths."""
        g = ProvenanceGraph(run_id="test-run")
        # Build a chain: src → n0 → n1 → … → n9 → snk
        g.add_node(ProvenanceNode(id="src", kind="input", name="s",
                                  labels_out=_labelset("pii")))
        prev = "src"
        for i in range(50):
            nid = f"n{i}"
            g.add_node(ProvenanceNode(id=nid, kind="tool_call", name=f"t{i}"))
            g.add_edge(ProvenanceEdge(src=prev, dst=nid))
            prev = nid
        g.add_node(ProvenanceNode(id="snk", kind="sink", name="end"))
        g.add_edge(ProvenanceEdge(src=prev, dst="snk"))

        e = LabelFlowEmitter(max_depth=10)
        e.observe_graph(g)
        # With max_depth=10, sink is unreachable from 50 intermediate hops.
        assert e.paths() == []

    def test_max_depth_reachable(self):
        """Within max_depth paths are found."""
        g = ProvenanceGraph(run_id="test-run")
        g.add_node(ProvenanceNode(id="src", kind="input", name="s",
                                  labels_out=_labelset("pii")))
        g.add_node(ProvenanceNode(id="mid", kind="tool_call", name="m"))
        g.add_node(ProvenanceNode(id="snk", kind="sink", name="e"))
        g.add_edge(ProvenanceEdge(src="src", dst="mid"))
        g.add_edge(ProvenanceEdge(src="mid", dst="snk"))

        e = LabelFlowEmitter(max_depth=5)
        e.observe_graph(g)
        assert len(e.paths()) == 1


# ---------------------------------------------------------------------------
# CLI wiring
# ---------------------------------------------------------------------------

class TestRegisterL3FlowsSubcommand:
    def test_subcommand_registered(self):
        from flowwarden.comet_sigma.cli_l3_label_flow import register_l3_flows_subcommand
        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="cmd")
        register_l3_flows_subcommand(sub)
        args = parser.parse_args(["flows", "--ignore-flag"])
        assert args.ignore_flag is True

    def test_format_choices(self):
        from flowwarden.comet_sigma.cli_l3_label_flow import register_l3_flows_subcommand
        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="cmd")
        register_l3_flows_subcommand(sub)
        args = parser.parse_args(["flows", "--ignore-flag", "--format", "json"])
        assert args.format == "json"

    def test_top_level_comet_sigma_l3(self):
        """``flowwarden comet-sigma l3 flows`` is reachable via the main CLI."""
        from flowwarden.comet_sigma.cli_l1_runtime import register_comet_sigma_subcommands
        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="top")
        register_comet_sigma_subcommands(sub)
        args = parser.parse_args(
            ["comet-sigma", "l3", "flows", "--ignore-flag"]
        )
        assert args.ignore_flag is True


# ---------------------------------------------------------------------------
# cmd_l3_flows — JSON output
# ---------------------------------------------------------------------------

class TestCmdL3FlowsJson:
    def _run(self, graph_dict: dict, extra_args: list[str] | None = None) -> dict:
        from flowwarden.comet_sigma.cli_l3_label_flow import register_l3_flows_subcommand, cmd_l3_flows
        import io

        graph_json = json.dumps(graph_dict)
        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="cmd")
        register_l3_flows_subcommand(sub)
        argv = ["flows", "--stdin", "--ignore-flag", "--format", "json"]
        if extra_args:
            argv.extend(extra_args)
        args = parser.parse_args(argv)

        captured = io.StringIO()
        with patch("sys.stdin", io.StringIO(graph_json)), \
             patch("sys.stdout", captured):
            rc = cmd_l3_flows(args)

        assert rc == 0, f"cmd returned {rc}"
        return json.loads(captured.getvalue())

    def test_json_output_structure(self):
        g = _simple_graph(source_labels=("pii",))
        out = self._run(g.to_json())
        assert out["source"] == "flowwarden.comet_sigma.l3_label_flow"
        assert out["graph_count"] == 1
        assert "labels" in out
        assert "feature_vector" in out

    def test_json_output_label_row(self):
        g = _simple_graph(source_labels=("pii",))
        out = self._run(g.to_json())
        labels = out["labels"]
        assert len(labels) == 1
        row = labels[0]
        assert row["label"] == "pii"
        assert row["path_count"] == 1

    def test_json_output_no_labels(self):
        g = _simple_graph(source_labels=())
        out = self._run(g.to_json())
        assert out["labels"] == []

    def test_flag_off_skips_without_ignore_flag(self, capsys):
        from flowwarden.comet_sigma.cli_l3_label_flow import register_l3_flows_subcommand, cmd_l3_flows
        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="cmd")
        register_l3_flows_subcommand(sub)
        args = parser.parse_args(["flows", "--stdin", "--format", "json"])
        args.ignore_flag = False

        with _env(COMET_SIGMA_L3_FLOWS=""):
            rc = cmd_l3_flows(args)
        assert rc == 0
        captured = capsys.readouterr()
        assert "OFF" in captured.err


# ---------------------------------------------------------------------------
# cmd_l3_flows — table output
# ---------------------------------------------------------------------------

class TestCmdL3FlowsTable:
    def _run_table(self, graph: ProvenanceGraph) -> str:
        from flowwarden.comet_sigma.cli_l3_label_flow import register_l3_flows_subcommand, cmd_l3_flows
        import io

        graph_json = json.dumps(graph.to_json())
        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="cmd")
        register_l3_flows_subcommand(sub)
        args = parser.parse_args(["flows", "--stdin", "--ignore-flag", "--format", "table"])

        captured = io.StringIO()
        with patch("sys.stdin", io.StringIO(graph_json)), \
             patch("sys.stdout", captured):
            rc = cmd_l3_flows(args)

        assert rc == 0
        return captured.getvalue()

    def test_table_contains_label(self):
        out = self._run_table(_simple_graph(source_labels=("pii",)))
        assert "pii" in out

    def test_table_no_labels_message(self):
        out = self._run_table(_simple_graph(source_labels=()))
        assert "no label flows" in out.lower() or out.strip() == ""
