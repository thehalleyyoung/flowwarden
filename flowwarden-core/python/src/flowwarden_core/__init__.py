"""Rust-accelerated core for flowwarden.

This package exposes the compiled Rust extension ``_fw_core`` which
provides the label model, skeleton policy parser, and provenance-graph
evaluator implemented in ``flowwarden-core/crates/``.

Build instructions::

    maturin develop --manifest-path flowwarden-core/python/pyproject.toml
"""
from __future__ import annotations

from flowwarden_core._fw_core import (  # noqa: F401
    Label,
    LabelSet,
    Effect,
    Rule,
    Policy,
    Decision,
    ProvenanceNode,
    ProvenanceEdge,
    ProvenanceGraph,
    NodeDecision,
    parse_skeleton_policy,
    evaluate_graph,
    version,
    crate_versions,
)

__all__ = [
    "Label",
    "LabelSet",
    "Effect",
    "Rule",
    "Policy",
    "Decision",
    "ProvenanceNode",
    "ProvenanceEdge",
    "ProvenanceGraph",
    "NodeDecision",
    "parse_skeleton_policy",
    "evaluate_graph",
    "version",
    "crate_versions",
]
