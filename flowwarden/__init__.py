"""flowwarden — cross-tool dataflow taint analyzer for LLM-agent toolchains.

This is the v0 vertical slice: label model, @tool decorator, marker
sidechannel, provenance graph, mini policy DSL, runtime middleware,
and signed CycloneDX-AI attestations.

The README spec is the ceiling we are climbing toward; this module is
the load-bearing skeleton that the rest of the milestones extend.
"""
from .labels import Label, Lattice, LabelSet
from .tools import tool, ToolSpec, get_tool_registry
from .runtime import AgentRun, install, FlowViolation
from .sidechannel import Sidechannel, MarkerSpan, embed_markers, parse_markers
from .provenance.graph import ProvenanceGraph, ProvenanceNode, ProvenanceEdge
from .policy import parse_policy, Policy, Rule, Decision
from .provenance.attestation import (
    ProvenanceAttestation,
    sign_attestation,
    verify_attestation,
)
from .runlog import RunLog, ExplainSelector, render_explain

__all__ = [
    "Label",
    "Lattice",
    "LabelSet",
    "tool",
    "ToolSpec",
    "get_tool_registry",
    "AgentRun",
    "install",
    "FlowViolation",
    "Sidechannel",
    "MarkerSpan",
    "embed_markers",
    "parse_markers",
    "ProvenanceGraph",
    "ProvenanceNode",
    "ProvenanceEdge",
    "parse_policy",
    "Policy",
    "Rule",
    "Decision",
    "ProvenanceAttestation",
    "sign_attestation",
    "verify_attestation",
    "RunLog",
    "ExplainSelector",
    "render_explain",
]

__version__ = "0.0.1"
