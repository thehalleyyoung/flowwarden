"""flowwarden — cross-tool dataflow taint analyzer for LLM-agent toolchains.

This is the v0 vertical slice: label model, @tool decorator, marker
sidechannel, provenance graph, mini policy DSL, runtime middleware,
and signed CycloneDX-AI attestations.

The README spec is the ceiling we are climbing toward; this module is
the load-bearing skeleton that the rest of the milestones extend.
"""
from .labels import Label, Lattice, LabelSet
from .tools import tool, ToolSpec, get_tool_registry
from .runtime import AgentRun, install, FlowViolation, redact_value
from .sidechannel import Sidechannel, MarkerSpan, embed_markers, parse_markers
from .provenance.graph import ProvenanceGraph, ProvenanceNode, ProvenanceEdge
from .policy import parse_policy, Policy, Rule, Decision, TemporalRule, EventPredicate
from .provenance.attestation import (
    ProvenanceAttestation,
    sign_attestation,
    verify_attestation,
)
from .runlog import RunLog, ExplainSelector, render_explain
from .embedding import (
    embed,
    cosine,
    embedding_label_recovery,
    EMBED_DIM,
    DEFAULT_THRESHOLD as EMBEDDING_DEFAULT_THRESHOLD,
    EmbeddingBackend,
    HashedNGramBackend,
    fit_idf,
    default_idf_weights,
    get_default_backend,
    set_default_backend,
    IDF_DEFAULT_THRESHOLD,
)
from .calibration import (
    CalibrationPoint,
    CalibrationReport,
    sweep as calibrate_sweep,
    recommend_threshold,
    load_corpus as load_calibration_corpus,
    ConfidenceInterval,
    wilson_interval,
    point_with_ci,
    CostModel,
    min_cost_threshold,
    pr_auc,
    StratifiedReport,
    stratified_sweep,
    KindThresholdMap,
    fit_kind_thresholds,
)
from .visualize import (
    to_dot,
    to_mermaid,
    to_cytoscape,
    to_html,
    compute_violation_paths,
    slice_graph,
)
from .adapters import (
    OpenAIToolBinding,
    wrap_openai_tool,
    wrap_openai_tools,
    discover_openai_tools,
    LangChainToolBinding,
    wrap_langchain_tool,
    wrap_langchain_tools,
    MCPToolBinding,
    wrap_mcp_server,
    wrap_mcp_tool,
    LLMShim,
    wrap_openai_llm,
    wrap_anthropic_llm,
    wrap_bedrock_llm,
    wrap_vllm_llm,
)
from .regression import (
    RunMetrics,
    RegressionAlert,
    RegressionReport,
    RegressionThresholds,
    summarize_run,
    summarize_runlog,
    summarize_runs,
    aggregate as aggregate_run_metrics,
    analyze as analyze_regression,
    to_markdown as regression_to_markdown,
    to_json as regression_to_json,
)
from .replay import (
    LLMTrace,
    TraceVerdict,
    ReplayClassReport,
    ReplayReport,
    load_replay_corpus,
    evaluate_replay_corpus,
    DEFAULT_REPLAY_CORPUS,
)


def starter_policy_path():
    """Return the bundled 20-rule starter policy path (m4 deliverable).

    Use as: ``parse_policy(starter_policy_path().read_text())``.
    """
    from pathlib import Path
    return Path(__file__).resolve().parent / "policies" / "starter.fw"


def load_starter_policy() -> "Policy":
    """Parse and return the bundled starter policy."""
    return parse_policy(starter_policy_path().read_text(encoding="utf-8"))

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
    "redact_value",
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
    "TemporalRule",
    "EventPredicate",
    "ProvenanceAttestation",
    "sign_attestation",
    "verify_attestation",
    "RunLog",
    "ExplainSelector",
    "render_explain",
    "embed",
    "cosine",
    "embedding_label_recovery",
    "EMBED_DIM",
    "EMBEDDING_DEFAULT_THRESHOLD",
    "EmbeddingBackend",
    "HashedNGramBackend",
    "fit_idf",
    "default_idf_weights",
    "get_default_backend",
    "set_default_backend",
    "IDF_DEFAULT_THRESHOLD",
    "CalibrationPoint",
    "CalibrationReport",
    "calibrate_sweep",
    "recommend_threshold",
    "load_calibration_corpus",
    "ConfidenceInterval",
    "wilson_interval",
    "point_with_ci",
    "CostModel",
    "min_cost_threshold",
    "pr_auc",
    "StratifiedReport",
    "stratified_sweep",
    "KindThresholdMap",
    "fit_kind_thresholds",
    "starter_policy_path",
    "load_starter_policy",
    "LLMTrace",
    "TraceVerdict",
    "ReplayClassReport",
    "ReplayReport",
    "load_replay_corpus",
    "evaluate_replay_corpus",
    "DEFAULT_REPLAY_CORPUS",
    "RunMetrics",
    "RegressionAlert",
    "RegressionReport",
    "RegressionThresholds",
    "summarize_run",
    "summarize_runlog",
    "summarize_runs",
    "aggregate_run_metrics",
    "analyze_regression",
    "regression_to_markdown",
    "regression_to_json",
    "to_dot",
    "to_mermaid",
    "to_cytoscape",
    "to_html",
    "compute_violation_paths",
    "slice_graph",
    "OpenAIToolBinding",
    "wrap_openai_tool",
    "wrap_openai_tools",
    "discover_openai_tools",
    "LangChainToolBinding",
    "wrap_langchain_tool",
    "wrap_langchain_tools",
    "MCPToolBinding",
    "wrap_mcp_server",
    "wrap_mcp_tool",
    "LLMShim",
    "wrap_openai_llm",
    "wrap_anthropic_llm",
    "wrap_bedrock_llm",
    "wrap_vllm_llm",
]

__version__ = "0.0.1"
