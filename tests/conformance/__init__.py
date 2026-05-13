"""Conformance harnesses for flowwarden (100_STEPS §52, §70).

This package ships two complementary conformance harnesses:

1. **FW-IFC wire-format harness** (``tests.conformance.harness``,
   100_STEPS §52): verifies *format* compliance — label encoding,
   marker codec, policy IR, and attestation bundles against the
   golden vectors under ``specs/fw-ifc/v0.1/vectors/``.

2. **Adapter conformance harness** (``tests.conformance.adapter_harness``,
   100_STEPS §70): verifies *runtime* compliance of adapter wrappers
   (tool adapters and LLM shims) across five behavioral scenarios:
   ``tool_return_tagging``, ``marker_injection``, ``marker_parse``,
   ``policy_enforcement``, and ``structured_errors``.

**Wire-format harness** public surface::

    from tests.conformance import (
        ConformanceTarget, run_conformance, load_vectors,
        HARNESS_FORMAT_VERSION,
    )

**Adapter conformance harness** public surface::

    from tests.conformance import (
        AdapterConformanceTarget, run_adapter_conformance,
        AdapterConformanceReport, ScenarioOutcome,
        ADAPTER_HARNESS_VERSION,
    )
    from tests.conformance.certified_adapters import CERTIFIED_ADAPTERS

CLI::

    python3 -m tests.conformance plan          # FW-IFC wire-format plan
    python3 -m tests.conformance self          # run Python reference target
    python3 -m tests.conformance verify --report report.json

    python3 -m tests.conformance adapters self     # run certified adapters
    python3 -m tests.conformance adapters plan     # emit adapter scenario list
    python3 -m tests.conformance adapters verify --report report.json
"""
from __future__ import annotations

# Wire-format harness (§52)
from .harness import (
    HARNESS_FORMAT_VERSION,
    SUPPORTED_KINDS,
    ConformanceReport,
    ConformanceTarget,
    ConformanceVector,
    NotImplementedForKind,
    PythonReferenceTarget,
    VectorOutcome,
    VectorResult,
    load_vectors,
    run_conformance,
    test_plan,
    verify_external_report,
)

# Adapter conformance harness (§70)
from .adapter_harness import (
    ADAPTER_HARNESS_VERSION,
    ALL_SCENARIO_IDS,
    TOOL_SCENARIOS,
    LLM_SCENARIOS,
    AdapterConformanceTarget,
    AdapterConformanceReport,
    ScenarioOutcome,
    ScenarioResult,
    ScenarioSkipped,
    run_adapter_conformance,
)

__all__ = [
    # Wire-format harness
    "HARNESS_FORMAT_VERSION",
    "SUPPORTED_KINDS",
    "ConformanceReport",
    "ConformanceTarget",
    "ConformanceVector",
    "NotImplementedForKind",
    "PythonReferenceTarget",
    "VectorOutcome",
    "VectorResult",
    "load_vectors",
    "run_conformance",
    "test_plan",
    "verify_external_report",
    # Adapter harness
    "ADAPTER_HARNESS_VERSION",
    "ALL_SCENARIO_IDS",
    "TOOL_SCENARIOS",
    "LLM_SCENARIOS",
    "AdapterConformanceTarget",
    "AdapterConformanceReport",
    "ScenarioOutcome",
    "ScenarioResult",
    "ScenarioSkipped",
    "run_adapter_conformance",
]
