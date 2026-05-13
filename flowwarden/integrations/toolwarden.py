"""flowwarden ↔ toolwarden integration.

Cross-references flowwarden per-call policy decisions with toolwarden's
append-only :class:`~toolwarden.AuditLog`, keyed by a shared ``run_id``,
so a single identifier links:

* **per-call decisions** — each tool invocation under flowwarden produces a
  ``toolwarden.AuditEntry`` whose ``principal`` is ``"flowwarden:<run_id>"``
  and whose ``args`` carry the flowwarden label metadata (``fw_labels_in``,
  ``fw_labels_out``, ``fw_policy_decision``, ``fw_node_id``).

* **cross-call dataflow attestation** — at run end a synthetic
  ``__fw_dataflow_attestation__`` entry is appended to the toolwarden log
  with the flowwarden provenance-graph hash and a flat snapshot of every
  node so regulators can correlate tool-level decisions with the full
  information-flow graph.

Requires the ``toolwarden`` package (``pip install flowwarden[toolwarden]``).
The import of toolwarden is intentionally lazy: this module can be imported
at any time without toolwarden being present; the dependency is only required
when a :class:`ToolwardenAgentRun` context is *entered*.

Usage::

    from flowwarden.integrations.toolwarden import run_with_toolwarden

    policy = \"""
        forbid label(pii) flow_to tool(send_email).
    \"""

    with run_with_toolwarden(policy) as run:
        customer = run.invoke_tool(get_customer, ("cust-1",), {})
        run.llm_call("Summarise", model="stub")

    # run.toolwarden_audit_log now contains one AuditEntry per call,
    # plus a final dataflow-attestation entry, all keyed by run_id.

Cross-referencing after the fact::

    from flowwarden.integrations.toolwarden import (
        cross_reference_decisions,
        dataflow_attestation_for_run,
    )

    entries = cross_reference_decisions(run.run_id, run.toolwarden_audit_log)
    attestation = dataflow_attestation_for_run(run.run_id, run.toolwarden_audit_log)
"""
from __future__ import annotations

import time
from typing import Any, Callable, List, Optional

from ..labels import LabelSet
from ..policy import Policy, parse_policy
from ..runtime import AgentRun, FlowViolation


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Synthetic tool name used for the end-of-run dataflow-attestation entry.
_ATTESTATION_TOOL = "__fw_dataflow_attestation__"

#: ``principal`` prefix written to every per-call toolwarden AuditEntry.
_PRINCIPAL_PREFIX = "flowwarden:"


def _principal(run_id: str) -> str:
    return f"{_PRINCIPAL_PREFIX}{run_id}"


# ---------------------------------------------------------------------------
# ToolwardenAgentRun
# ---------------------------------------------------------------------------


class ToolwardenAgentRun(AgentRun):
    """An :class:`~flowwarden.runtime.AgentRun` that also writes each
    policy decision to a toolwarden :class:`~toolwarden.AuditLog`.

    Every tool call and LLM call produces one ``AuditEntry`` with
    ``principal = "flowwarden:<run_id>"`` so that toolwarden's query API
    can correlate flowwarden decisions with any other toolwarden-guarded
    calls sharing the same log.

    At run end the context manager appends a synthetic
    ``__fw_dataflow_attestation__`` entry carrying the provenance-graph
    hash and a per-node label snapshot, enabling *cross-call* dataflow
    tracing by ``run_id``.

    Requires ``toolwarden`` to be installed.  The dependency is checked
    lazily — importing this module never fails; only entering the context
    manager raises :class:`ImportError` when toolwarden is absent.
    """

    def __init__(
        self,
        policy: Policy,
        *,
        audit_log: Any = None,
        **kw: Any,
    ) -> None:
        super().__init__(policy=policy, **kw)
        self._tw_audit_log = audit_log
        self._tw_AuditEntry: Any = None  # set on __enter__
        self._tw_Outcome: Any = None     # set on __enter__
        self._tw_Decision: Any = None    # set on __enter__

    # ---- lifecycle ---------------------------------------------------------

    def __enter__(self) -> "ToolwardenAgentRun":
        # Import toolwarden lazily so the module is usable without it.
        try:
            from toolwarden.audit import AuditEntry  # type: ignore[import]
            from toolwarden.audit import AuditLog    # type: ignore[import]
            from toolwarden.decision import Decision as TwDecision  # type: ignore[import]
            from toolwarden.decision import Outcome  # type: ignore[import]
        except ImportError as exc:
            raise ImportError(
                "The toolwarden package is required for ToolwardenAgentRun. "
                "Install it with: pip install flowwarden[toolwarden]"
            ) from exc
        self._tw_AuditEntry = AuditEntry
        self._tw_Outcome = Outcome
        self._tw_Decision = TwDecision
        if self._tw_audit_log is None:
            self._tw_audit_log = AuditLog()
        super().__enter__()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        try:
            self._emit_dataflow_attestation(error=exc_type is not None)
        except Exception:
            pass  # Never mask the original exception.
        super().__exit__(exc_type, exc, tb)

    # ---- public property ---------------------------------------------------

    @property
    def toolwarden_audit_log(self) -> Any:
        """The ``toolwarden.AuditLog`` that received all decision entries."""
        return self._tw_audit_log

    # ---- internal helpers --------------------------------------------------

    def _emit_call_entry(
        self,
        *,
        tool_name: str,
        labels_in: LabelSet,
        labels_out: LabelSet,
        fw_policy_decision: str,
        fw_node_id: str,
        outcome_str: str,
        reasons: List[str],
        matched_rules: List[str],
        args_preview: dict,
    ) -> None:
        """Append one toolwarden ``AuditEntry`` for a single flowwarden
        tool or LLM call."""
        if self._tw_AuditEntry is None:
            return
        try:
            Outcome = self._tw_Outcome
            TwDecision = self._tw_Decision
            AuditEntry = self._tw_AuditEntry
        except AttributeError:
            return  # not yet entered

        # Encode the flowwarden label context inside the args dict so
        # toolwarden's query/export tooling can surface it without
        # custom schema changes.
        tw_args = {
            **args_preview,
            "fw_labels_in": [str(l) for l in labels_in],
            "fw_labels_out": [str(l) for l in labels_out],
            "fw_policy_decision": fw_policy_decision,
            "fw_node_id": fw_node_id,
            "fw_run_id": self.run_id,
        }

        # Map flowwarden decision to the nearest toolwarden Outcome.
        if outcome_str == "allow":
            tw_outcome = Outcome.ALLOW
        elif outcome_str in ("deny", "forbid"):
            tw_outcome = Outcome.DENY
        elif outcome_str == "redact":
            tw_outcome = Outcome.REDACT
        else:
            tw_outcome = Outcome.ALLOW

        tw_decision = TwDecision(
            outcome=tw_outcome,
            tool=tool_name,
            args=tw_args,
            reasons=reasons,
            matched_rules=matched_rules,
            metadata={"fw_run_id": self.run_id},
        )
        entry = AuditEntry.from_decision(
            tw_decision,
            principal=_principal(self.run_id),
            ts=time.time(),
            policy_version_id=self.policy_version,
        )
        self._tw_audit_log.record(entry)

    def _emit_dataflow_attestation(self, *, error: bool) -> None:
        """Write the end-of-run cross-call attestation entry."""
        if self._tw_AuditEntry is None:
            return

        Outcome = self._tw_Outcome
        TwDecision = self._tw_Decision
        AuditEntry = self._tw_AuditEntry

        # Build a compact provenance snapshot: {node_id: labels_out}
        provenance_snapshot: dict[str, Any] = {}
        try:
            for node in self.graph.nodes.values():
                provenance_snapshot[node.id] = [
                    str(l) for l in getattr(node, "labels_out", LabelSet())
                ]
            graph_hash = self.graph.hash()
        except Exception:
            graph_hash = ""

        tw_decision = TwDecision(
            outcome=Outcome.ALLOW,
            tool=_ATTESTATION_TOOL,
            args={
                "fw_run_id": self.run_id,
                "fw_graph_hash": graph_hash,
                "fw_policy_version": self.policy_version,
                "fw_status": "error" if error else "ok",
                "fw_provenance_snapshot": provenance_snapshot,
            },
            reasons=[],
            matched_rules=[],
            metadata={"fw_run_id": self.run_id},
        )
        entry = AuditEntry.from_decision(
            tw_decision,
            principal=_principal(self.run_id),
            ts=time.time(),
            policy_version_id=self.policy_version,
        )
        self._tw_audit_log.record(entry)

    # ---- overrides ---------------------------------------------------------

    def invoke_tool(self, spec: Any, args: tuple, kwargs: dict) -> Any:
        """Run ``spec`` with policy enforcement and toolwarden recording."""
        start = len(self.runlog.events)
        try:
            return super().invoke_tool(spec, args, kwargs)
        except FlowViolation:
            raise
        finally:
            self._mirror_new_events(start, "tool")

    def llm_call(
        self,
        prompt: str,
        *,
        model: str = "stub",
        rewrite: Optional[Callable[[str], str]] = None,
        labelled_inputs: Any = None,
    ) -> str:
        """Run an LLM step with policy enforcement and toolwarden recording."""
        start = len(self.runlog.events)
        try:
            return super().llm_call(
                prompt, model=model, rewrite=rewrite, labelled_inputs=labelled_inputs
            )
        except FlowViolation:
            raise
        finally:
            self._mirror_new_events(start, "llm")

    def _mirror_new_events(self, start: int, call_kind: str) -> None:
        """Translate runlog events since *start* into toolwarden entries."""
        new_events = self.runlog.events[start:]
        # Aggregate labels_in / labels_out and decision across all events
        # produced by this single logical call.
        labels_in: list[str] = []
        labels_out: list[str] = []
        fw_policy_decision = "allow"
        fw_node_id = ""
        name = ""
        matched_rules: list[str] = []
        reasons: list[str] = []
        call_event: dict | None = None

        for ev in new_events:
            event_type = ev.get("event", "")
            if event_type in ("tool_call", "llm_call") and call_event is None:
                call_event = ev
                name = ev.get("name") or ev.get("model") or call_kind
                labels_in = list(ev.get("labels_in", []))
                labels_out = list(ev.get("labels_out", []))
                fw_node_id = ev.get("node_id", "")
            elif event_type == "decision":
                if ev.get("fired"):
                    fw_policy_decision = ev.get("decision", "allow")
                    rule = ev.get("rule", "")
                    if rule:
                        matched_rules.append(rule)
            elif event_type == "violation":
                fw_policy_decision = "deny"
                reasons.append(ev.get("message", ""))

        if call_event is None:
            return  # nothing to mirror

        self._emit_call_entry(
            tool_name=name,
            labels_in=LabelSet(),   # already serialised as strings
            labels_out=LabelSet(),
            fw_policy_decision=fw_policy_decision,
            fw_node_id=fw_node_id,
            outcome_str=fw_policy_decision,
            reasons=reasons,
            matched_rules=matched_rules,
            args_preview={
                "fw_labels_in": labels_in,
                "fw_labels_out": labels_out,
            },
        )


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------


def run_with_toolwarden(
    policy_source: "str | Policy",
    *,
    audit_log: Any = None,
    **kw: Any,
) -> ToolwardenAgentRun:
    """Return a :class:`ToolwardenAgentRun` that cross-references decisions.

    This is the primary entry point for the toolwarden integration::

        with run_with_toolwarden(policy_text) as run:
            result = run.invoke_tool(my_tool, ("arg",), {})

    *policy_source* can be a policy text string or an existing
    :class:`~flowwarden.policy.Policy` object.

    *audit_log* is an optional pre-existing ``toolwarden.AuditLog``
    instance.  If ``None``, an in-memory log is created automatically
    and accessible via :attr:`ToolwardenAgentRun.toolwarden_audit_log`.

    Requires the ``toolwarden`` package to be installed.
    """
    policy = (
        policy_source
        if isinstance(policy_source, Policy)
        else parse_policy(policy_source)
    )
    return ToolwardenAgentRun(policy=policy, audit_log=audit_log, **kw)


# ---------------------------------------------------------------------------
# Query helpers
# ---------------------------------------------------------------------------


def cross_reference_decisions(
    run_id: str,
    audit_log: Any,
) -> List[Any]:
    """Return all toolwarden ``AuditEntry`` objects in *audit_log* that
    belong to the flowwarden run identified by *run_id*.

    Entries are filtered by ``principal == "flowwarden:<run_id>"``.
    The end-of-run dataflow-attestation entry (tool ==
    ``__fw_dataflow_attestation__``) is **included** so callers can
    iterate over the complete run in one list.

    Returns an empty list if no entries match.
    """
    principal = _principal(run_id)
    return [
        e for e in audit_log.entries
        if getattr(e, "principal", None) == principal
    ]


def dataflow_attestation_for_run(
    run_id: str,
    audit_log: Any,
) -> Any:
    """Return the dataflow-attestation ``AuditEntry`` for *run_id*, or
    ``None`` if the run has not yet ended / was not recorded.

    The attestation entry holds the full provenance-graph hash and a
    per-node label snapshot under ``entry.args``, making it the
    single-stop record for cross-call dataflow tracing.
    """
    principal = _principal(run_id)
    for e in reversed(audit_log.entries):
        if (
            getattr(e, "principal", None) == principal
            and getattr(e, "tool", None) == _ATTESTATION_TOOL
        ):
            return e
    return None


def per_call_decisions(
    run_id: str,
    audit_log: Any,
) -> List[Any]:
    """Return only the *per-call* ``AuditEntry`` objects for *run_id*.

    Like :func:`cross_reference_decisions` but excludes the end-of-run
    ``__fw_dataflow_attestation__`` entry, giving callers a clean list
    of one entry per tool / LLM call.
    """
    principal = _principal(run_id)
    return [
        e for e in audit_log.entries
        if (
            getattr(e, "principal", None) == principal
            and getattr(e, "tool", None) != _ATTESTATION_TOOL
        )
    ]
