"""Runtime middleware: AgentRun, install(), FlowViolation."""
from __future__ import annotations

import contextvars
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from ..labels import Label, LabelSet
from ..policy import Policy, Decision, Rule, TemporalRule, parse_policy
from ..provenance.graph import ProvenanceGraph, ProvenanceNode, ProvenanceEdge
from ..runlog import RunLog
from ..sidechannel import (
    Sidechannel,
    MarkerSpan,
    embed_markers,
    parse_markers,
    approximate_label_recovery,
    strip_markers,
)
from ..tools import ToolSpec


_current_run: contextvars.ContextVar["AgentRun | None"] = contextvars.ContextVar(
    "flowwarden_current_run", default=None
)


def current_run() -> "AgentRun | None":
    return _current_run.get()


def _redaction_sentinel(labels: LabelSet) -> str:
    """Return the user-visible placeholder for a redacted span.

    Stable, machine-parseable form used in tool-arg redaction, LLM-prompt
    redaction, and run-log preview lines so downstream auditors can grep
    for ``[REDACTED:`` and recover what label removed which span.
    """
    names = ",".join(sorted(l.name for l in labels)) if labels else "label"
    return f"[REDACTED:{names}]"


def redact_value(value: Any, tainted: dict[str, LabelSet]) -> tuple[Any, list[dict[str, Any]]]:
    """Redact every tainted substring in ``value`` recursively.

    ``tainted`` maps known tainted strings (typically the bytes returned
    by an upstream ``@tool``) to the LabelSet they carry. Returns the
    redacted value plus a list of per-substring redaction records so the
    caller can attribute each redaction back to a label/source for the
    run-log and provenance graph.
    """
    records: list[dict[str, Any]] = []

    # Process longer taints first so that a short taint that is a
    # substring of a longer one (e.g. "Doe" vs "Jane Doe") cannot
    # leave a partial leak after the longer span is replaced.
    _ordered_taints = sorted(tainted.items(), key=lambda kv: -len(kv[0]))

    def _go(v: Any) -> Any:
        if isinstance(v, str):
            redacted = v
            for taint, labels in _ordered_taints:
                if not taint or taint not in redacted:
                    continue
                sentinel = _redaction_sentinel(labels)
                count = redacted.count(taint)
                redacted = redacted.replace(taint, sentinel)
                records.append({
                    "labels": sorted(l.name for l in labels),
                    "bytes_removed": len(taint) * count,
                    "occurrences": count,
                    "replacement": sentinel,
                })
            return redacted
        if isinstance(v, dict):
            return {k: _go(item) for k, item in v.items()}
        if isinstance(v, list):
            return [_go(item) for item in v]
        if isinstance(v, tuple):
            return tuple(_go(item) for item in v)
        return v

    out = _go(value)
    return out, records


class FlowViolation(RuntimeError):
    def __init__(self, rule: Rule, *, source: str, sink: str, labels: LabelSet, via: list[str]) -> None:
        self.rule = rule
        self.source = source
        self.sink = sink
        self.labels = labels
        self.via = via
        msg = (
            f"FlowViolation: rule [policy.fw:{rule.line}] {rule}\n"
            f"  labels:   [{', '.join(sorted(l.name for l in labels))}]\n"
            f"  sink:     {sink}\n"
            f"  via:      {' -> '.join(via) if via else '(direct)'}\n"
            f"  decision: FORBID"
        )
        super().__init__(msg)


@dataclass
class AgentRun:
    """A single agent invocation, owning the provenance DAG."""

    policy: Policy
    run_id: str = field(default_factory=lambda: secrets.token_hex(8))
    sidechannel: Sidechannel = field(default_factory=Sidechannel)
    graph: ProvenanceGraph = field(init=False)
    runlog: RunLog = field(default_factory=RunLog)
    policy_version: str = "policy.fw@v0"
    decisions: list[dict[str, Any]] = field(default_factory=list)
    last_tool_labels: dict[str, LabelSet] = field(default_factory=dict)
    redactions: list[dict[str, Any]] = field(default_factory=list)
    event_log: list[dict[str, Any]] = field(default_factory=list)
    _last_tool_node_id: str | None = None
    _node_counter: int = 0
    _step_counter: int = 0

    def __post_init__(self) -> None:
        self.graph = ProvenanceGraph(run_id=self.run_id)
        self.runlog.append(
            event="run_start",
            run_id=self.run_id,
            policy_version=self.policy_version,
        )

    def _next_step(self) -> int:
        self._step_counter += 1
        return self._step_counter

    def __enter__(self) -> "AgentRun":
        self._token = _current_run.set(self)
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        _current_run.reset(self._token)

    def _new_id(self, prefix: str) -> str:
        self._node_counter += 1
        return f"{prefix}{self._node_counter}"

    # --- temporal-rule support -------------------------------------------

    def declare_event(self, name: str, **metadata: Any) -> None:
        """Record a custom agent event (e.g. ``authority_check``).

        Custom events are matched by bare-IDENT event predicates in
        temporal policy rules of the form
        ``require <name> before tool(write_*)``. They are written to
        both the in-memory ``event_log`` and the JSONL run-log so an
        auditor can replay the ordering offline.
        """
        entry = {"kind": "event", "name": name, "metadata": dict(metadata)}
        self.event_log.append(entry)
        self.runlog.append(
            event="agent_event",
            step=self._next_step(),
            name=name,
            metadata=metadata or {},
        )

    def _record_event(self, kind: str, name: str) -> None:
        self.event_log.append({"kind": kind, "name": name})

    def _check_temporal(self, kind: str, name: str) -> None:
        """Evaluate every applicable temporal rule; raise on REQUIRE_FAIL.

        Called BEFORE the actual tool/llm invocation runs, so a
        ``require authority_check before tool(write_*)`` rule blocks
        the side-effect rather than just logging it.
        """
        verdicts = self.policy.evaluate_temporal(
            kind=kind, name=name, event_log=self.event_log
        )
        for rule, decision in verdicts:
            if decision == Decision.REQUIRE_OK:
                self.decisions.append({"rule": str(rule), "fired": True, "decision": "REQUIRE_OK"})
                self.runlog.append(
                    event="decision",
                    step=self._next_step(),
                    rule=str(rule),
                    rule_line=rule.line,
                    fired=True,
                    decision="REQUIRE_OK",
                )
                continue
            # REQUIRE_FAIL: block the call.
            self.decisions.append({"rule": str(rule), "fired": True, "decision": "REQUIRE_FAIL"})
            step = self._next_step()
            self.runlog.append(
                event="decision",
                step=step,
                rule=str(rule),
                rule_line=rule.line,
                fired=True,
                decision="REQUIRE_FAIL",
            )
            self.runlog.append(
                event="violation",
                step=self._next_step(),
                rule_line=rule.line,
                sink=name,
                kind="temporal",
                required_event=str(rule.required_event),
                when_preceded=str(rule.when_preceded) if rule.when_preceded else None,
            )
            raise FlowViolation(
                rule, source="<temporal>", sink=name,
                labels=LabelSet(), via=[self._last_tool_node_id or ""],
            )

    # --- tool calls -------------------------------------------------------

    def invoke_tool(self, spec: ToolSpec, args: tuple, kwargs: dict) -> Any:
        node_id = self._new_id("t")

        # Temporal-rule check fires before any data-flow evaluation so
        # a missing authority_check blocks the side-effect.
        self._check_temporal(kind="tool", name=spec.name)

        # Compute the labels arriving at this sink, by inspecting kwargs that
        # match arg names whose values are previously labelled tool outputs.
        labels_in = LabelSet()
        sources: list[str] = []
        for k, v in kwargs.items():
            tag = self._label_of_value(v)
            if tag:
                labels_in = labels_in.join(tag)
                sources.append(f"arg:{k}")
        for v in args:
            tag = self._label_of_value(v)
            if tag:
                labels_in = labels_in.join(tag)

        # Policy evaluation BEFORE the actual call.
        ctx = {"tool": {"name": spec.name, **dict(spec.accepts.get("__attrs__", {}))}}
        verdicts = self.policy.evaluate_flow(labels_in, kind="tool", name=spec.name, ctx=ctx)
        # An ALLOW rule that explicitly matches negates a FORBID with same labels.
        forbid_rules = [(r, d) for r, d in verdicts if d == Decision.FORBID]
        allow_rules = [(r, d) for r, d in verdicts if d == Decision.ALLOW]
        redact_rules = [(r, d) for r, d in verdicts if d == Decision.REDACT]
        for rule, _ in forbid_rules:
            self.decisions.append({"rule": str(rule), "fired": True, "decision": "FORBID"})
            step = self._next_step()
            self.runlog.append(
                event="decision",
                step=step,
                rule=str(rule),
                rule_line=rule.line,
                fired=True,
                decision="FORBID",
            )
            self.runlog.append(
                event="violation",
                step=step,
                rule_line=rule.line,
                sink=spec.name,
                labels=sorted(l.name for l in labels_in),
            )
            node = ProvenanceNode(
                id=node_id,
                kind="tool_call",
                name=spec.name,
                labels_in=labels_in,
                policy_decision="FORBID",
                metadata={"rule_line": rule.line, "rule": str(rule)},
            )
            self.graph.add_node(node)
            if self._last_tool_node_id:
                self.graph.add_edge(ProvenanceEdge(src=self._last_tool_node_id, dst=node_id, labels=labels_in, channel="data"))
            self.runlog.append(
                event="tool_call",
                step=self._next_step(),
                node_id=node_id,
                name=spec.name,
                labels_in=sorted(l.name for l in labels_in),
                labels_out=[],
                policy_decision="FORBID",
                metadata={"rule_line": rule.line, "rule": str(rule)},
            )
            raise FlowViolation(rule, source=",".join(sources) or "<input>", sink=spec.name, labels=labels_in, via=[self._last_tool_node_id or ""])
        for rule, _ in allow_rules:
            self.decisions.append({"rule": str(rule), "fired": True, "decision": "ALLOW"})
            self.runlog.append(
                event="decision",
                step=self._next_step(),
                rule=str(rule),
                rule_line=rule.line,
                fired=True,
                decision="ALLOW",
            )

        # ---- redaction path ------------------------------------------------
        # No FORBID matched, but one or more REDACT rules did. Strip every
        # tainted span whose labels match a redact-rule's label predicate
        # from the args/kwargs before the tool actually runs. The tool sees
        # ``[REDACTED:pii]`` placeholders instead of the raw bytes.
        call_args, call_kwargs = args, kwargs
        applied_redactions: list[dict[str, Any]] = []
        if redact_rules:
            redact_label_filter: list = [r.label for r, _ in redact_rules]
            tainted = {
                text: lbls
                for text, lbls in self.last_tool_labels.items()
                if any(pred is None or pred.matches(lbls) for pred in redact_label_filter)
            }
            if tainted:
                new_args, recs_a = redact_value(list(args), tainted)
                new_kwargs, recs_k = redact_value(dict(kwargs), tainted)
                call_args = tuple(new_args)
                call_kwargs = new_kwargs
                applied_redactions = recs_a + recs_k
                for rule, _ in redact_rules:
                    self.decisions.append({"rule": str(rule), "fired": True, "decision": "REDACT"})
                    self.runlog.append(
                        event="decision",
                        step=self._next_step(),
                        rule=str(rule),
                        rule_line=rule.line,
                        fired=True,
                        decision="REDACT",
                    )
                if applied_redactions:
                    total_bytes = sum(r["bytes_removed"] for r in applied_redactions)
                    record = {
                        "node_id": node_id,
                        "sink_kind": "tool",
                        "sink_name": spec.name,
                        "rules": [str(r) for r, _ in redact_rules],
                        "rule_lines": [r.line for r, _ in redact_rules],
                        "redacted_spans": applied_redactions,
                        "bytes_removed": total_bytes,
                    }
                    self.redactions.append(record)
                    self.runlog.append(
                        event="redaction",
                        step=self._next_step(),
                        node_id=node_id,
                        sink_kind="tool",
                        sink_name=spec.name,
                        bytes_removed=total_bytes,
                        spans=applied_redactions,
                    )

        result = spec.fn(*call_args, **call_kwargs)
        # Append this tool invocation to the event log so subsequent
        # temporal rules can reference it via ``tool(name)`` predicates.
        self._record_event("tool", spec.name)
        # Result-side labels: when redaction stripped every tainted span on
        # the way in, the call cannot be considered to carry those labels
        # forward. Tools whose ``returns=`` declares fresh labels still get
        # them; only the inherited input labels are dropped.
        labels_out = spec.labels_for_result(call_args, call_kwargs, result)

        decision_str = "REDACT" if applied_redactions else ("ALLOW" if not forbid_rules else "FORBID")
        node = ProvenanceNode(
            id=node_id,
            kind="tool_call",
            name=spec.name,
            labels_in=labels_in,
            labels_out=labels_out,
            policy_decision=decision_str,
        )
        self.graph.add_node(node)
        if self._last_tool_node_id:
            self.graph.add_edge(ProvenanceEdge(src=self._last_tool_node_id, dst=node_id, labels=labels_in, channel="data"))
        self._last_tool_node_id = node_id
        result_preview = (str(result)[:160] + "...") if isinstance(result, str) and len(result) > 160 else (str(result) if result is not None else "")
        byte_range = [0, len(str(result))] if isinstance(result, str) else None
        self.runlog.append(
            event="tool_call",
            step=self._next_step(),
            node_id=node_id,
            name=spec.name,
            labels_in=sorted(l.name for l in labels_in),
            labels_out=sorted(l.name for l in labels_out),
            policy_decision=decision_str,
            result_preview=result_preview,
            byte_range=byte_range,
        )

        if labels_out and isinstance(result, str):
            self.last_tool_labels[result] = labels_out
        return result

    def _label_of_value(self, value: Any) -> LabelSet:
        """Return the join of all known taint labels carried by ``value``.

        Matches values that are exactly a previously-labelled tool output
        AND values that *contain* a labelled output as a substring (so a
        composed prompt like ``f"refund: {record}"`` still carries the
        record's labels into the next sink).
        """
        if not isinstance(value, str):
            return LabelSet()
        if value in self.last_tool_labels:
            return self.last_tool_labels[value]
        joined = LabelSet()
        for taint, lbls in self.last_tool_labels.items():
            if taint and taint in value:
                joined = joined.join(lbls)
        return joined

    # --- LLM calls --------------------------------------------------------

    def llm_call(
        self,
        prompt: str,
        *,
        model: str = "stub",
        rewrite: Callable[[str], str] | None = None,
        labelled_inputs: Iterable[tuple[str, LabelSet]] | None = None,
    ) -> str:
        """Run an LLM step with marker-sidechannel + label propagation.

        ``rewrite`` is the actual LLM call (defaults to identity, which
        models a perfect marker-preserving model — useful for tests).
        ``labelled_inputs`` lets callers pre-declare which substrings of
        ``prompt`` carry which labels; if omitted, we infer from values
        previously returned by ``invoke_tool``.
        """
        node_id = self._new_id("l")
        # Temporal-rule check on the LLM sink (e.g. require pii_review
        # before llm_call(*) when tool(crm_*) preceded).
        self._check_temporal(kind="llm_call", name=model)
        if labelled_inputs is None:
            labelled_inputs = [(text, labels) for text, labels in self.last_tool_labels.items() if text in prompt]
        labelled_inputs = list(labelled_inputs)

        # ---- redaction at the LLM sink ------------------------------------
        # Evaluate redact rules whose sink matches ``llm_call(*)`` against
        # the join of all currently-labelled spans. Any span whose labels
        # match a redact predicate is replaced by ``[REDACTED:...]`` in
        # the prompt before either marker insertion or the rewriter call.
        prompt_for_llm = prompt
        applied_redactions: list[dict[str, Any]] = []
        kept_inputs: list[tuple[str, LabelSet]] = []
        if labelled_inputs:
            joined = LabelSet()
            for _, lbls in labelled_inputs:
                joined = joined.join(lbls)
            verdicts = self.policy.evaluate_flow(
                joined, kind="llm_call", name=model, ctx={"llm": {"model": model}}
            )
            forbid_rules = [(r, d) for r, d in verdicts if d == Decision.FORBID]
            redact_rules = [(r, d) for r, d in verdicts if d == Decision.REDACT]
            if forbid_rules:
                rule, _ = forbid_rules[0]
                self.decisions.append({"rule": str(rule), "fired": True, "decision": "FORBID"})
                self.runlog.append(
                    event="decision", step=self._next_step(),
                    rule=str(rule), rule_line=rule.line,
                    fired=True, decision="FORBID",
                )
                self.runlog.append(
                    event="violation", step=self._next_step(),
                    rule_line=rule.line, sink=f"llm:{model}",
                    labels=sorted(l.name for l in joined),
                )
                raise FlowViolation(
                    rule, source="<llm_input>", sink=f"llm:{model}",
                    labels=joined, via=[self._last_tool_node_id or ""],
                )
            if redact_rules:
                preds = [r.label for r, _ in redact_rules]
                for text, lbls in labelled_inputs:
                    if any(p is None or p.matches(lbls) for p in preds) and text in prompt_for_llm:
                        sentinel = _redaction_sentinel(lbls)
                        count = prompt_for_llm.count(text)
                        prompt_for_llm = prompt_for_llm.replace(text, sentinel)
                        applied_redactions.append({
                            "labels": sorted(l.name for l in lbls),
                            "bytes_removed": len(text) * count,
                            "occurrences": count,
                            "replacement": sentinel,
                        })
                    else:
                        kept_inputs.append((text, lbls))
                for rule, _ in redact_rules:
                    self.decisions.append({"rule": str(rule), "fired": True, "decision": "REDACT"})
                    self.runlog.append(
                        event="decision", step=self._next_step(),
                        rule=str(rule), rule_line=rule.line,
                        fired=True, decision="REDACT",
                    )
                if applied_redactions:
                    total = sum(r["bytes_removed"] for r in applied_redactions)
                    self.redactions.append({
                        "node_id": node_id,
                        "sink_kind": "llm",
                        "sink_name": model,
                        "rules": [str(r) for r, _ in redact_rules],
                        "rule_lines": [r.line for r, _ in redact_rules],
                        "redacted_spans": applied_redactions,
                        "bytes_removed": total,
                    })
                    self.runlog.append(
                        event="redaction", step=self._next_step(),
                        node_id=node_id, sink_kind="llm",
                        sink_name=model, bytes_removed=total,
                        spans=applied_redactions,
                    )
                labelled_inputs = kept_inputs

        marked, _ = embed_markers(prompt_for_llm, labelled_inputs, sidechannel=self.sidechannel)

        rewriter = rewrite or (lambda x: x)
        raw_response = rewriter(marked)
        self._record_event("llm_call", model)

        spans_in = parse_markers(marked, self.sidechannel)
        spans_out = parse_markers(raw_response, self.sidechannel)

        # Marker-loss fallback.
        if labelled_inputs and not spans_out:
            spans_out = approximate_label_recovery(raw_response, self.sidechannel)

        labels_out = LabelSet()
        for s in spans_out:
            labels_out = labels_out.join(s.labels)

        clean_response = strip_markers(raw_response)
        node = ProvenanceNode(
            id=node_id,
            kind="llm_call",
            name=model,
            labels_in=LabelSet().join({l for s in spans_in for l in s.labels}),
            labels_out=labels_out,
            markers_in=[s.id for s in spans_in],
            markers_out=[s.id for s in spans_out],
            byte_range=(0, len(clean_response)),
        )
        self.graph.add_node(node)
        if self._last_tool_node_id:
            self.graph.add_edge(
                ProvenanceEdge(
                    src=self._last_tool_node_id,
                    dst=node_id,
                    labels=node.labels_in,
                    channel="marker:" + ",".join(node.markers_in) if node.markers_in else "data",
                )
            )

        if labels_out:
            self.last_tool_labels[clean_response] = labels_out
            self.graph.label_inheritance.append(
                {
                    "output_bytes": [0, len(clean_response)],
                    "labels": sorted(l.name for l in labels_out),
                    "via": [node_id] + ([self._last_tool_node_id] if self._last_tool_node_id else []),
                }
            )
        else:
            self.graph.label_inheritance.append(
                {"output_bytes": [0, len(clean_response)], "labels": [], "via": [node_id]}
            )
        self._last_tool_node_id = node_id
        preview = clean_response[:160] + ("..." if len(clean_response) > 160 else "")
        self.runlog.append(
            event="llm_call",
            step=self._next_step(),
            node_id=node_id,
            model=model,
            labels_in=sorted(l.name for l in node.labels_in),
            labels_out=sorted(l.name for l in labels_out),
            markers_in=list(node.markers_in),
            markers_out=list(node.markers_out),
            byte_range=[0, len(clean_response)],
            response_preview=preview,
        )
        return clean_response

    # --- summary ----------------------------------------------------------

    def summary(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "graph": self.graph.to_json(),
            "decisions": list(self.decisions),
        }

    def write_runlog(self, path: str | "Path", *, response_text: str | None = None) -> "Path":
        """Persist the run as a JSONL trace at ``path``."""
        from pathlib import Path as _P
        if not any(e.get("event") == "run_end" for e in self.runlog.events):
            self.runlog.append(
                event="run_end",
                run_id=self.run_id,
                graph_hash=self.graph.hash(),
                response_text=response_text or "",
                policy_version=self.policy_version,
            )
        return self.runlog.write(_P(path))


def install(policy_source: str | Policy) -> AgentRun:
    """Spawn an AgentRun bound to the given policy source/object.

    Use as ``with install(policy_text) as run: ...``.
    """
    policy = policy_source if isinstance(policy_source, Policy) else parse_policy(policy_source)
    return AgentRun(policy=policy)


# ``guard`` is the preferred alias for ``install`` — same behaviour,
# shorter name, context-manager friendly.
guard = install
