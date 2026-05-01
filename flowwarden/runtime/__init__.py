"""Runtime middleware: AgentRun, install(), FlowViolation."""
from __future__ import annotations

import contextvars
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from ..labels import Label, LabelSet
from ..policy import Policy, Decision, Rule, parse_policy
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

    # --- tool calls -------------------------------------------------------

    def invoke_tool(self, spec: ToolSpec, args: tuple, kwargs: dict) -> Any:
        node_id = self._new_id("t")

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

        result = spec.fn(*args, **kwargs)
        labels_out = spec.labels_for_result(args, kwargs, result)

        node = ProvenanceNode(
            id=node_id,
            kind="tool_call",
            name=spec.name,
            labels_in=labels_in,
            labels_out=labels_out,
            policy_decision="ALLOW" if not forbid_rules else "FORBID",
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
            policy_decision="ALLOW",
            result_preview=result_preview,
            byte_range=byte_range,
        )

        if labels_out and isinstance(result, str):
            self.last_tool_labels[result] = labels_out
        return result

    def _label_of_value(self, value: Any) -> LabelSet:
        if isinstance(value, str) and value in self.last_tool_labels:
            return self.last_tool_labels[value]
        return LabelSet()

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
        if labelled_inputs is None:
            labelled_inputs = [(text, labels) for text, labels in self.last_tool_labels.items() if text in prompt]
        marked, _ = embed_markers(prompt, labelled_inputs, sidechannel=self.sidechannel)

        rewriter = rewrite or (lambda x: x)
        raw_response = rewriter(marked)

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
