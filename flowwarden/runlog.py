"""Run-log JSONL format.

A run-log is the on-disk persistent representation of an :class:`AgentRun`.
One JSON object per line, in the order events occurred:

  {"event": "run_start",  "run_id": "ab12...", "policy_version": "policy.fw@v0", "ts": 0.0}
  {"event": "tool_call",  "step": 1, "node_id": "t1", "name": "lookup_customer",
                          "labels_in": [], "labels_out": ["pii"],
                          "policy_decision": "ALLOW", "result_preview": "Customer c-42…",
                          "byte_range": [0, 56]}
  {"event": "llm_call",   "step": 2, "node_id": "l1", "model": "gpt-4o-2026-03",
                          "labels_in": ["pii"], "labels_out": ["pii"],
                          "markers_in": ["1"], "markers_out": ["1"],
                          "byte_range": [0, 80], "response_preview": "…"}
  {"event": "decision",   "step": 3, "rule": "forbid …", "rule_line": 1,
                          "fired": true, "decision": "FORBID"}
  {"event": "violation",  "step": 3, "rule_line": 1, "sink": "send_email",
                          "labels": ["pii"]}
  {"event": "run_end",    "run_id": "ab12...", "graph_hash": "sha256:…",
                          "response_text": "…final…"}

The CLI ``flowwarden trace`` reads this file back, reconstructs a
:class:`ProvenanceGraph`, and renders the explain view requested.
``flowwarden attest`` reads the same file and emits a signed
:class:`ProvenanceAttestation`.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Generator, Iterable, Iterator, TextIO

from .labels import Label, LabelSet
from .provenance.graph import ProvenanceGraph, ProvenanceNode, ProvenanceEdge


class RunLogReader:
    """Streaming iterator over a JSONL run-log file.

    Opens the file lazily and yields one parsed dict per line, skipping blank
    lines. Must be used as a context manager; iterating outside a ``with``
    block raises :exc:`RuntimeError`.

    Parameters
    ----------
    path : str | Path
        Path to the JSONL run-log file.

    Examples
    --------
    >>> with RunLogReader("run.jsonl") as reader:
    ...     for event in reader:
    ...         print(event["event"])
    """

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        self._fh: TextIO | None = None
        self._entered = False

    def __enter__(self) -> "RunLogReader":
        self._fh = self._path.open("r", encoding="utf-8")
        self._entered = True
        return self

    def __exit__(self, *_: Any) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None

    def __iter__(self) -> Iterator[dict[str, Any]]:
        if not self._entered or self._fh is None:
            raise RuntimeError(
                "RunLogReader must be used as a context manager: "
                "`with RunLogReader(path) as reader:`"
            )
        for lineno, raw in enumerate(self._fh, 1):
            raw = raw.strip()
            if not raw:
                continue
            try:
                yield json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"malformed run-log line {lineno} in {self._path}: {exc}"
                ) from exc


def iter_runlog_events(path: str | Path) -> Generator[dict[str, Any], None, None]:
    """Yield structured events from a JSONL run-log without loading it fully.

    Convenience wrapper around :class:`RunLogReader` for use in simple
    single-pass pipelines such as ``flowwarden redactions``.

    Parameters
    ----------
    path : str | Path
        Path to the JSONL run-log file.

    Yields
    ------
    dict[str, Any]
        One parsed event dict per non-blank line.
    """
    with RunLogReader(path) as reader:
        yield from reader


@dataclass
class RunLog:
    """In-memory run-log: list of dict events plus reconstruction helpers."""

    events: list[dict[str, Any]] = field(default_factory=list)

    # ---- emission ---------------------------------------------------------

    def append(self, **event: Any) -> None:
        if "ts" not in event:
            event["ts"] = time.time()
        self.events.append(event)

    def write(self, path: str | Path) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("w", encoding="utf-8") as fh:
            for ev in self.events:
                fh.write(json.dumps(ev, sort_keys=True))
                fh.write("\n")
        return p

    # ---- reconstruction ---------------------------------------------------

    @classmethod
    def read(cls, path: str | Path) -> "RunLog":
        return cls(events=list(iter_runlog_events(path)))

    def run_id(self) -> str:
        for ev in self.events:
            if "run_id" in ev:
                return ev["run_id"]
        return ""

    def policy_version(self) -> str:
        for ev in self.events:
            if ev.get("event") == "run_start":
                return ev.get("policy_version", "")
        return ""

    def response_text(self) -> str:
        for ev in reversed(self.events):
            if ev.get("event") == "run_end":
                return ev.get("response_text", "")
        # fall back to last llm response preview
        for ev in reversed(self.events):
            if ev.get("event") == "llm_call":
                return ev.get("response_preview", "")
        return ""

    def decisions(self) -> list[dict[str, Any]]:
        return [
            {"rule": ev["rule"], "fired": ev.get("fired", True), "decision": ev.get("decision", "FORBID")}
            for ev in self.events
            if ev.get("event") == "decision"
        ]

    def step(self, step_no: int) -> dict[str, Any] | None:
        for ev in self.events:
            if ev.get("step") == step_no:
                return ev
        return None

    def to_graph(self) -> ProvenanceGraph:
        graph = ProvenanceGraph(run_id=self.run_id())
        # rebuild nodes
        last_node_id: str | None = None
        for ev in self.events:
            kind = ev.get("event")
            if kind == "tool_call":
                node = ProvenanceNode(
                    id=ev["node_id"],
                    kind="tool_call",
                    name=ev["name"],
                    labels_in=_labels(ev.get("labels_in", [])),
                    labels_out=_labels(ev.get("labels_out", [])),
                    policy_decision=ev.get("policy_decision"),
                    byte_range=tuple(ev["byte_range"]) if ev.get("byte_range") else None,
                    metadata=ev.get("metadata", {}) or {},
                )
                graph.add_node(node)
                if last_node_id:
                    graph.add_edge(ProvenanceEdge(
                        src=last_node_id, dst=node.id,
                        labels=node.labels_in, channel="data",
                    ))
                last_node_id = node.id
            elif kind == "llm_call":
                node = ProvenanceNode(
                    id=ev["node_id"],
                    kind="llm_call",
                    name=ev.get("model", "stub"),
                    labels_in=_labels(ev.get("labels_in", [])),
                    labels_out=_labels(ev.get("labels_out", [])),
                    markers_in=list(ev.get("markers_in") or []),
                    markers_out=list(ev.get("markers_out") or []),
                    byte_range=tuple(ev["byte_range"]) if ev.get("byte_range") else None,
                )
                graph.add_node(node)
                if last_node_id:
                    channel = (
                        "marker:" + ",".join(node.markers_in)
                        if node.markers_in else "data"
                    )
                    graph.add_edge(ProvenanceEdge(
                        src=last_node_id, dst=node.id,
                        labels=node.labels_in, channel=channel,
                    ))
                if node.labels_out:
                    graph.label_inheritance.append({
                        "output_bytes": list(node.byte_range) if node.byte_range else [0, 0],
                        "labels": sorted(l.name for l in node.labels_out),
                        "via": [node.id] + ([last_node_id] if last_node_id else []),
                    })
                else:
                    graph.label_inheritance.append({
                        "output_bytes": list(node.byte_range) if node.byte_range else [0, 0],
                        "labels": [],
                        "via": [node.id],
                    })
                last_node_id = node.id
        return graph


def _labels(names: Iterable[str]) -> LabelSet:
    return LabelSet(Label.from_str(n) for n in names if n)


# ---------------------------------------------------------------------------
# Explain selector grammar  ──  step:N | step:N:output | step:N:bytes:lo-hi
# ---------------------------------------------------------------------------


@dataclass
class ExplainSelector:
    step: int
    bytes_lo: int | None = None
    bytes_hi: int | None = None
    field: str | None = None  # "output" | None

    @classmethod
    def parse(cls, spec: str) -> "ExplainSelector":
        parts = spec.strip().split(":")
        if not parts or parts[0] != "step" or len(parts) < 2:
            raise ValueError(f"explain selector must start with 'step:N', got {spec!r}")
        try:
            step = int(parts[1])
        except ValueError as e:
            raise ValueError(f"step number must be an int: {spec!r}") from e
        sel = cls(step=step)
        if len(parts) == 2:
            return sel
        tag = parts[2]
        if tag == "output":
            sel.field = "output"
            return sel
        if tag == "bytes":
            if len(parts) != 4:
                raise ValueError(f"bytes selector requires lo-hi: {spec!r}")
            lo_hi = parts[3].split("-")
            if len(lo_hi) != 2:
                raise ValueError(f"bytes range must be lo-hi: {spec!r}")
            sel.bytes_lo, sel.bytes_hi = int(lo_hi[0]), int(lo_hi[1])
            return sel
        raise ValueError(f"unknown explain selector tag {tag!r} in {spec!r}")


def render_explain(log: RunLog, selector: ExplainSelector) -> str:
    """Pretty-print the provenance subgraph for a selector.

    The output mirrors README §8: an ASCII tree of the chain of tool /
    LLM calls leading to the requested step, plus the policy rules that
    fired and the resulting decision.
    """
    ev = log.step(selector.step)
    if ev is None:
        return f"step:{selector.step} not found in run-log"
    graph = log.to_graph()
    target_node_id = ev.get("node_id")
    if target_node_id is None:
        # decision event — find the next prior node
        prior_nodes = [
            e["node_id"] for e in log.events
            if e.get("step") and e["step"] < selector.step and "node_id" in e
        ]
        target_node_id = prior_nodes[-1] if prior_nodes else (graph.nodes[-1].id if graph.nodes else "")

    header = _selector_header(ev, selector, log)
    body = graph.explain(target_node_id) if target_node_id else "<no nodes>"
    decisions = [
        d for d in log.events
        if d.get("event") in ("decision", "violation")
        and d.get("step") and d["step"] <= selector.step
    ]
    decision_lines = []
    for d in decisions:
        if d.get("event") == "decision":
            decision_lines.append(
                f"  └─ rule fired:  {d['rule']}  [policy.fw:{d.get('rule_line', '?')}]"
            )
            decision_lines.append(f"  └─ decision:    {d.get('decision', 'ALLOW')}")
        elif d.get("event") == "violation":
            decision_lines.append(
                f"  └─ violation:   sink={d.get('sink')} labels={d.get('labels')}"
            )
    parts = [header, body]
    if decision_lines:
        parts.append("\n".join(decision_lines))
    return "\n".join(parts)


def _selector_header(ev: dict[str, Any], sel: ExplainSelector, log: RunLog) -> str:
    preview = ev.get("response_preview") or ev.get("result_preview") or ""
    byte_range = ev.get("byte_range") or [0, len(preview)]
    if sel.bytes_lo is not None and sel.bytes_hi is not None:
        snippet = preview[sel.bytes_lo:sel.bytes_hi]
        rng = f"bytes {sel.bytes_lo}-{sel.bytes_hi}"
    else:
        snippet = preview
        rng = f"bytes {byte_range[0]}-{byte_range[1]}"
    snippet = snippet.replace("\n", " ")
    if len(snippet) > 80:
        snippet = snippet[:77] + "..."
    return f'step:{sel.step} {rng}  "{snippet}"'
