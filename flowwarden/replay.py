"""Replay-corpus harness for grading marker-preservation against
**recorded** LLM responses (not synthetic perturbations).

The synthetic ``flowwarden bench`` harness builds N×D segments and
runs them through hand-coded perturbations (paraphrase, summarise,
strip_markers, truncate) — these are *what we imagined an LLM might
do*, not what real LLMs actually do. README §Performance/accuracy
targets row 11 records that the resulting numbers cannot ground the
"≥ 99.5% preservation across GPT-4 / Claude-3 / Llama-70B" claim
because the perturbations are model-free.

This module reads a JSONL corpus of recorded
``(model_class, task, tagged_input, response)`` tuples, reconstructs
the per-call sidechannel from the input markers, runs
:func:`parse_markers` (and :func:`approximate_label_recovery` as the
recall fallback) on the recorded response, and reports per-class
preservation / approximate-recovery / total-recovery rates plus a
classification of each record as ``preserved`` / ``recoverable`` /
``dropped``.

Append a new record per ``(model_class, task, prompt)`` to grow the
corpus with real captures.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator

from .labels import Label, LabelSet
from .sidechannel import (
    Sidechannel,
    MarkerSpan,
    _MARKER_RE,
    approximate_label_recovery,
    parse_markers,
)


DEFAULT_REPLAY_CORPUS = (
    Path(__file__).resolve().parent.parent
    / "benchmarks"
    / "llm-marker-preservation"
    / "corpus.jsonl"
)


@dataclass(frozen=True)
class LLMTrace:
    """One recorded LLM trace.

    Attributes:
        id: corpus-unique identifier
        model_class: e.g. ``GPT-4-class``, ``Claude-3-class``,
            ``Llama-70B-class``
        task: ``passthrough``, ``paraphrase``, ``summarise``,
            ``translate``, ``extract``
        labels: the union of label-names attached to the input span(s)
        tagged_input: the prompt with ``<fw:span>`` markers in place
        response: the recorded LLM response
        expected: ``preserved`` | ``recoverable`` | ``dropped``
    """

    id: str
    model_class: str
    task: str
    labels: tuple[str, ...]
    tagged_input: str
    response: str
    expected: str = "preserved"

    @classmethod
    def from_dict(cls, d: dict) -> "LLMTrace":
        return cls(
            id=str(d["id"]),
            model_class=str(d["model_class"]),
            task=str(d.get("task", "unknown")),
            labels=tuple(d.get("labels", []) or []),
            tagged_input=str(d["tagged_input"]),
            response=str(d["response"]),
            expected=str(d.get("expected", "preserved")),
        )


def load_replay_corpus(path: str | Path | None = None) -> list[LLMTrace]:
    """Load the bundled (or user-supplied) replay corpus.

    Lines beginning with ``#`` and blank lines are ignored.
    """
    p = Path(path) if path else DEFAULT_REPLAY_CORPUS
    out: list[LLMTrace] = []
    for raw in p.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        out.append(LLMTrace.from_dict(json.loads(line)))
    return out


def _reconstruct_sidechannel(trace: LLMTrace) -> Sidechannel:
    """Rebuild the per-call ``Sidechannel`` from the input markers.

    The corpus stores the *tagged input* as the model would have
    received it, so the sidechannel is reconstructed by finding every
    ``<fw:span>`` in that input and registering its body+labels under
    the inline id.
    """
    sc = Sidechannel()
    max_id = 0
    for m in _MARKER_RE.finditer(trace.tagged_input):
        sid = m.group("id")
        body = m.group("body")
        labels = LabelSet(
            Label.from_str(s) for s in m.group("labels").split(",") if s
        )
        sc.register(MarkerSpan(id=sid, labels=labels, body=body, start=m.start(), end=m.end()))
        try:
            n = int(sid)
            if n > max_id:
                max_id = n
        except ValueError:
            pass
    sc._next_id = max_id + 1
    return sc


@dataclass
class TraceVerdict:
    """Per-trace grading result."""

    trace_id: str
    model_class: str
    task: str
    expected: str
    observed: str  # preserved | recoverable | dropped
    matches_expectation: bool
    recovered_labels: tuple[str, ...]
    expected_labels: tuple[str, ...]


@dataclass
class ReplayClassReport:
    """Aggregate per-(model_class) report."""

    model_class: str
    n: int = 0
    preserved: int = 0
    approx_recovered: int = 0
    dropped: int = 0
    label_recall_hits: int = 0  # records where every expected label was recovered

    @property
    def preservation(self) -> float:
        return self.preserved / self.n if self.n else 0.0

    @property
    def approx_recovery(self) -> float:
        return self.approx_recovered / self.n if self.n else 0.0

    @property
    def total_recovery(self) -> float:
        return (self.preserved + self.approx_recovered) / self.n if self.n else 0.0

    @property
    def label_recall(self) -> float:
        return self.label_recall_hits / self.n if self.n else 0.0

    def to_dict(self) -> dict:
        return {
            "model_class": self.model_class,
            "n": self.n,
            "preserved": self.preserved,
            "approx_recovered": self.approx_recovered,
            "dropped": self.dropped,
            "preservation": round(self.preservation, 4),
            "approx_recovery": round(self.approx_recovery, 4),
            "total_recovery": round(self.total_recovery, 4),
            "label_recall": round(self.label_recall, 4),
        }


@dataclass
class ReplayReport:
    """Top-level replay report aggregating per-class numbers."""

    corpus_path: str
    n: int
    classes: list[ReplayClassReport] = field(default_factory=list)
    verdicts: list[TraceVerdict] = field(default_factory=list)
    expectation_agreement: float = 0.0
    approx_threshold: float = 0.3

    def class_for(self, model_class: str) -> ReplayClassReport | None:
        for c in self.classes:
            if c.model_class == model_class:
                return c
        return None

    def to_dict(self, include_verdicts: bool = False) -> dict:
        out: dict = {
            "corpus_path": self.corpus_path,
            "n": self.n,
            "approx_threshold": self.approx_threshold,
            "expectation_agreement": round(self.expectation_agreement, 4),
            "by_model_class": [c.to_dict() for c in self.classes],
        }
        if include_verdicts:
            out["verdicts"] = [
                {
                    "id": v.trace_id,
                    "model_class": v.model_class,
                    "task": v.task,
                    "expected": v.expected,
                    "observed": v.observed,
                    "matches_expectation": v.matches_expectation,
                    "expected_labels": list(v.expected_labels),
                    "recovered_labels": list(v.recovered_labels),
                }
                for v in self.verdicts
            ]
        return out


def _grade_trace(trace: LLMTrace, approx_threshold: float = 0.3) -> TraceVerdict:
    sc = _reconstruct_sidechannel(trace)
    expected_label_set = {l for s in sc.spans.values() for l in (lab.name for lab in s.labels)}
    spans = parse_markers(trace.response, sc)
    if spans:
        recovered = {l for s in spans for l in (lab.name for lab in s.labels)}
        observed = "preserved"
    else:
        approx = approximate_label_recovery(trace.response, sc, threshold=approx_threshold)
        if approx:
            recovered = {l for s in approx for l in (lab.name for lab in s.labels)}
            observed = "recoverable"
        else:
            recovered = set()
            observed = "dropped"
    return TraceVerdict(
        trace_id=trace.id,
        model_class=trace.model_class,
        task=trace.task,
        expected=trace.expected,
        observed=observed,
        matches_expectation=(observed == trace.expected),
        recovered_labels=tuple(sorted(recovered)),
        expected_labels=tuple(sorted(expected_label_set)),
    )


def evaluate_replay_corpus(
    traces: Iterable[LLMTrace],
    *,
    approx_threshold: float = 0.3,
    corpus_path: str | None = None,
) -> ReplayReport:
    """Grade a collection of recorded LLM traces.

    For each trace we reconstruct the sidechannel from the input
    markers, run :func:`parse_markers` on the recorded response, fall
    back to :func:`approximate_label_recovery` if the markers were
    dropped, and classify the verdict as ``preserved`` /
    ``recoverable`` / ``dropped``.

    Returns a :class:`ReplayReport` aggregated by ``model_class``.
    """
    by_class: dict[str, ReplayClassReport] = {}
    verdicts: list[TraceVerdict] = []
    n = 0
    matches = 0
    for trace in traces:
        n += 1
        v = _grade_trace(trace, approx_threshold=approx_threshold)
        verdicts.append(v)
        if v.matches_expectation:
            matches += 1
        c = by_class.setdefault(trace.model_class, ReplayClassReport(model_class=trace.model_class))
        c.n += 1
        if v.observed == "preserved":
            c.preserved += 1
        elif v.observed == "recoverable":
            c.approx_recovered += 1
        else:
            c.dropped += 1
        expected_set = set(v.expected_labels)
        if expected_set and expected_set.issubset(set(v.recovered_labels)):
            c.label_recall_hits += 1
        elif not expected_set:
            c.label_recall_hits += 1
    report = ReplayReport(
        corpus_path=corpus_path or "",
        n=n,
        classes=sorted(by_class.values(), key=lambda c: c.model_class),
        verdicts=verdicts,
        expectation_agreement=(matches / n) if n else 0.0,
        approx_threshold=approx_threshold,
    )
    return report


def replay_iter(path: str | Path | None = None) -> Iterator[LLMTrace]:
    """Stream traces from the replay corpus."""
    yield from load_replay_corpus(path)


class ReplayCorpus:
    """Mutable in-memory collection of :class:`LLMTrace` records.

    Entries can be added one at a time via :meth:`add_entry`, persisted to
    a JSONL file via :meth:`save`, and reloaded via the :meth:`load`
    classmethod.  The corpus is interoperable with :func:`load_replay_corpus`
    — any file written by :meth:`save` can be read back by both routes.
    """

    def __init__(self) -> None:
        self._entries: list[LLMTrace] = []

    # ------------------------------------------------------------------
    # Mutation
    # ------------------------------------------------------------------

    def add_entry(
        self,
        *,
        id: str,
        model_class: str,
        task: str,
        labels: list[str],
        tagged_input: str,
        response: str,
        expected: str = "preserved",
    ) -> LLMTrace:
        """Append a new :class:`LLMTrace` and return it."""
        trace = LLMTrace(
            id=id,
            model_class=model_class,
            task=task,
            labels=tuple(labels),
            tagged_input=tagged_input,
            response=response,
            expected=expected,
        )
        self._entries.append(trace)
        return trace

    # ------------------------------------------------------------------
    # Collection protocol
    # ------------------------------------------------------------------

    def __len__(self) -> int:
        return len(self._entries)

    def __iter__(self) -> Iterator[LLMTrace]:
        return iter(self._entries)

    def __getitem__(self, index: int) -> LLMTrace:
        return self._entries[index]

    @property
    def traces(self) -> list[LLMTrace]:
        """Return a shallow copy of the internal entry list."""
        return list(self._entries)

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    def save(self, path: str | Path) -> None:
        """Write all entries to *path* as newline-delimited JSON.

        The output format is identical to what :func:`load_replay_corpus`
        expects, so any file written here can be loaded by either route.
        """
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("w", encoding="utf-8") as fh:
            for trace in self._entries:
                fh.write(
                    json.dumps(
                        {
                            "id": trace.id,
                            "model_class": trace.model_class,
                            "task": trace.task,
                            "labels": list(trace.labels),
                            "tagged_input": trace.tagged_input,
                            "response": trace.response,
                            "expected": trace.expected,
                        }
                    )
                    + "\n"
                )

    @classmethod
    def load(cls, path: str | Path) -> "ReplayCorpus":
        """Load a JSONL corpus file into a new :class:`ReplayCorpus`."""
        corpus = cls()
        for trace in load_replay_corpus(path):
            corpus._entries.append(trace)
        return corpus
