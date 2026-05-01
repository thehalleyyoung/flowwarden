"""The label sidechannel — marker substitution + parsing.

Labelled spans in an LLM prompt are wrapped with
``<fw:span id="42" labels="pii,customer_data">…</fw:span>``. The
sidechannel maintains the per-call ``id -> labels`` mapping so that
markers reconstructed from the LLM's response can be projected back
into a label set on the output bytes.

If marker preservation fails (the LLM dropped the tags), an
embedding-distance fallback (see :func:`approximate_label_recovery`)
applies a token-overlap heuristic so the v0 pipeline still produces
non-empty label-inheritance output. The full transformer-embedding
fallback is a milestone-5 concern; this implementation keeps the
public surface stable.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable

from .labels import Label, LabelSet


_MARKER_RE = re.compile(
    r'<fw:span\s+id="(?P<id>[^"]+)"\s+labels="(?P<labels>[^"]*)">'
    r'(?P<body>.*?)'
    r'</fw:span>',
    re.DOTALL,
)


@dataclass
class MarkerSpan:
    """A labelled span as observed in either input or output."""

    id: str
    labels: LabelSet
    body: str
    start: int = -1
    end: int = -1


@dataclass
class Sidechannel:
    """Per-call mapping ``marker_id -> LabelSet``."""

    spans: dict[str, MarkerSpan] = field(default_factory=dict)
    _next_id: int = 1

    def reserve_id(self) -> str:
        sid = str(self._next_id)
        self._next_id += 1
        return sid

    def register(self, span: MarkerSpan) -> None:
        self.spans[span.id] = span

    def labels_for(self, marker_id: str) -> LabelSet:
        span = self.spans.get(marker_id)
        if span is None:
            return LabelSet()
        return span.labels


def embed_markers(
    payload: str,
    labelled_segments: Iterable[tuple[str, LabelSet]],
    sidechannel: Sidechannel | None = None,
) -> tuple[str, Sidechannel]:
    """Wrap each labelled segment in ``<fw:span>`` markers.

    ``labelled_segments`` is an iterable of ``(text, LabelSet)`` pairs
    that flowwarden has already located in ``payload``. Segments are
    substituted left-to-right by first occurrence.
    """
    sc = sidechannel or Sidechannel()
    out = payload
    for text, labels in labelled_segments:
        if not text or not labels:
            continue
        idx = out.find(text)
        if idx == -1:
            continue
        sid = sc.reserve_id()
        marker = (
            f'<fw:span id="{sid}" labels="'
            + ",".join(sorted(l.name for l in labels))
            + f'">{text}</fw:span>'
        )
        out = out[:idx] + marker + out[idx + len(text):]
        sc.register(MarkerSpan(id=sid, labels=labels, body=text, start=idx, end=idx + len(text)))
    return out, sc


def parse_markers(payload: str, sidechannel: Sidechannel) -> list[MarkerSpan]:
    """Recover labelled spans from a payload.

    Returns one MarkerSpan per ``<fw:span>`` literally present in
    ``payload``. Labels are *re-derived from the sidechannel by id*
    (so an attacker who edited the inline ``labels=`` attribute can't
    downgrade a label) and any unknown ids fall back to whatever the
    inline attribute claimed.
    """
    found: list[MarkerSpan] = []
    for m in _MARKER_RE.finditer(payload):
        sid = m.group("id")
        body = m.group("body")
        if sid in sidechannel.spans:
            labels = sidechannel.spans[sid].labels
        else:
            labels = LabelSet(
                Label.from_str(s) for s in m.group("labels").split(",") if s
            )
        found.append(MarkerSpan(id=sid, labels=labels, body=body, start=m.start(), end=m.end()))
    return found


def strip_markers(payload: str) -> str:
    """Return ``payload`` with all ``<fw:span>`` tags removed (body kept)."""
    return _MARKER_RE.sub(lambda m: m.group("body"), payload)


def approximate_label_recovery(
    output_text: str,
    sidechannel: Sidechannel,
    threshold: float = 0.6,
) -> list[MarkerSpan]:
    """Token-overlap fallback when the LLM dropped the markers.

    For each known span, compute the Jaccard similarity between the
    span body's lowercased word set and the output's word set. If
    above ``threshold``, attribute the labels to the matching
    substring (best-effort: we record the first occurrence of any
    shared distinctive word).

    This is intentionally simple — the milestone-5 implementation
    swaps in real sentence embeddings.
    """
    out_tokens = _tokens(output_text)
    if not out_tokens:
        return []
    recovered: list[MarkerSpan] = []
    for span in sidechannel.spans.values():
        body_tokens = _tokens(span.body)
        if not body_tokens:
            continue
        common = body_tokens & out_tokens
        if not common:
            continue
        jaccard = len(common) / len(body_tokens | out_tokens)
        if jaccard < threshold:
            continue
        anchor = next(
            (t for t in sorted(common, key=len, reverse=True) if len(t) >= 3),
            next(iter(common)),
        )
        idx = output_text.lower().find(anchor)
        recovered.append(
            MarkerSpan(
                id=f"approx:{span.id}",
                labels=span.labels,
                body=output_text[idx : idx + len(anchor)] if idx != -1 else anchor,
                start=idx,
                end=idx + len(anchor) if idx != -1 else -1,
            )
        )
    return recovered


_WORD_RE = re.compile(r"[A-Za-z0-9_]+")


def _tokens(text: str) -> set[str]:
    return {m.group(0).lower() for m in _WORD_RE.finditer(text)}
