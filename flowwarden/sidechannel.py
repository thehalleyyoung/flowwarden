"""The label sidechannel — marker substitution + parsing.

Labelled spans in an LLM prompt are wrapped with
``<fw:span id="42" labels="pii,customer_data">…</fw:span>``. The
sidechannel maintains the per-call ``id -> labels`` mapping so that
markers reconstructed from the LLM's response can be projected back
into a label set on the output bytes.

This module is the **hardened** sidechannel: it is

* **tamper-evident** via an opt-in HMAC ``mac="…"`` attribute keyed
  by a per-:class:`Sidechannel` 128-bit secret;
* **structurally robust** — the parser is a stack-based state machine
  that tolerates arbitrary attribute order, single-or-double quotes,
  unknown attributes, and arbitrary nesting (an outer ``external``
  span containing an inner ``pii`` span);
* **UX-clean** — supports a *stealth* zero-width-character marker
  dialect for cases where visible XML tags would leak to end users;
* **statistically better at recovery** — a char-n-gram fallback
  (with digit-run normalisation and sliding-window localisation)
  attributes labels to lightly-paraphrased output and returns *real*
  byte boundaries so downstream redaction has something to mask.

The legacy Jaccard fallback is still the default
``approximate_label_recovery`` strategy; pass ``method="ngram"`` for
the new path.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import unicodedata
from dataclasses import dataclass, field
from typing import Iterable, Iterator, Literal

from .labels import Label, LabelSet


# ---------------------------------------------------------------------------
# Visible-XML marker grammar (stack-based parse, *not* a single-shot regex).
# ---------------------------------------------------------------------------

_OPEN_TAG_RE = re.compile(r"<fw:span\b(?P<attrs>[^>]*)>")
_CLOSE_TAG_RE = re.compile(r"</fw:span>")
_ATTR_RE = re.compile(
    r'(?P<k>[A-Za-z_][A-Za-z0-9_-]*)\s*=\s*'
    r'(?P<q>["\'])(?P<v>[^"\']*)(?P=q)'
)


# Backward-compat: the original module exposed a single all-in-one regex.
# A few external tools (and one of our own modules' replay path) match
# against ``_MARKER_RE`` directly. Keep it working for the canonical
# ``id=…, labels=…`` (double-quoted, in that order) form, which is what
# ``embed_markers`` always emits in unsigned mode.
_MARKER_RE = re.compile(
    r'<fw:span\s+id="(?P<id>[^"]+)"\s+labels="(?P<labels>[^"]*)">'
    r'(?P<body>.*?)'
    r'</fw:span>',
    re.DOTALL,
)


# ---------------------------------------------------------------------------
# Stealth (zero-width) marker grammar.
#
# Each char in the open / close sentinels and the id-digit alphabet is
# Unicode category Cf (format) — invisible in any reasonable renderer.
# ---------------------------------------------------------------------------

_STEALTH_OPEN = "\u2063\u2063"   # INVISIBLE SEPARATOR ×2
_STEALTH_CLOSE = "\u2063\u2064"  # INVISIBLE SEPARATOR + INVISIBLE PLUS
_STEALTH_TERMINATOR = "\u2063"   # single INVISIBLE SEPARATOR ends the id digits
_STEALTH_DIGITS = (
    "\u200b"  # ZERO WIDTH SPACE
    "\u200c"  # ZWNJ
    "\u200d"  # ZWJ
    "\u2060"  # WORD JOINER
    "\u2061"  # FUNCTION APPLICATION
    "\u2062"  # INVISIBLE TIMES
    "\u206a"  # INHIBIT SYMMETRIC SWAPPING
    "\u206b"  # ACTIVATE SYMMETRIC SWAPPING
)
assert len(_STEALTH_DIGITS) == 8  # base-8 alphabet


def _stealth_encode_id(sid: str) -> str:
    """Encode a numeric id as a sequence of base-8 zero-width digits."""
    n = int(sid)
    if n == 0:
        digits = _STEALTH_DIGITS[0]
    else:
        digits_chars: list[str] = []
        while n:
            digits_chars.append(_STEALTH_DIGITS[n % 8])
            n //= 8
        digits = "".join(reversed(digits_chars))
    return digits + _STEALTH_TERMINATOR


def _stealth_decode_id(text: str, start: int) -> tuple[str, int]:
    """Decode an id starting at ``text[start]``; return ``(sid, end)``."""
    n = 0
    i = start
    while i < len(text) and text[i] in _STEALTH_DIGITS:
        n = n * 8 + _STEALTH_DIGITS.index(text[i])
        i += 1
    if i < len(text) and text[i] == _STEALTH_TERMINATOR:
        return str(n), i + 1
    # malformed: bail out
    return "", start


_STEALTH_ALL_RE = re.compile(
    re.escape(_STEALTH_OPEN)
    + "[" + re.escape(_STEALTH_DIGITS) + re.escape(_STEALTH_TERMINATOR) + "]*"
    + "|"
    + re.escape(_STEALTH_CLOSE)
)


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class MarkerSpan:
    """A labelled span as observed in either input or output.

    New fields (vs. v0):

    * ``mac`` — the HMAC tag observed in the source text, or computed
      at construction time when emitting a signed marker. ``None`` for
      unsigned spans.
    * ``inner`` — child spans nested inside this one (used by
      :func:`parse_markers_tree`; left empty by the flat
      :func:`parse_markers`).
    * ``confidence`` — 1.0 for marker-preserved spans, in ``[0, 1]``
      for ngram-recovered spans (the n-gram similarity).
    """

    id: str
    labels: LabelSet
    body: str
    start: int = -1
    end: int = -1
    mac: str | None = None
    inner: list["MarkerSpan"] = field(default_factory=list)
    confidence: float = 1.0


@dataclass
class Sidechannel:
    """Per-call mapping ``marker_id -> LabelSet`` plus an HMAC secret."""

    spans: dict[str, MarkerSpan] = field(default_factory=dict)
    _next_id: int = 1
    secret: bytes = field(default_factory=lambda: secrets.token_bytes(16))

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

    # ---- HMAC ----
    def sign(self, sid: str, labels: LabelSet, body: str) -> str:
        msg = (
            f"{sid}|"
            + ",".join(sorted(l.name for l in labels))
            + f"|{body}"
        ).encode("utf-8")
        return hmac.new(self.secret, msg, hashlib.sha256).hexdigest()[:16]

    def verify(self, span: MarkerSpan) -> bool:
        if span.mac is None:
            return False
        expected = self.sign(span.id, span.labels, span.body)
        return hmac.compare_digest(span.mac, expected)


# ---------------------------------------------------------------------------
# Embed (visible XML)
# ---------------------------------------------------------------------------


def embed_markers(
    payload: str,
    labelled_segments: Iterable[tuple[str, LabelSet]],
    sidechannel: Sidechannel | None = None,
    *,
    signed: bool = False,
    stealth: bool = False,
) -> tuple[str, Sidechannel]:
    """Wrap each labelled segment in marker tags.

    Default (``signed=False, stealth=False``) is **byte-identical** to
    the v0 implementation — the canonical
    ``<fw:span id="N" labels="…">…</fw:span>`` form, attribute order
    preserved. The byte-level overhead is asserted by
    ``tests/test_sidechannel.py::test_round_trip_marker_preservation``.

    ``signed=True`` adds a ``mac="<16-hex>"`` attribute computed from
    ``(id, sorted_label_names, body)`` keyed by ``sidechannel.secret``.

    ``stealth=True`` substitutes a zero-width sentinel pair for the
    visible XML wrapper; the labels live entirely in the in-memory
    sidechannel (no inline label text). ``signed`` is ignored in
    stealth mode (the id is already authoritative through the
    sidechannel and the wrapper carries no tamper surface).
    """
    sc = sidechannel or Sidechannel()
    if stealth:
        return _embed_stealth(payload, labelled_segments, sc)
    out = payload
    for text, labels in labelled_segments:
        if not text or not labels:
            continue
        idx = out.find(text)
        if idx == -1:
            continue
        sid = sc.reserve_id()
        label_str = ",".join(sorted(l.name for l in labels))
        if signed:
            mac = sc.sign(sid, labels, text)
            wrap = (
                f'<fw:span id="{sid}" labels="{label_str}" mac="{mac}">'
                f"{text}</fw:span>"
            )
        else:
            mac = None
            wrap = f'<fw:span id="{sid}" labels="{label_str}">{text}</fw:span>'
        out = out[:idx] + wrap + out[idx + len(text):]
        sc.register(
            MarkerSpan(
                id=sid,
                labels=labels,
                body=text,
                start=idx,
                end=idx + len(text),
                mac=mac,
            )
        )
    return out, sc


def _embed_stealth(
    payload: str,
    labelled_segments: Iterable[tuple[str, LabelSet]],
    sc: Sidechannel,
) -> tuple[str, Sidechannel]:
    out = payload
    for text, labels in labelled_segments:
        if not text or not labels:
            continue
        idx = out.find(text)
        if idx == -1:
            continue
        sid = sc.reserve_id()
        open_tag = _STEALTH_OPEN + _stealth_encode_id(sid)
        close_tag = _STEALTH_CLOSE
        wrap = open_tag + text + close_tag
        out = out[:idx] + wrap + out[idx + len(text):]
        sc.register(
            MarkerSpan(
                id=sid,
                labels=labels,
                body=text,
                start=idx,
                end=idx + len(text),
            )
        )
    return out, sc


# ---------------------------------------------------------------------------
# Parse
# ---------------------------------------------------------------------------


def _parse_attrs(attr_blob: str) -> dict[str, str]:
    return {m.group("k"): m.group("v") for m in _ATTR_RE.finditer(attr_blob)}


@dataclass
class _Event:
    kind: str  # "open" | "close"
    start: int
    end: int
    attrs: dict[str, str] = field(default_factory=dict)


def _walk_visible_events(payload: str) -> list[_Event]:
    events: list[_Event] = []
    for m in _OPEN_TAG_RE.finditer(payload):
        events.append(
            _Event(
                kind="open",
                start=m.start(),
                end=m.end(),
                attrs=_parse_attrs(m.group("attrs")),
            )
        )
    for m in _CLOSE_TAG_RE.finditer(payload):
        events.append(_Event(kind="close", start=m.start(), end=m.end()))
    events.sort(key=lambda e: e.start)
    return events


def _walk_stealth_events(payload: str) -> list[_Event]:
    events: list[_Event] = []
    for m in _STEALTH_ALL_RE.finditer(payload):
        text = m.group(0)
        if text.startswith(_STEALTH_OPEN):
            sid, _ = _stealth_decode_id(text, len(_STEALTH_OPEN))
            events.append(
                _Event(
                    kind="open",
                    start=m.start(),
                    end=m.end(),
                    attrs={"id": sid, "labels": "", "_stealth": "1"},
                )
            )
        else:
            events.append(_Event(kind="close", start=m.start(), end=m.end()))
    return events


def _build_spans(
    payload: str,
    events: list[_Event],
    sidechannel: Sidechannel,
) -> tuple[list[MarkerSpan], list[MarkerSpan]]:
    """Stack-based span assembly. Returns (top_level, all_flat).

    ``all_flat`` includes every span (nested too) in document order;
    top_level only includes outermost spans (each carrying its
    ``inner`` list).
    """
    stack: list[tuple[_Event, MarkerSpan]] = []
    top: list[MarkerSpan] = []
    flat: list[MarkerSpan] = []
    for ev in events:
        if ev.kind == "open":
            sid = ev.attrs.get("id", "")
            mac = ev.attrs.get("mac")
            if sid in sidechannel.spans:
                labels = sidechannel.spans[sid].labels
            else:
                labels = LabelSet(
                    Label.from_str(s)
                    for s in ev.attrs.get("labels", "").split(",")
                    if s
                )
            span = MarkerSpan(
                id=sid,
                labels=labels,
                body="",  # filled at close
                start=ev.start,
                end=-1,
                mac=mac,
            )
            stack.append((ev, span))
        else:  # close
            if not stack:
                continue
            open_ev, span = stack.pop()
            span.end = ev.end
            body_start = open_ev.end
            body_end = ev.start
            # Strip any inner markers from the visible body — preserves
            # the v0 invariant that ``span.body`` is the *content* with
            # tags removed.
            raw_body = payload[body_start:body_end]
            span.body = strip_markers(raw_body)
            flat.append(span)
            if stack:
                stack[-1][1].inner.append(span)
            else:
                top.append(span)
    return top, flat


def parse_markers(
    payload: str,
    sidechannel: Sidechannel,
    *,
    require_signed: bool = False,
) -> list[MarkerSpan]:
    """Recover labelled spans from a payload.

    Returns one :class:`MarkerSpan` per *outer* ``<fw:span>`` literally
    present in ``payload`` (nested spans are reachable via
    :func:`parse_markers_tree`; this flat view matches v0 behaviour).

    Labels are re-derived from the sidechannel by id, falling back to
    the inline ``labels=`` attribute when the id is unknown.

    When ``require_signed=True`` the parser drops every span whose
    ``mac`` doesn't validate against the sidechannel.
    """
    accepted, _ = parse_markers_with_rejections(
        payload, sidechannel, require_signed=require_signed
    )
    return accepted


def parse_markers_with_rejections(
    payload: str,
    sidechannel: Sidechannel,
    *,
    require_signed: bool = False,
) -> tuple[list[MarkerSpan], list[MarkerSpan]]:
    """Like :func:`parse_markers` but also returns rejected spans.

    A span is *rejected* if ``require_signed=True`` and either it
    carries no mac at all or its mac doesn't validate. The rejection
    list is what the runtime middleware feeds into a ``MarkerForgery``
    policy event.
    """
    visible_events = _walk_visible_events(payload)
    stealth_events = _walk_stealth_events(payload)
    events = sorted(visible_events + stealth_events, key=lambda e: e.start)
    top, _flat = _build_spans(payload, events, sidechannel)
    if not require_signed:
        return top, []
    accepted: list[MarkerSpan] = []
    rejected: list[MarkerSpan] = []
    for span in top:
        if sidechannel.verify(span):
            accepted.append(span)
        else:
            rejected.append(span)
    return accepted, rejected


def parse_markers_tree(
    payload: str,
    sidechannel: Sidechannel,
) -> list[MarkerSpan]:
    """Return only outermost spans, each carrying populated ``inner``."""
    visible_events = _walk_visible_events(payload)
    stealth_events = _walk_stealth_events(payload)
    events = sorted(visible_events + stealth_events, key=lambda e: e.start)
    top, _ = _build_spans(payload, events, sidechannel)
    return top


def label_at(
    payload: str,
    offset: int,
    sidechannel: Sidechannel,
) -> LabelSet:
    """Return the lattice-join of every span enclosing ``payload[offset]``."""
    visible_events = _walk_visible_events(payload)
    stealth_events = _walk_stealth_events(payload)
    events = sorted(visible_events + stealth_events, key=lambda e: e.start)
    top, flat = _build_spans(payload, events, sidechannel)
    joined = LabelSet()
    for span in flat:
        if span.start <= offset < span.end:
            joined = joined.join(span.labels)
    return joined


def extract_all_spans(text: str) -> list[tuple[str, LabelSet, str]]:
    """Return every ``<fw:span>`` in *text* as a flat list of ``(id, labels, content)`` triples.

    Unlike :func:`parse_markers` this function is **stateless** — it does not
    require a :class:`Sidechannel` and derives labels exclusively from the
    inline ``labels=`` attribute.  Nested spans are both included; their
    content is the text they enclose with nested marker tags stripped.
    Unclosed or unmatched tags are silently discarded.

    Parameters
    ----------
    text:
        Arbitrary text that may contain zero or more ``<fw:span …>…</fw:span>``
        marker tags.

    Returns
    -------
    list[tuple[str, LabelSet, str]]
        Each entry is ``(span_id, label_set, body_text)`` in document order
        (ordered by the position of the closing tag, which equals the order
        spans complete in the source).
    """
    _sc = Sidechannel()
    visible_events = _walk_visible_events(text)
    events = sorted(visible_events, key=lambda e: e.start)
    _, flat = _build_spans(text, events, _sc)
    return [(span.id, span.labels, span.body) for span in flat]


def strip_markers(payload: str) -> str:
    """Return ``payload`` with all marker tags removed (body kept).

    Strips both the visible ``<fw:span …>…</fw:span>`` form and the
    stealth zero-width sentinels.
    """
    # Visible form: walk the tag positions and elide them.
    out_chars: list[str] = []
    i = 0
    visible_events = _walk_visible_events(payload)
    if visible_events:
        for ev in visible_events:
            if ev.start > i:
                out_chars.append(payload[i:ev.start])
            i = ev.end
        out_chars.append(payload[i:])
        out = "".join(out_chars)
    else:
        out = payload
    # Stealth: drop opens (with id digits + terminator) and closes.
    out = _STEALTH_ALL_RE.sub("", out)
    return out


# ---------------------------------------------------------------------------
# Approximate label recovery (Jaccard default; n-gram opt-in)
# ---------------------------------------------------------------------------


_WORD_RE = re.compile(r"[A-Za-z0-9_]+")


def _tokens(text: str) -> set[str]:
    return {m.group(0).lower() for m in _WORD_RE.finditer(text)}


_NORMALISE_RE = re.compile(r"[^a-z0-9<>]+")
_DIGIT_RUN_RE = re.compile(r"\d{4,}")


def _normalise(s: str) -> str:
    s = s.lower()
    s = _DIGIT_RUN_RE.sub(lambda m: f"<n{len(m.group(0))}>", s)
    s = _NORMALISE_RE.sub(" ", s).strip()
    return s


def _ngrams(s: str, n: int = 4) -> set[str]:
    s = _normalise(s)
    if len(s) < n:
        return {s} if s else set()
    return {s[i : i + n] for i in range(len(s) - n + 1)}


def _ngram_sim(a: str, b: str, n: int = 4) -> float:
    A, B = _ngrams(a, n), _ngrams(b, n)
    if not A or not B:
        return 0.0
    return len(A & B) / len(A | B)


def _best_window(
    output: str,
    body: str,
    threshold: float,
    n: int,
) -> tuple[int, int, float]:
    """Slide windows of length ~|body| and return the best match.

    Returns ``(start, end, sim)``; ``(-1, -1, 0.0)`` if no window
    meets ``threshold``.
    """
    L = max(1, len(body))
    lo = max(n, int(L * 0.6))
    hi = max(lo + 1, int(L * 1.5) + 1)
    if len(output) < lo:
        # Whole-output similarity as a degenerate window.
        sim = _ngram_sim(output, body, n)
        if sim >= threshold:
            return 0, len(output), sim
        return -1, -1, 0.0
    # Coarse stride for speed; refine around the coarse best.
    coarse_step = max(1, L // 8)
    width_step = max(1, (hi - lo) // 4)
    best = (-1, -1, 0.0)
    for w in range(lo, hi, width_step):
        upper = max(1, len(output) - w + 1)
        for i in range(0, upper, coarse_step):
            sim = _ngram_sim(output[i : i + w], body, n)
            if sim > best[2]:
                best = (i, i + w, sim)
    # Local refinement around the coarse best.
    if best[0] >= 0:
        ci, cj, _ = best
        cw = cj - ci
        for w in range(max(n, cw - 4), cw + 5):
            for i in range(max(0, ci - coarse_step), min(len(output) - w + 1, ci + coarse_step + 1)):
                sim = _ngram_sim(output[i : i + w], body, n)
                if sim > best[2]:
                    best = (i, i + w, sim)
    return best if best[2] >= threshold else (-1, -1, 0.0)


def approximate_label_recovery(
    output_text: str,
    sidechannel: Sidechannel,
    threshold: float = 0.6,
    *,
    method: Literal["jaccard", "ngram"] = "jaccard",
    n: int = 4,
) -> list[MarkerSpan]:
    """Token-overlap (default) or char-n-gram fallback.

    ``method="jaccard"`` (default) preserves the v0 word-Jaccard
    arithmetic used by ``calibration.py`` and pinned by
    ``test_approximate_recovery_jaccard_arithmetic``.

    ``method="ngram"`` runs a normalised char-n-gram similarity with a
    sliding-window localiser. Recovered :class:`MarkerSpan`s carry
    real ``(start, end)`` byte offsets into ``output_text`` and a
    ``confidence`` in ``[0, 1]``.
    """
    if method == "ngram":
        return _ngram_recovery(output_text, sidechannel, threshold, n=n)
    return _jaccard_recovery(output_text, sidechannel, threshold)


def _jaccard_recovery(
    output_text: str,
    sidechannel: Sidechannel,
    threshold: float,
) -> list[MarkerSpan]:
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
                confidence=jaccard,
            )
        )
    return recovered


def _ngram_recovery(
    output_text: str,
    sidechannel: Sidechannel,
    threshold: float,
    *,
    n: int = 4,
) -> list[MarkerSpan]:
    if not output_text:
        return []
    recovered: list[MarkerSpan] = []
    for span in sidechannel.spans.values():
        if not span.body:
            continue
        start, end, sim = _best_window(output_text, span.body, threshold, n)
        if start < 0:
            continue
        recovered.append(
            MarkerSpan(
                id=f"ngram:{span.id}",
                labels=span.labels,
                body=output_text[start:end],
                start=start,
                end=end,
                confidence=sim,
            )
        )
    return recovered


def is_stealth_char(c: str) -> bool:
    """True if ``c`` is one of flowwarden's zero-width marker chars."""
    return c in _STEALTH_OPEN + _STEALTH_CLOSE + _STEALTH_DIGITS + _STEALTH_TERMINATOR


__all__ = [
    "Sidechannel",
    "MarkerSpan",
    "embed_markers",
    "parse_markers",
    "parse_markers_with_rejections",
    "parse_markers_tree",
    "label_at",
    "strip_markers",
    "approximate_label_recovery",
    "is_stealth_char",
    "_tokens",
    "_normalise",
    "_ngrams",
    "_ngram_sim",
    "_best_window",
]
