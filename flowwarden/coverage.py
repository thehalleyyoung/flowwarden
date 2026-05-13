"""flowwarden.coverage — byte-level label-source coverage metric.

Reports the fraction of output bytes whose labels were derived from:
* a preserved ``<fw:span>`` marker (highest confidence),
* the approximate-recovery fallback (lower confidence), or
* are unknown (no provenance).

The three categories form a partition over every output byte so the
fractions always sum to 1.0 (or 1 000 000 ppm).

Offsets in :class:`~flowwarden.sidechannel.MarkerSpan` are
**character** (codepoint) indices into the Python ``str``.  Coverage
is measured in UTF-8 **bytes** — a two-byte character that is fully
covered contributes 2 to ``marker_bytes``, not 1.  This matches the
README commitment that coverage is "byte-accurate in UTF-8".

Usage::

    from flowwarden import LabelCoverage, MarkerSpan, LabelSet
    from flowwarden import compute_label_coverage

    text = "Alice paid Bob $100 today."
    markers   = [MarkerSpan(id="1", labels=LabelSet(), body="Alice", start=0, end=5)]
    fallbacks = [MarkerSpan(id="f1", labels=LabelSet(), body="$100",
                            start=15, end=19, confidence=0.71)]
    cov = compute_label_coverage(text, markers, fallbacks)
    print(cov.marker_fraction)   # 0.192…
    print(cov.to_dict())         # all-int dict suitable for JSON
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .sidechannel import MarkerSpan

__all__ = ["LabelCoverage", "compute_label_coverage"]

# Coverage category constants (internal byte-level bitmap values).
_UNKNOWN = 0
_MARKER = 1
_FALLBACK = 2


@dataclass(frozen=True)
class LabelCoverage:
    """Byte-level label-source coverage summary for one agent output.

    All *_bytes fields are raw byte counts; *_fraction fields are the
    corresponding ratios in [0.0, 1.0].  Use :meth:`to_dict` for
    serialisation — it encodes fractions as integer parts-per-million
    so the wire form contains only ``int`` values (no floats).
    """

    #: Total UTF-8 byte length of the output.
    total_bytes: int
    #: Bytes attributed to a preserved ``<fw:span>`` marker.
    marker_bytes: int
    #: Bytes attributed to the approximate-recovery fallback.
    fallback_bytes: int
    #: Bytes with no label provenance.
    unknown_bytes: int
    #: Fraction in [0, 1] of marker-covered bytes.
    marker_fraction: float
    #: Fraction in [0, 1] of fallback-covered bytes.
    fallback_fraction: float
    #: Fraction in [0, 1] of unknown bytes.
    unknown_fraction: float
    #: Number of marker spans that contributed at least one byte.
    marker_span_count: int
    #: Number of fallback spans that contributed at least one byte.
    fallback_span_count: int

    def to_dict(self) -> dict[str, int]:
        """Return an all-integer dict suitable for JSON embedding.

        Fractions are encoded as **parts-per-million** integers
        (``marker_ppm``, ``fallback_ppm``, ``unknown_ppm``) that are
        guaranteed to sum to exactly 1 000 000 (or 0 when
        ``total_bytes`` == 0).
        """
        if self.total_bytes == 0:
            marker_ppm = fallback_ppm = unknown_ppm = 0
        else:
            scale = 1_000_000
            marker_ppm = round(self.marker_bytes * scale / self.total_bytes)
            fallback_ppm = round(self.fallback_bytes * scale / self.total_bytes)
            # Derive unknown to guarantee exact sum = 1_000_000.
            unknown_ppm = scale - marker_ppm - fallback_ppm
        return {
            "total_bytes": self.total_bytes,
            "marker_bytes": self.marker_bytes,
            "fallback_bytes": self.fallback_bytes,
            "unknown_bytes": self.unknown_bytes,
            "marker_ppm": marker_ppm,
            "fallback_ppm": fallback_ppm,
            "unknown_ppm": unknown_ppm,
            "marker_span_count": self.marker_span_count,
            "fallback_span_count": self.fallback_span_count,
        }


def _build_char_byte_offsets(text: str) -> list[int]:
    """Return a list of length ``len(text) + 1``.

    ``offsets[i]`` is the UTF-8 byte position of the start of
    ``text[i]``; ``offsets[len(text)]`` equals ``len(text.encode())``.
    """
    offsets: list[int] = []
    pos = 0
    for ch in text:
        offsets.append(pos)
        pos += len(ch.encode("utf-8"))
    offsets.append(pos)
    return offsets


def _char_span_to_byte_range(
    char_start: int,
    char_end: int,
    n_chars: int,
    char_byte: list[int],
) -> tuple[int, int] | None:
    """Convert a character-level [start, end) span to a byte range.

    Returns ``None`` for invalid / empty spans (negative offsets,
    equal start and end).  Clips ``end`` to ``n_chars`` if it exceeds
    the string length.
    """
    if char_start < 0 or char_end <= char_start:
        return None
    # Clip to valid character range.
    char_start = min(char_start, n_chars)
    char_end = min(char_end, n_chars)
    if char_start >= char_end:
        return None
    return char_byte[char_start], char_byte[char_end]


def compute_label_coverage(
    text: str,
    markers: "list[MarkerSpan]",
    fallbacks: "list[MarkerSpan]",
) -> LabelCoverage:
    """Compute the byte-level label-source coverage for *text*.

    Parameters
    ----------
    text:
        The agent output string (UTF-8 encoded internally).
    markers:
        :class:`~flowwarden.sidechannel.MarkerSpan` objects whose
        labels came from a preserved ``<fw:span>`` marker.  Their
        ``start`` / ``end`` fields are character (codepoint) indices
        into *text*.
    fallbacks:
        Spans recovered via the approximate/embedding fallback.  Same
        offset convention.  Where a fallback span overlaps a marker
        span the marker wins — bytes are counted only once, and in the
        higher-confidence category.

    Returns
    -------
    LabelCoverage
        Immutable summary.  The ``*_bytes`` counts partition *all*
        bytes of the UTF-8 encoding of *text*.
    """
    text_bytes = text.encode("utf-8")
    total_bytes = len(text_bytes)
    n_chars = len(text)

    if total_bytes == 0:
        return LabelCoverage(
            total_bytes=0,
            marker_bytes=0,
            fallback_bytes=0,
            unknown_bytes=0,
            marker_fraction=0.0,
            fallback_fraction=0.0,
            unknown_fraction=0.0,
            marker_span_count=0,
            fallback_span_count=0,
        )

    char_byte = _build_char_byte_offsets(text)

    # Byte-level coverage map: 0=unknown, 1=marker, 2=fallback.
    coverage = bytearray(total_bytes)

    marker_span_count = 0
    for span in markers:
        byte_range = _char_span_to_byte_range(span.start, span.end, n_chars, char_byte)
        if byte_range is None:
            continue
        b_start, b_end = byte_range
        contributed = False
        for i in range(b_start, b_end):
            if coverage[i] != _MARKER:
                coverage[i] = _MARKER
                contributed = True
        if contributed:
            marker_span_count += 1

    fallback_span_count = 0
    for span in fallbacks:
        byte_range = _char_span_to_byte_range(span.start, span.end, n_chars, char_byte)
        if byte_range is None:
            continue
        b_start, b_end = byte_range
        contributed = False
        for i in range(b_start, b_end):
            if coverage[i] == _UNKNOWN:
                coverage[i] = _FALLBACK
                contributed = True
        if contributed:
            fallback_span_count += 1

    marker_bytes = coverage.count(_MARKER)
    fallback_bytes = coverage.count(_FALLBACK)
    unknown_bytes = total_bytes - marker_bytes - fallback_bytes

    marker_fraction = marker_bytes / total_bytes
    fallback_fraction = fallback_bytes / total_bytes
    unknown_fraction = unknown_bytes / total_bytes

    return LabelCoverage(
        total_bytes=total_bytes,
        marker_bytes=marker_bytes,
        fallback_bytes=fallback_bytes,
        unknown_bytes=unknown_bytes,
        marker_fraction=marker_fraction,
        fallback_fraction=fallback_fraction,
        unknown_fraction=unknown_fraction,
        marker_span_count=marker_span_count,
        fallback_span_count=fallback_span_count,
    )
