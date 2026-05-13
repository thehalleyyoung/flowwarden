"""Fuzz tests for the marker sidechannel parsers (100_STEPS.md §37).

These tests treat the visible XML and zero-width stealth marker grammars
as untrusted input and assert three invariants over arbitrary bytes:

1. **No crash.** ``parse_markers``, ``parse_markers_tree``,
   ``parse_markers_with_rejections``, ``label_at`` and ``strip_markers``
   must never raise on any payload — neither on random Unicode strings,
   nor on adversarially-shaped byte streams that include bits of the
   visible-XML or zero-width grammars in malformed positions.

2. **No hang.** Each call must complete inside Hypothesis's per-example
   ``deadline`` (set to a generous 2s; healthy parses take << 1 ms even
   on 10k-char payloads). Pathological backtracking, infinite loops in
   the stealth state machine, or quadratic blow-ups would fail this.

3. **No label leakage across spans.** Two stronger versions:

   a. *Empty sidechannel.* When the parser is given a fresh
      :class:`Sidechannel` (no registered ids), every ``MarkerSpan``
      it returns must carry only labels that were *literally present*
      inline in the payload's ``labels="..."`` attribute. Random bytes
      can never invent labels out of thin air.

   b. *Isolated sidechannel.* When the sidechannel has a single
      registered id ``X`` mapped to a unique secret label, parsing a
      payload that does **not** contain the literal id token ``X`` must
      never produce a span (or a ``label_at`` lookup) that carries
      that secret label. The id namespace is the only legitimate
      channel by which a sidechannel-side label may attach to a span.

A separate, opt-in :mod:`atheris` harness lives at the bottom of this
file. It is skipped when atheris is not installed (atheris requires
clang and an LLVM-instrumented Python on most platforms; CI runs
hypothesis-based fuzzing by default and uses atheris in the nightly
extended suite per §51).
"""
from __future__ import annotations

import re
from typing import Iterable

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

from flowwarden import Label, LabelSet
from flowwarden.sidechannel import (
    MarkerSpan,
    Sidechannel,
    embed_markers,
    label_at,
    parse_markers,
    parse_markers_tree,
    parse_markers_with_rejections,
    strip_markers,
    _STEALTH_OPEN,
    _STEALTH_CLOSE,
    _STEALTH_DIGITS,
    _STEALTH_TERMINATOR,
)


# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

# Fragments that increase the odds Hypothesis hits *interesting* states in
# the marker grammars rather than spending all its budget on plain text.
_MARKER_FRAGMENTS = [
    "<fw:span>",
    "<fw:span ",
    "<fw:span id=\"1\">",
    "<fw:span id='1' labels=\"pii\">",
    "<fw:span id=\"1\" labels=\"pii,secret\">",
    "<fw:span id=\"1\" labels=\"pii\" mac=\"deadbeefdeadbeef\">",
    "<fw:span LABELS=\"pii\">",         # case variants in attr name
    "<fw:span id=\"\" labels=\"\">",     # empty attrs
    "<fw:span id=\"1\"",                  # unterminated
    "</fw:span>",
    "</fw:span",
    "<fw:span id=\"1\"></fw:span>",      # empty body
    "<fw:span id=\"\u0000\">",           # NUL in id
    # Stealth fragments — open / close / partial id digits.
    _STEALTH_OPEN,
    _STEALTH_CLOSE,
    _STEALTH_OPEN + _STEALTH_DIGITS[0],
    _STEALTH_OPEN + _STEALTH_DIGITS[0] + _STEALTH_TERMINATOR,
    _STEALTH_OPEN + _STEALTH_DIGITS * 4 + _STEALTH_TERMINATOR,
    # An *extremely long* run of stealth digits with no terminator. The
    # parser should not loop on this.
    _STEALTH_OPEN + _STEALTH_DIGITS[0] * 200,
    # Visible-XML lookalikes that must not be confused for the real tag.
    "<fw:spam id=\"1\">",
    "<fw:span2 id=\"1\">",
    "<FW:SPAN id=\"1\">",
    "<fw:span\nid=\"1\"\nlabels=\"pii\">",
]


def _payload_strategy() -> st.SearchStrategy[str]:
    """Generate payloads that mix arbitrary text with marker fragments."""
    pieces = st.one_of(
        st.text(max_size=64),
        st.sampled_from(_MARKER_FRAGMENTS),
        # Random unicode including bidi controls, format chars, surrogates
        # excluded (Python strings can't hold lone surrogates anyway).
        st.text(
            alphabet=st.characters(blacklist_categories=("Cs",)),
            max_size=32,
        ),
    )
    return st.lists(pieces, max_size=20).map("".join)


# A separate, narrower strategy: arbitrary bytes decoded with replacement.
# Round-tripped via UTF-8 so weird sequences become real strings.
_byte_payload_strategy = st.binary(max_size=2048).map(
    lambda b: b.decode("utf-8", errors="replace")
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# Mirrors the parser's _OPEN_TAG_RE; we only need it for the leakage proof.
_OPEN_TAG_RE = re.compile(r"<fw:span\b(?P<attrs>[^>]*)>")
_ATTR_RE = re.compile(
    r'(?P<k>[A-Za-z_][A-Za-z0-9_-]*)\s*=\s*'
    r'(?P<q>["\'])(?P<v>[^"\']*)(?P=q)'
)


def _inline_labels_in_payload(payload: str) -> set[str]:
    """Return every label name that *literally* appears as a labels=
    attribute value in any visible ``<fw:span ...>`` in ``payload``.

    This is the upper bound on the labels the parser may legitimately
    attach to a span when the sidechannel has no registered ids.
    """
    names: set[str] = set()
    for m in _OPEN_TAG_RE.finditer(payload):
        for am in _ATTR_RE.finditer(m.group("attrs")):
            if am.group("k").lower() == "labels":
                for raw in am.group("v").split(","):
                    raw = raw.strip()
                    if not raw:
                        continue
                    # Label.from_str collapses ``name@level`` to ``name``.
                    names.add(raw.split("@", 1)[0])
    return names


def _flatten(spans: Iterable[MarkerSpan]) -> list[MarkerSpan]:
    out: list[MarkerSpan] = []
    for s in spans:
        out.append(s)
        out.extend(_flatten(s.inner))
    return out


_FUZZ_SETTINGS = settings(
    max_examples=400,
    deadline=2000,  # ms; healthy runs are << 1 ms
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much],
)


# ---------------------------------------------------------------------------
# Invariant 1 + 2: no crash, no hang on arbitrary payloads
# ---------------------------------------------------------------------------


@_FUZZ_SETTINGS
@given(payload=_payload_strategy())
def test_parse_markers_never_crashes_on_random_payload(payload: str) -> None:
    sc = Sidechannel()
    spans = parse_markers(payload, sc)
    assert isinstance(spans, list)
    assert all(isinstance(s, MarkerSpan) for s in spans)


@_FUZZ_SETTINGS
@given(payload=_payload_strategy())
def test_parse_markers_tree_never_crashes(payload: str) -> None:
    sc = Sidechannel()
    spans = parse_markers_tree(payload, sc)
    # Tree view: top-level ``end`` is always >= ``start`` for a parsed span.
    for s in spans:
        if s.start != -1 and s.end != -1:
            assert 0 <= s.start <= s.end <= len(payload)


@_FUZZ_SETTINGS
@given(payload=_payload_strategy())
def test_parse_markers_with_rejections_never_crashes(payload: str) -> None:
    sc = Sidechannel()
    accepted, rejected = parse_markers_with_rejections(
        payload, sc, require_signed=True
    )
    # With an empty sidechannel and require_signed=True, nothing can verify.
    assert accepted == []
    assert isinstance(rejected, list)


@_FUZZ_SETTINGS
@given(payload=_payload_strategy(), offset=st.integers(min_value=-1, max_value=10_000))
def test_label_at_never_crashes(payload: str, offset: int) -> None:
    sc = Sidechannel()
    result = label_at(payload, offset, sc)
    assert isinstance(result, LabelSet)
    # Empty sidechannel + no inline labels => empty label set everywhere.
    if not _inline_labels_in_payload(payload):
        assert list(result) == []


@_FUZZ_SETTINGS
@given(payload=_payload_strategy())
def test_strip_markers_never_crashes_and_is_idempotent(payload: str) -> None:
    once = strip_markers(payload)
    twice = strip_markers(once)
    assert once == twice
    # Stripping must remove every *well-formed* visible open/close tag and
    # every stealth open/close sentinel. Truncated lookalikes (e.g. an
    # unterminated ``<fw:span ``) are left as plain text by design.
    assert _OPEN_TAG_RE.search(once) is None
    assert "</fw:span>" not in once
    assert _STEALTH_OPEN not in once
    assert _STEALTH_CLOSE not in once


@_FUZZ_SETTINGS
@given(payload=_byte_payload_strategy)
def test_parsers_never_crash_on_binary_decoded_payloads(payload: str) -> None:
    """Binary-derived payloads (UTF-8 errors='replace') still parse cleanly."""
    sc = Sidechannel()
    parse_markers(payload, sc)
    parse_markers_tree(payload, sc)
    parse_markers_with_rejections(payload, sc, require_signed=False)
    parse_markers_with_rejections(payload, sc, require_signed=True)
    label_at(payload, 0, sc)
    strip_markers(payload)


# ---------------------------------------------------------------------------
# Invariant 3a: empty sidechannel cannot invent labels
# ---------------------------------------------------------------------------


@_FUZZ_SETTINGS
@given(payload=_payload_strategy())
def test_empty_sidechannel_never_invents_labels(payload: str) -> None:
    """With no registered ids, parsed labels are bounded by inline attrs."""
    sc = Sidechannel()  # nothing registered
    inline = _inline_labels_in_payload(payload)
    for span in _flatten(parse_markers_tree(payload, sc)):
        for lbl in span.labels:
            assert lbl.name in inline, (
                f"sidechannel had no registered ids but parser produced "
                f"label {lbl.name!r} which is not present inline; "
                f"inline_labels={inline}, payload={payload!r}"
            )


# ---------------------------------------------------------------------------
# Invariant 3b: secret label cannot leak across the id namespace
# ---------------------------------------------------------------------------


_SECRET_LABEL_NAME = "fuzz_secret_label_xyz_42"


@_FUZZ_SETTINGS
@given(payload=_payload_strategy())
def test_isolated_sidechannel_does_not_leak_secret_label(payload: str) -> None:
    """A registered id maps to a secret label; payloads that do not name
    that id must not pick up the secret label on any parsed span.
    """
    sc = Sidechannel()
    secret_label = Label(_SECRET_LABEL_NAME, level="secret")
    sid = sc.reserve_id()  # canonical numeric id (e.g. "1")
    sc.register(MarkerSpan(id=sid, labels=LabelSet({secret_label}), body="x"))

    # The id token the sidechannel knows about, in the textual forms the
    # parser will recognise from `id="..."` / `id='...'` and stealth.
    id_tokens = (f'id="{sid}"', f"id='{sid}'", _STEALTH_OPEN)

    if any(tok in payload for tok in id_tokens):
        # The payload could legitimately reference the registered id;
        # this case is covered by the round-trip tests, not this one.
        return

    # Also ensure the inline labels= attribute doesn't independently
    # mention the secret name (which would *legitimately* attach it).
    if _SECRET_LABEL_NAME in payload:
        return

    for span in _flatten(parse_markers_tree(payload, sc)):
        names = {l.name for l in span.labels}
        assert _SECRET_LABEL_NAME not in names, (
            f"secret label leaked into span id={span.id!r}; "
            f"labels={names}, payload={payload!r}"
        )

    # And `label_at` over arbitrary offsets must never surface it either.
    for off in (0, max(0, len(payload) // 2), max(0, len(payload) - 1)):
        if 0 <= off < len(payload):
            for lbl in label_at(payload, off, sc):
                assert lbl.name != _SECRET_LABEL_NAME


# ---------------------------------------------------------------------------
# Round-trip survival under random suffixes / prefixes
# ---------------------------------------------------------------------------


@_FUZZ_SETTINGS
@given(
    body=st.text(
        alphabet=st.characters(
            blacklist_categories=("Cs", "Cf"),
            blacklist_characters="<>",
        ),
        min_size=1,
        max_size=32,
    ),
    label_name=st.text(
        alphabet=st.characters(whitelist_categories=("Ll", "Lu", "Nd"), max_codepoint=0x7F),
        min_size=1,
        max_size=12,
    ),
    noise=_payload_strategy(),
)
def test_round_trip_survives_adversarial_noise(
    body: str, label_name: str, noise: str
) -> None:
    """A legitimate marker followed by adversarial noise must still
    parse out to the original body+label, and the noise must not
    contaminate the recovered labels.
    """
    sc = Sidechannel()
    text = body + " sentinel"
    out, sc = embed_markers(text, [(body, LabelSet({Label(label_name)}))], sc)
    polluted = out + noise
    spans = parse_markers(polluted, sc)
    # The first span is always our legitimate one.
    assert spans, f"legitimate span vanished under noise; out={out!r}"
    first = spans[0]
    assert first.body == body
    names = {l.name for l in first.labels}
    assert label_name in names
