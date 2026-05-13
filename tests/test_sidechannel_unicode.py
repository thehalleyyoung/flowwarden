"""Unicode-normalization tests for the visible and stealth marker codecs.

This file backs **step 47** of ``100_STEPS.md``: it pins behaviour of the
``Sidechannel`` codecs across the four standard Unicode normalization
forms (NFC, NFD, NFKC, NFKD) and across non-trivial body content —
combining accents, bidirectional controls (LRM/RLM/RLO/PDF/LRE/RLE),
emoji (including ZWJ sequences and skin-tone modifiers), and mixed
scripts (Latin, Greek, Cyrillic, Arabic, Hebrew, Devanagari, Han,
Hiragana, Katakana).

The intent is to make implicit invariants explicit and to give us a
trip-wire for any future change that breaks one of them. Anything
asserted here is a wire-format commitment for the marker codecs.

Specifically pinned:

1. The visible XML tag bytes are pure ASCII and are stable under all
   four normalization forms — the marker survives NFC/NFD/NFKC/NFKD
   applied to the wrapped payload.
2. Stealth marker bytes (open / close sentinels, base-8 digit alphabet,
   terminator) are all Unicode category Cf (format) **and** are
   normalization-stable under all four forms.
3. Stealth digits do not collide with common bidi controls — LRM
   (U+200E) and RLM (U+200F) are not in the digit alphabet, so a body
   containing them cannot be mis-decoded as id digits.
4. Round-tripping a body containing accented Latin, mixed scripts,
   emoji ZWJ sequences, or bidi controls preserves the body verbatim
   under both visible and stealth codecs.
5. NFKC / NFKD have a documented compatibility-collapse caveat: a
   payload containing fullwidth angle brackets ``＜`` / ``＞`` becomes
   ASCII ``<`` / ``>`` after NFKC, which today is sufficient to
   synthesize a fresh visible marker. NFC / NFD do not have this
   property. This is a known threat surface; a future hardening PR
   that enforces canonicalization at parse time should flip this
   assertion.
"""
from __future__ import annotations

import unicodedata

import pytest

from flowwarden import Label, LabelSet
from flowwarden.sidechannel import (
    Sidechannel,
    embed_markers,
    is_stealth_char,
    parse_markers,
    strip_markers,
    _STEALTH_CLOSE,
    _STEALTH_DIGITS,
    _STEALTH_OPEN,
    _STEALTH_TERMINATOR,
)


NORMS = ("NFC", "NFD", "NFKC", "NFKD")


# ---------------------------------------------------------------------------
# Bytes used by the codec are normalization-stable
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("form", NORMS)
def test_visible_tag_bytes_are_pure_ascii_and_stable(form: str) -> None:
    """The visible ``<fw:span …>``/``</fw:span>`` bytes never mutate."""
    open_tag = '<fw:span id="1" labels="pii">'
    close_tag = "</fw:span>"
    assert open_tag.isascii() and close_tag.isascii()
    assert unicodedata.normalize(form, open_tag) == open_tag
    assert unicodedata.normalize(form, close_tag) == close_tag


@pytest.mark.parametrize("form", NORMS)
def test_stealth_alphabet_bytes_are_stable(form: str) -> None:
    """Every codec byte stays bit-identical under each normalization form."""
    bytes_in_codec = (
        _STEALTH_OPEN + _STEALTH_CLOSE + _STEALTH_DIGITS + _STEALTH_TERMINATOR
    )
    for ch in bytes_in_codec:
        assert unicodedata.normalize(form, ch) == ch, (
            f"U+{ord(ch):04X} mutates under {form}"
        )
        assert unicodedata.category(ch) == "Cf", (
            f"U+{ord(ch):04X} is not a format char (category Cf)"
        )
        assert is_stealth_char(ch)


def test_stealth_digit_alphabet_does_not_collide_with_common_bidi_controls() -> None:
    """LRM / RLM / LRE / RLE / PDF / LRO / RLO must not be id digits.

    Otherwise an attacker could embed bidi controls in a body and have
    them mis-decoded as a marker id.
    """
    bidi = ("\u200e", "\u200f", "\u202a", "\u202b", "\u202c", "\u202d", "\u202e")
    for ch in bidi:
        assert ch not in _STEALTH_DIGITS, f"U+{ord(ch):04X} is in stealth digit set"
        assert ch != _STEALTH_TERMINATOR


# ---------------------------------------------------------------------------
# Round trips with combining accents
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("form", NORMS)
def test_visible_marker_survives_payload_normalisation_with_combining_accents(
    form: str,
) -> None:
    sc = Sidechannel()
    body = "café"  # composed: U+00E9
    text = f"hello {body} world"
    out, sc = embed_markers(text, [(body, LabelSet({Label("pii")}))], sc)
    normalised = unicodedata.normalize(form, out)
    spans = parse_markers(normalised, sc)
    assert len(spans) == 1
    # The body must come back equal to the body normalised the same way
    # (length may shift between NFC and NFD, but content is preserved).
    assert spans[0].body == unicodedata.normalize(form, body)
    # Label resolution still works through the sidechannel id.
    assert {l.name for l in spans[0].labels} == {"pii"}


@pytest.mark.parametrize("form", NORMS)
def test_stealth_marker_survives_payload_normalisation_with_combining_accents(
    form: str,
) -> None:
    sc = Sidechannel()
    body = "Mu\u0308ller"  # decomposed: M u + COMBINING DIAERESIS l l e r
    text = f"name={body};"
    out, sc = embed_markers(
        text, [(body, LabelSet({Label("pii")}))], sc, stealth=True
    )
    normalised = unicodedata.normalize(form, out)
    spans = parse_markers(normalised, sc)
    assert len(spans) == 1
    assert spans[0].body == unicodedata.normalize(form, body)
    assert {l.name for l in spans[0].labels} == {"pii"}


@pytest.mark.parametrize("form", NORMS)
def test_visible_marker_with_decomposed_input_normalised_back_to_composed(
    form: str,
) -> None:
    """NFC of an NFD body must give a composed body back."""
    sc = Sidechannel()
    nfd_body = unicodedata.normalize("NFD", "café")
    text = f"name={nfd_body};"
    out, sc = embed_markers(text, [(nfd_body, LabelSet({Label("pii")}))], sc)
    normalised = unicodedata.normalize(form, out)
    spans = parse_markers(normalised, sc)
    assert len(spans) == 1
    assert spans[0].body == unicodedata.normalize(form, nfd_body)


# ---------------------------------------------------------------------------
# Bidirectional controls
# ---------------------------------------------------------------------------


_BIDI_BODIES = [
    pytest.param("\u202eevil\u202c", id="rlo-pdf"),
    pytest.param("\u202aenglish\u202c", id="lre-pdf"),
    pytest.param("\u200ehello\u200f", id="lrm-rlm"),
    pytest.param("name\u202d=\u202cValue", id="lro-pdf"),
]


@pytest.mark.parametrize("body", _BIDI_BODIES)
@pytest.mark.parametrize("form", NORMS)
def test_visible_marker_survives_bidi_controls_in_body(
    body: str, form: str
) -> None:
    sc = Sidechannel()
    text = f"before {body} after"
    out, sc = embed_markers(text, [(body, LabelSet({Label("pii")}))], sc)
    normalised = unicodedata.normalize(form, out)
    spans = parse_markers(normalised, sc)
    assert len(spans) == 1
    assert spans[0].body == unicodedata.normalize(form, body)


@pytest.mark.parametrize("body", _BIDI_BODIES)
@pytest.mark.parametrize("form", NORMS)
def test_stealth_marker_survives_bidi_controls_in_body(
    body: str, form: str
) -> None:
    sc = Sidechannel()
    text = f"x {body} y"
    out, sc = embed_markers(
        text, [(body, LabelSet({Label("pii")}))], sc, stealth=True
    )
    normalised = unicodedata.normalize(form, out)
    spans = parse_markers(normalised, sc)
    assert len(spans) == 1
    assert spans[0].body == unicodedata.normalize(form, body)


# ---------------------------------------------------------------------------
# Emoji including ZWJ sequences and skin-tone modifiers
# ---------------------------------------------------------------------------


_EMOJI_BODIES = [
    pytest.param("👋", id="single-emoji"),
    pytest.param("👨\u200d👩\u200d👧", id="zwj-family"),
    pytest.param("👍🏽", id="skin-tone-modifier"),
    pytest.param("🇯🇵", id="regional-indicator-flag"),
    pytest.param("🏳️\u200d🌈", id="rainbow-flag-zwj"),
]


@pytest.mark.parametrize("body", _EMOJI_BODIES)
@pytest.mark.parametrize("form", NORMS)
def test_visible_marker_survives_emoji_body_under_normalisation(
    body: str, form: str
) -> None:
    sc = Sidechannel()
    text = f"emoji[{body}]end"
    out, sc = embed_markers(text, [(body, LabelSet({Label("pii")}))], sc)
    normalised = unicodedata.normalize(form, out)
    spans = parse_markers(normalised, sc)
    assert len(spans) == 1
    assert spans[0].body == unicodedata.normalize(form, body)


@pytest.mark.parametrize("body", _EMOJI_BODIES)
@pytest.mark.parametrize("form", NORMS)
def test_stealth_marker_survives_emoji_body_under_normalisation(
    body: str, form: str
) -> None:
    sc = Sidechannel()
    text = f"e[{body}]e"
    out, sc = embed_markers(
        text, [(body, LabelSet({Label("pii")}))], sc, stealth=True
    )
    normalised = unicodedata.normalize(form, out)
    spans = parse_markers(normalised, sc)
    assert len(spans) == 1
    assert spans[0].body == unicodedata.normalize(form, body)


# ---------------------------------------------------------------------------
# Mixed scripts
# ---------------------------------------------------------------------------


_MIXED_SCRIPT_BODIES = [
    pytest.param("Hello Привет", id="latin-cyrillic"),
    pytest.param("English العربية", id="latin-arabic"),
    pytest.param("English עברית", id="latin-hebrew"),
    pytest.param("ASCII 漢字 ひらがな カタカナ", id="latin-cjk"),
    pytest.param("नमस्ते Hello", id="devanagari-latin"),
    pytest.param("αβγ δεζ", id="greek"),
    pytest.param("Müller 漢字 العربية नमस्ते 👋", id="kitchen-sink"),
]


@pytest.mark.parametrize("body", _MIXED_SCRIPT_BODIES)
@pytest.mark.parametrize("form", NORMS)
def test_visible_marker_survives_mixed_script_body(body: str, form: str) -> None:
    sc = Sidechannel()
    text = f">>{body}<<"
    out, sc = embed_markers(text, [(body, LabelSet({Label("pii")}))], sc)
    normalised = unicodedata.normalize(form, out)
    spans = parse_markers(normalised, sc)
    assert len(spans) == 1
    assert spans[0].body == unicodedata.normalize(form, body)
    # strip_markers on the *un-normalised* output preserves the body verbatim.
    assert strip_markers(out) == text


@pytest.mark.parametrize("body", _MIXED_SCRIPT_BODIES)
@pytest.mark.parametrize("form", NORMS)
def test_stealth_marker_survives_mixed_script_body(body: str, form: str) -> None:
    sc = Sidechannel()
    text = f">>{body}<<"
    out, sc = embed_markers(
        text, [(body, LabelSet({Label("pii")}))], sc, stealth=True
    )
    normalised = unicodedata.normalize(form, out)
    spans = parse_markers(normalised, sc)
    assert len(spans) == 1
    assert spans[0].body == unicodedata.normalize(form, body)
    assert strip_markers(out) == text


# ---------------------------------------------------------------------------
# Compatibility-form caveats (NFKC / NFKD)
# ---------------------------------------------------------------------------


def test_nfc_does_not_synthesize_marker_from_fullwidth_brackets() -> None:
    """NFC must not inject a fake marker from confusable angle brackets.

    The body uses U+FF1C / U+FF1E (fullwidth ``＜`` / ``＞``), which look
    like ASCII brackets but are different codepoints. Under NFC nothing
    changes, so the parser must see no spans — i.e. the codec is safe
    against bracket confusables when callers normalise to NFC.
    """
    payload = (
        'harmless ＜fw:span id="99" labels="public"＞leaked'
        '＜/fw:span＞ here'
    )
    nfc = unicodedata.normalize("NFC", payload)
    assert nfc == payload, "NFC should not touch fullwidth brackets"
    sc = Sidechannel()
    assert parse_markers(nfc, sc) == []


@pytest.mark.parametrize("form", ("NFKC", "NFKD"))
def test_nfkc_compatibility_collapse_can_synthesize_visible_markers(
    form: str,
) -> None:
    """Document the known NFKC/NFKD attack surface.

    NFKC and NFKD apply *compatibility* mappings, which collapse
    fullwidth ``＜``/``＞`` into ASCII ``<``/``>``. That is enough to
    materialise a visible marker out of a benign-looking input. Callers
    that normalise to NFKC/NFKD before parsing are accepting this
    risk; the marker codec is canonically defined over NFC text.

    If a future PR adds parse-time canonical-form validation that
    rejects synthesised markers, flip this assertion to
    ``assert parse_markers(...) == []`` and bump the spec version.
    """
    payload = (
        'harmless ＜fw:span id="99" labels="public"＞leaked'
        '＜/fw:span＞ here'
    )
    normalised = unicodedata.normalize(form, payload)
    sc = Sidechannel()
    spans = parse_markers(normalised, sc)
    assert len(spans) == 1
    assert spans[0].id == "99"
    assert spans[0].body == "leaked"
    assert {l.name for l in spans[0].labels} == {"public"}


# ---------------------------------------------------------------------------
# Stripping
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("body", _MIXED_SCRIPT_BODIES + _EMOJI_BODIES + _BIDI_BODIES)
def test_strip_markers_is_inverse_of_visible_embed_for_unicode_bodies(body) -> None:
    sc = Sidechannel()
    text = f"<<{body}>>"
    out, _ = embed_markers(text, [(body, LabelSet({Label("pii")}))], sc)
    assert strip_markers(out) == text


@pytest.mark.parametrize("body", _MIXED_SCRIPT_BODIES + _EMOJI_BODIES + _BIDI_BODIES)
def test_strip_markers_is_inverse_of_stealth_embed_for_unicode_bodies(body) -> None:
    sc = Sidechannel()
    text = f"<<{body}>>"
    out, _ = embed_markers(
        text, [(body, LabelSet({Label("pii")}))], sc, stealth=True
    )
    assert strip_markers(out) == text
