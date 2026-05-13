# Sidechannel Marker Grammar

flowwarden's runtime middleware tags labelled segments of LLM input
with **markers** so that the labels can be recovered from the model's
output and projected back onto byte ranges. This document specifies
the *visible-XML* marker dialect.

The canonical, machine-readable grammar lives in
[`grammar/marker.lark`](../grammar/marker.lark) and is loaded by
[`flowwarden.marker_grammar`](../flowwarden/marker_grammar.py). The
hot-path runtime parser in `flowwarden.sidechannel` is a stack-based
state machine tuned for tolerance and speed; the lark grammar here is
the *source of truth* that the runtime parser is benchmarked and
fuzzed against.

## Surface form

```
<fw:span id="42" labels="pii,customer_data">…</fw:span>
```

Spans may nest:

```
<fw:span id="1" labels="external">
  please summarise <fw:span id="2" labels="pii">Alice Smith</fw:span>
</fw:span>
```

## BNF

```
document  := chunk*
chunk     := span | TEXT
span      := OPEN_TAG attr* WS? GT chunk* CLOSE_TAG
attr      := WS NAME EQ VALUE

OPEN_TAG  := <fw:span                          (followed by ws or '>')
CLOSE_TAG := </fw:span> | </fw:span\s+>
NAME      := /[A-Za-z_][A-Za-z0-9_:.-]*/
VALUE     := "…" | '…'                          (no '<' or '>' inside)
TEXT      := any run that does not begin a span open- or close-tag
```

## Required attributes

Beyond pure syntax, `validate_markers` enforces:

1. Every `<fw:span>` carries both an `id="…"` and a `labels="…"`
   attribute.
2. Attribute names are unique within a single tag.

`mac="…"` is permitted but not required; it carries the per-call HMAC
when the sidechannel was constructed in `signed=True` mode.

## Worked example

```python
from flowwarden.marker_grammar import iter_parsed_spans

payload = (
    'hello <fw:span id="1" labels="pii">Alice</fw:span> world'
)
spans = iter_parsed_spans(payload)
assert spans[0].attrs == {"id": "1", "labels": "pii"}
assert spans[0].body == "Alice"
```

Invalid payloads raise `MarkerSyntaxError` with a 1-based
`line`/`column` and a stable `reason` token (`"syntax"`,
`"missing_attr"`, `"duplicate_attr"`):

```python
from flowwarden.marker_grammar import MarkerSyntaxError, validate_markers
try:
    validate_markers('<fw:span id="1">no labels</fw:span>')
except MarkerSyntaxError as exc:
    assert exc.reason == "missing_attr"
```

## Corner cases

### Nesting

Spans may be nested to arbitrary depth. `validate_markers` recurses
into every child span and enforces the required-attribute invariants at
every level.

```
<fw:span id="1" labels="external">
  outer text
  <fw:span id="2" labels="pii">inner text</fw:span>
  more outer
</fw:span>
```

`iter_parsed_spans` returns only the *top-level* spans; use
`ParsedMarkerSpan.children` to walk the tree.

### Attribute value quoting and escaping

Attribute values must be enclosed in matching double or single quotes:

- `id="42"` — double-quoted
- `id='42'` — single-quoted

The complementary quote character is **literal** inside a value:

- `labels="pii's"` — a `'` inside a double-quoted value is fine
- `labels='pii"a'` — a `"` inside a single-quoted value is fine

Values **must not** contain `<` or `>`. There is no XML entity
escaping (`&quot;`, `&lt;`, etc.) in the marker dialect; if you need
a `<` or `>` in a label attribute value, encode it at the caller (e.g.
percent-encode it before embedding).

Unquoted attribute values (`id=42`) are a **syntax error**.

### Unicode

The grammar is fully Unicode-transparent:

- Body text (``TEXT``) may contain any Unicode scalar values; the regex
  `([^<]|<(?!\/?fw:span…))+` matches any non-``<`` character,
  including multi-byte UTF-8 sequences.
- Attribute values may contain any Unicode characters that are not
  `<`, `>`, or the enclosing quote character.
- Attribute names (`NAME`) are restricted to ASCII alphanumerics plus
  `_:.-`; Unicode attribute names are not supported.

```python
from flowwarden.marker_grammar import iter_parsed_spans

payload = '<fw:span id="1" labels="pii">Ärger mit Björn 🔒</fw:span>'
spans = iter_parsed_spans(payload)
assert spans[0].body == "Ärger mit Björn 🔒"
```

### Leading and trailing whitespace

Whitespace before the first ``<fw:span`` and after the last
``</fw:span>`` is valid TEXT and is preserved transparently:

```python
payload = '  \t\n<fw:span id="1" labels="pii">x</fw:span>\n  '
validate_markers(payload)  # no error
```

Whitespace between the ``>`` of the open tag and the first child, and
between the last child and the ``</fw:span>``, is part of the span
body:

```python
spans = iter_parsed_spans('<fw:span id="1" labels="pii">  hello  </fw:span>')
assert spans[0].body == "  hello  "
```

Whitespace between the ``<fw:span`` keyword and the first attribute is
required (at least one space or tab); a tag like ``<fw:spanid="1">``
does not parse as an open tag and is treated as TEXT.

### Lone ``<`` characters

A ``<`` that is **not** immediately followed by ``fw:span`` (with a
following space or ``>``) or ``/fw:span`` is valid TEXT:

```
a < b                 → TEXT
<b>bold</b>           → all TEXT
</fw:span>            → syntax error (stray close tag)
```

## Stealth markers

The zero-width *stealth* dialect is documented in
`flowwarden/sidechannel.py` and is **not** covered by this grammar; it
intentionally lives outside the visible-XML wire form.
