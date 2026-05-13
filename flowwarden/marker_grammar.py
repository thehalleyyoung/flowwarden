"""Lark-validated grammar for the visible-XML sidechannel marker syntax.

The hot-path marker parser in :mod:`flowwarden.sidechannel` is a
stack-based state machine tuned for tolerance and speed: it accepts
unknown attributes, repaired nesting, and stealth-mode markers
side-by-side with visible ones. That is the right behaviour for
production runtime use, but it makes a poor *specification* — it does
not give a single, declarative answer to the question "is this string
a syntactically valid sequence of ``<fw:span>`` markers?".

This module supplies the missing specification. ``grammar/marker.lark``
is the canonical, declarative grammar of the visible-XML marker
dialect, and :func:`validate_markers` is a parser built from it that
either returns silently or raises :class:`MarkerSyntaxError` with a
caret-stable position. The runtime is free to keep using the fast
state-machine; this grammar is the source of truth that the runtime
parser is benchmarked and fuzzed against.

Beyond pure syntax, :func:`validate_markers` also enforces the two
*structural* invariants that any well-formed marker must satisfy:

1. every ``<fw:span>`` carries both an ``id="…"`` and a ``labels="…"``
   attribute;
2. attribute names are unique within a single tag.

These are documented in ``docs/marker-grammar.md``.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from lark import Lark, Tree
from lark.exceptions import LarkError, UnexpectedInput

from .errors import FlowwardenError


__all__ = [
    "MARKER_GRAMMAR_PATH",
    "MarkerSyntaxError",
    "NestingError",
    "ParsedMarkerSpan",
    "load_marker_parser",
    "parse_marker_grammar",
    "validate_markers",
    "validate_marker_nesting",
    "iter_parsed_spans",
]


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class MarkerSyntaxError(FlowwardenError):
    """Raised when a payload does not conform to the marker grammar.

    Attributes
    ----------
    line, column:
        1-based source position of the offending token, when known.
        ``0`` when the underlying parse error did not carry position
        information (e.g. missing required attribute applied to the
        whole document).
    reason:
        A short stable token (``"syntax"``, ``"missing_attr"``,
        ``"duplicate_attr"``) suitable for error-class assertions in
        tests and for log filtering downstream.
    """

    def __init__(
        self,
        message: str,
        *,
        line: int = 0,
        column: int = 0,
        reason: str = "syntax",
    ) -> None:
        super().__init__(message)
        self.line = line
        self.column = column
        self.reason = reason


# ---------------------------------------------------------------------------
# Nesting validator (non-raising, returns structured errors)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class NestingError:
    """A single nesting-level violation found by :func:`validate_marker_nesting`.

    Attributes
    ----------
    kind:
        One of ``"unclosed"`` (open tag with no matching close tag) or
        ``"stray_close"`` (close tag with no matching open tag on the
        stack).
    span_id:
        The ``id`` attribute of the offending span, or ``None`` when the
        ``id`` attribute is absent or when the error is a stray close tag.
    line, column:
        1-based position of the offending tag in the source text.
    message:
        Human-readable description of the violation.
    """

    kind: str
    span_id: str | None
    line: int
    column: int
    message: str


# Pre-compiled regexes for the nesting scanner.
_TAG_RE = re.compile(r"(<fw:span\b(?:[^>]*)>|</fw:span>)", re.DOTALL)
_ID_ATTR_RE = re.compile(r"""\bid=(?:"([^"]*)"|'([^']*)')""")


def _line_col(text: str, pos: int) -> tuple[int, int]:
    """Return 1-based ``(line, column)`` for character offset *pos* in *text*."""
    before = text[:pos]
    line = before.count("\n") + 1
    last_nl = before.rfind("\n")
    col = pos - last_nl  # 1-based: when no newline, last_nl == -1 so col == pos + 1
    return line, col


def validate_marker_nesting(text: str) -> list[NestingError]:
    """Scan *text* for ``<fw:span>`` nesting violations.

    Unlike :func:`validate_markers`, this function does **not** raise: it
    returns a (possibly empty) list of :class:`NestingError` objects
    describing every violation found.  The caller can inspect the list and
    decide whether to raise, log, or report the problems.

    This function uses a lightweight regex-based stack scan rather than the
    full Lark grammar, which means it can report *all* nesting violations in
    a single pass and can handle inputs that are too malformed for the
    grammar to parse at all.

    Detected violation kinds
    ------------------------
    ``"unclosed"``
        An ``<fw:span …>`` open tag that is never matched by a
        ``</fw:span>`` close tag.

    ``"stray_close"``
        A ``</fw:span>`` close tag that has no corresponding open tag still
        on the stack.

    Parameters
    ----------
    text:
        Arbitrary text that may contain ``<fw:span …>…</fw:span>`` marker
        sequences.

    Returns
    -------
    list[NestingError]
        Empty when the nesting is valid; non-empty otherwise.
    """
    errors: list[NestingError] = []
    # Stack entries: (span_id or None, line, column)
    stack: list[tuple[str | None, int, int]] = []

    for m in _TAG_RE.finditer(text):
        tag = m.group(0)
        line, col = _line_col(text, m.start())

        if tag.startswith("</"):
            # Close tag — must match the most-recently-opened span.
            if not stack:
                errors.append(
                    NestingError(
                        kind="stray_close",
                        span_id=None,
                        line=line,
                        column=col,
                        message=(
                            f"stray </fw:span> at line {line}, column {col}"
                            " (no matching open tag)"
                        ),
                    )
                )
            else:
                stack.pop()
        else:
            # Open tag — push onto the stack with id and position.
            id_match = _ID_ATTR_RE.search(tag)
            if id_match:
                span_id: str | None = id_match.group(1) or id_match.group(2)
            else:
                span_id = None
            stack.append((span_id, line, col))

    # Any remaining open tags on the stack are unclosed.
    for span_id, line, col in stack:
        id_part = f" id={span_id!r}" if span_id is not None else ""
        errors.append(
            NestingError(
                kind="unclosed",
                span_id=span_id,
                line=line,
                column=col,
                message=f"unclosed <fw:span{id_part}> at line {line}, column {col}",
            )
        )

    return errors


# ---------------------------------------------------------------------------
# Grammar loading
# ---------------------------------------------------------------------------


_GRAMMAR_PATHS: tuple[Path, ...] = (
    Path(__file__).resolve().parent.parent / "grammar" / "marker.lark",
    Path(__file__).resolve().parent / "grammar" / "marker.lark",
)


def _resolve_grammar() -> Path:
    for p in _GRAMMAR_PATHS:
        if p.is_file():
            return p
    raise FileNotFoundError(  # pragma: no cover - misconfigured install
        "flowwarden marker grammar not found; expected one of: "
        + ", ".join(str(p) for p in _GRAMMAR_PATHS)
    )


MARKER_GRAMMAR_PATH: Path = _resolve_grammar()


_parser_singleton: Lark | None = None


def load_marker_parser() -> Lark:
    """Return a cached :class:`lark.Lark` parser for the marker grammar."""
    global _parser_singleton
    if _parser_singleton is None:
        source = MARKER_GRAMMAR_PATH.read_text(encoding="utf-8")
        _parser_singleton = Lark(
            source,
            start="start",
            parser="earley",
            propagate_positions=True,
            maybe_placeholders=False,
        )
    return _parser_singleton


# ---------------------------------------------------------------------------
# Parsed-span view (used by tests / docs; runtime keeps using sidechannel)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ParsedMarkerSpan:
    """A grammar-validated view of a single ``<fw:span>`` element.

    Parameters
    ----------
    attrs:
        Mapping of attribute name to *unquoted* attribute value, in
        source order (insertion-ordered ``dict``).
    body:
        The literal text between the open- and close-tag, with any
        nested ``<fw:span>`` elements *kept* as raw text. Use
        ``children`` to recurse into nested spans.
    children:
        Inner ``<fw:span>`` elements in document order.
    line, column:
        1-based line/column of the opening ``<fw:span`` token.
    """

    attrs: dict[str, str]
    body: str
    children: tuple["ParsedMarkerSpan", ...]
    line: int
    column: int


def _strip_quotes(quoted: str) -> str:
    if len(quoted) >= 2 and quoted[0] in ("'", '"') and quoted[-1] == quoted[0]:
        return quoted[1:-1]
    return quoted


def _collect_attrs(
    attr_nodes: Iterable[Tree],
    *,
    line: int,
    column: int,
) -> dict[str, str]:
    out: dict[str, str] = {}
    for attr in attr_nodes:
        # attr children: WS NAME EQ VALUE  (Token order from the grammar)
        name_tok = None
        value_tok = None
        for child in attr.children:
            if getattr(child, "type", None) == "NAME":
                name_tok = child
            elif getattr(child, "type", None) == "VALUE":
                value_tok = child
        if name_tok is None or value_tok is None:  # pragma: no cover - defensive
            continue
        name = str(name_tok)
        if name in out:
            raise MarkerSyntaxError(
                f"duplicate attribute {name!r} on <fw:span>",
                line=line,
                column=column,
                reason="duplicate_attr",
            )
        out[name] = _strip_quotes(str(value_tok))
    return out


def _tree_to_span(node: Tree) -> ParsedMarkerSpan:
    # node is a "span" tree.
    attr_nodes: list[Tree] = []
    children: list[ParsedMarkerSpan] = []
    body_parts: list[str] = []
    for child in node.children:
        if isinstance(child, Tree) and child.data == "attr":
            attr_nodes.append(child)
        elif isinstance(child, Tree) and child.data == "chunk":
            grand = child.children[0] if child.children else None
            if isinstance(grand, Tree) and grand.data == "span":
                children.append(_tree_to_span(grand))
                # Reconstruct raw text of the nested span as its body
                # plus tags is non-trivial; we re-emit attribute-stripped
                # body for human inspection of body_parts.
                body_parts.append(_emit_text(grand))
            else:  # TEXT token
                body_parts.append(str(grand))
    line = getattr(node.meta, "line", 0) or 0
    column = getattr(node.meta, "column", 0) or 0
    attrs = _collect_attrs(attr_nodes, line=line, column=column)
    return ParsedMarkerSpan(
        attrs=attrs,
        body="".join(body_parts),
        children=tuple(children),
        line=line,
        column=column,
    )


def _emit_text(node: Tree) -> str:
    # Reproduce the textual content of a span subtree without its outer
    # tags. Used so ``ParsedMarkerSpan.body`` of an outer span keeps a
    # stable string view of its inner content even when nested spans
    # are present.
    parts: list[str] = []
    for child in node.children:
        if isinstance(child, Tree) and child.data == "chunk":
            inner = child.children[0] if child.children else None
            if isinstance(inner, Tree) and inner.data == "span":
                # Re-emit nested span as ``<fw:span ...>...</fw:span>``.
                attr_text = "".join(
                    f' {c.children[1]}={c.children[3]}'
                    for c in inner.children
                    if isinstance(c, Tree) and c.data == "attr"
                )
                parts.append(f"<fw:span{attr_text}>{_emit_text(inner)}</fw:span>")
            else:
                parts.append(str(inner))
    return "".join(parts)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def parse_marker_grammar(payload: str) -> Tree:
    """Parse ``payload`` and return the raw Lark parse tree.

    Raises :class:`MarkerSyntaxError` on grammar violation. Use
    :func:`validate_markers` for the standard "validate or raise"
    helper, or :func:`iter_parsed_spans` to walk the result.
    """
    parser = load_marker_parser()
    try:
        return parser.parse(payload)
    except UnexpectedInput as exc:
        raise MarkerSyntaxError(
            f"malformed marker syntax: {exc!s}".splitlines()[0],
            line=getattr(exc, "line", 0) or 0,
            column=getattr(exc, "column", 0) or 0,
            reason="syntax",
        ) from exc
    except LarkError as exc:  # pragma: no cover - defensive
        raise MarkerSyntaxError(
            f"marker grammar error: {exc!s}".splitlines()[0],
            reason="syntax",
        ) from exc


_REQUIRED_ATTRS: tuple[str, ...] = ("id", "labels")


def _validate_span_invariants(span: Tree) -> None:
    line = getattr(span.meta, "line", 0) or 0
    column = getattr(span.meta, "column", 0) or 0
    attr_nodes = [
        c for c in span.children if isinstance(c, Tree) and c.data == "attr"
    ]
    attrs = _collect_attrs(attr_nodes, line=line, column=column)
    for required in _REQUIRED_ATTRS:
        if required not in attrs:
            raise MarkerSyntaxError(
                f'<fw:span> missing required attribute {required!r}',
                line=line,
                column=column,
                reason="missing_attr",
            )
    # Recurse into nested spans.
    for chunk in span.children:
        if isinstance(chunk, Tree) and chunk.data == "chunk":
            inner = chunk.children[0] if chunk.children else None
            if isinstance(inner, Tree) and inner.data == "span":
                _validate_span_invariants(inner)


def validate_markers(payload: str) -> None:
    """Parse ``payload`` and assert all marker invariants.

    Raises
    ------
    MarkerSyntaxError
        On any grammar or invariant violation. The ``reason`` attribute
        of the raised error distinguishes ``"syntax"``,
        ``"missing_attr"``, and ``"duplicate_attr"``.
    """
    tree = parse_marker_grammar(payload)
    for chunk in tree.children:
        if isinstance(chunk, Tree) and chunk.data == "chunk":
            inner = chunk.children[0] if chunk.children else None
            if isinstance(inner, Tree) and inner.data == "span":
                _validate_span_invariants(inner)


def iter_parsed_spans(payload: str) -> list[ParsedMarkerSpan]:
    """Validate ``payload`` and return its top-level spans.

    Convenience wrapper for tests / tooling that want a structured view
    of the markers without going through :mod:`flowwarden.sidechannel`'s
    runtime parser.
    """
    tree = parse_marker_grammar(payload)
    out: list[ParsedMarkerSpan] = []
    for chunk in tree.children:
        if isinstance(chunk, Tree) and chunk.data == "chunk":
            inner = chunk.children[0] if chunk.children else None
            if isinstance(inner, Tree) and inner.data == "span":
                _validate_span_invariants(inner)
                out.append(_tree_to_span(inner))
    return out
