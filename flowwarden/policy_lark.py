"""Lark-based parser for the flowwarden Policy DSL.

This module provides :func:`parse_policy_lark`, a drop-in replacement
for the legacy regex tokenizer + recursive-descent parser, driven by
the canonical grammar at ``grammar/policy.lark``.

Step 43 of ``docs/100_STEPS.md`` requires the grammar to live in a
committed file and to be the parser path actually exercised at
runtime; ``flowwarden.policy.parse_policy`` delegates here.

The transformer produces the *same* AST objects (``Policy``,
``Rule``, ``LabelExpr``, ...) as the legacy parser, so downstream
code (evaluator, compiler, attestations) is unchanged.

Errors raised by Lark are translated into the existing
``PolicySyntaxError`` so callers and tests see a stable error type
with line/col + caret-rendered source slice.
"""
from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any

from lark import Lark, Token, Transformer, v_args
from lark.exceptions import LarkError, UnexpectedInput

# Avoid a circular import: this module is imported from policy.py
# *after* the AST classes are defined.
from . import policy as _p


def _meta_to_pos(meta: Any) -> _p.SrcPos | None:
    """Build a ``SrcPos`` from a Lark ``Meta`` instance.

    ``meta.empty`` indicates Lark could not propagate positions (e.g.
    a synthesised intermediate node). Returns ``None`` in that case so
    the caller leaves the AST node's ``pos`` at its default of ``None``.
    """
    if meta is None or getattr(meta, "empty", True):
        return None
    line = getattr(meta, "line", 0) or 0
    col = getattr(meta, "column", 0) or 0
    end_line = getattr(meta, "end_line", line) or line
    end_col = getattr(meta, "end_column", col) or col
    if line == 0:
        return None
    return _p.SrcPos(line=line, col=col, end_line=end_line, end_col=end_col)


def _attach(node: Any, meta: Any) -> Any:
    """Attach a position derived from ``meta`` to ``node``."""
    pos = _meta_to_pos(meta)
    if pos is not None:
        _p._set_pos(node, pos)
    return node


_GRAMMAR_PATHS = (
    Path(__file__).resolve().parent.parent / "grammar" / "policy.lark",
    Path(__file__).resolve().parent / "grammar" / "policy.lark",
)


def _load_parser() -> Lark:
    for path in _GRAMMAR_PATHS:
        if path.is_file():
            source = path.read_text(encoding="utf-8")
            break
    else:  # pragma: no cover - misconfigured install
        raise FileNotFoundError(
            "flowwarden policy grammar not found; expected one of: "
            + ", ".join(str(p) for p in _GRAMMAR_PATHS)
        )
    # Earley accepts the small ambiguities (NAME vs keyword case-folding
    # priorities) without LALR conflict-table tuning. Policy files are
    # tiny so the wall-clock cost is negligible.
    return Lark(
        source,
        start="start",
        parser="earley",
        propagate_positions=True,
        maybe_placeholders=False,
    )


# Lazily built so importing the module is free if no policy is parsed.
_parser_singleton: Lark | None = None


def _get_parser() -> Lark:
    global _parser_singleton
    if _parser_singleton is None:
        _parser_singleton = _load_parser()
    return _parser_singleton


# ---------------------------------------------------------------------
# Tree -> AST transformer
# ---------------------------------------------------------------------


@v_args(inline=True)
class _PolicyBuilder(Transformer):
    """Transform the Lark parse tree into flowwarden's AST."""

    def __init__(self, source: str) -> None:
        super().__init__()
        self._source = source
        self._lines = source.splitlines()

    # -- terminals / leaves --------------------------------------------

    def NAME(self, tok: Token) -> str:
        return str(tok)

    def DOTTED_IDENT(self, tok: Token) -> str:
        return str(tok)

    def STRING(self, tok: Token) -> str:
        # Strip surrounding quotes.
        return str(tok)[1:-1]

    def NUMBER(self, tok: Token) -> Any:
        s = str(tok)
        return float(s) if "." in s else int(s)

    def BOOL(self, tok: Token) -> bool:
        return str(tok).lower() == "true"

    # -- attr values ---------------------------------------------------

    def str_val(self, v: str) -> str:
        return v

    def ident_val(self, v: str) -> str:
        return v

    def num_val(self, v: Any) -> str:
        # Legacy parser stored numeric attr values as their lexeme
        # (a string) — preserve that for round-trip stability.
        return str(v)

    # -- atoms ---------------------------------------------------------

    @v_args(inline=True, meta=True)
    def star_atom(self, meta: Any, _star: Any) -> _p.AtomLabel:
        return _attach(_p.AtomLabel(name="*", attrs={}), meta)

    @v_args(inline=True, meta=True)
    def bare_atom(self, meta: Any, name: str) -> _p.AtomLabel:
        return _attach(_p.AtomLabel(name=name, attrs={}), meta)

    @v_args(inline=True, meta=True)
    def kv_atom(self, meta: Any, name: str, value: str) -> _p.AtomLabel:
        return _attach(_p.AtomLabel(name=name, attrs={name: value}), meta)

    @v_args(inline=True, meta=True)
    def label_atom(self, meta: Any, _kw: Any, atom: _p.AtomLabel) -> _p.LabelExpr:
        # Re-attach the wider span (covering "label(...)") to the atom.
        return _attach(atom, meta)

    def paren(self, expr: _p.LabelExpr) -> _p.LabelExpr:
        return expr

    # -- boolean combinators -------------------------------------------

    @v_args(inline=True, meta=True)
    def not_expr(self, meta: Any, _kw: Any, inner: _p.LabelExpr) -> _p.LabelExpr:
        return _attach(_p.NotExpr(inner), meta)

    @v_args(inline=False, meta=True)
    def and_expr(self, meta: Any, items: list[Any]) -> _p.LabelExpr:
        # items: [unary, AND, unary, AND, unary, ...]
        operands = [x for x in items if not isinstance(x, Token)]
        node = operands[0]
        for rhs in operands[1:]:
            node = _attach(_p.AndExpr(node, rhs), meta)
        return node

    @v_args(inline=False, meta=True)
    def or_expr(self, meta: Any, items: list[Any]) -> _p.LabelExpr:
        operands = [x for x in items if not isinstance(x, Token)]
        node = operands[0]
        for rhs in operands[1:]:
            node = _attach(_p.OrExpr(node, rhs), meta)
        return node

    def label_expr(self, expr: _p.LabelExpr) -> _p.LabelExpr:
        return expr

    def unary(self, expr: _p.LabelExpr) -> _p.LabelExpr:
        return expr

    # -- sinks ---------------------------------------------------------

    def sink_kind(self, tok: Token) -> str:
        # Preserve case as written; matches the legacy parser which
        # stored the literal lexeme.
        return str(tok).lower()

    def star_name(self, _star: Any) -> str:
        return "*"

    def prefix_name(self, name: str, star: Token | None = None) -> str:
        return f"{name}*" if star is not None else name

    @v_args(inline=True, meta=True)
    def sink_pred(self, meta: Any, kind: str, pattern: str) -> _p.SinkPredicate:
        return _attach(_p.SinkPredicate(kind=kind, pattern=pattern), meta)

    # -- conditions ----------------------------------------------------

    def cond_op(self, tok: Token) -> str:
        return {
            "EQ": "==", "NE": "!=", "LE": "<=", "GE": ">=",
            "LT": "<", "GT": ">",
        }[tok.type]

    def op_in(self, _kw: Any) -> str:
        return "in"

    def op_not_in(self, _kw1: Any, _kw2: Any) -> str:
        return "not in"

    def rhs_str(self, v: str) -> Any:
        return v

    def rhs_num(self, v: Any) -> Any:
        return v

    def rhs_empty_list(self) -> list[Any]:
        return []

    @v_args(inline=False)
    def rhs_list(self, items: list[Any]) -> list[Any]:
        return list(items)

    def li_str(self, v: str) -> Any:
        return v

    def li_num(self, v: Any) -> Any:
        return v

    def li_ident(self, v: str) -> Any:
        return v

    @v_args(inline=True, meta=True)
    def condition(self, meta: Any, field: str, op: str, value: Any) -> _p.Condition:
        return _attach(_p.Condition(field=field, op=op, value=value), meta)

    def lhs_name(self, name: str) -> str:
        return name

    def lhs_dotted(self, name: str) -> str:
        return name

    def condition_lhs(self, v: str) -> str:
        return v

    def where_clause(self, _kw: Any, cond: Any) -> tuple[str, Any]:
        return ("where", cond)

    def if_clause(self, _kw: Any, prop: _p.PropagateExpr) -> tuple[str, _p.PropagateExpr]:
        return ("if", prop)

    def flow_clause(self, item: tuple[str, Any]) -> tuple[str, Any]:
        return item

    # -- compound condition expressions (step 49) ---------------------

    def cond_leaf(self, cond: _p.Condition) -> _p.CondExpr:
        return cond

    def cond_paren(self, expr: _p.CondExpr) -> _p.CondExpr:
        return expr

    @v_args(inline=True, meta=True)
    def cond_not_expr(self, meta: Any, _kw: Any, inner: _p.CondExpr) -> _p.CondExpr:
        return _attach(_p.NotCondition(expr=inner), meta)

    @v_args(inline=False, meta=True)
    def cond_and(self, meta: Any, items: list[Any]) -> _p.CondExpr:
        operands = [x for x in items if not isinstance(x, Token)]
        node = operands[0]
        for rhs in operands[1:]:
            node = _attach(_p.AndCondition(lhs=node, rhs=rhs), meta)
        return node

    @v_args(inline=False, meta=True)
    def cond_or(self, meta: Any, items: list[Any]) -> _p.CondExpr:
        operands = [x for x in items if not isinstance(x, Token)]
        node = operands[0]
        for rhs in operands[1:]:
            node = _attach(_p.OrCondition(lhs=node, rhs=rhs), meta)
        return node

    def cond_expr(self, expr: _p.CondExpr) -> _p.CondExpr:
        return expr

    def cond_atom(self, expr: _p.CondExpr) -> _p.CondExpr:
        return expr

    def cond_not(self, expr: _p.CondExpr) -> _p.CondExpr:
        return expr

    # -- propagate -----------------------------------------------------

    @v_args(inline=False, meta=True)
    def propagate_expr(self, meta: Any, items: list[Any]) -> _p.PropagateExpr:
        # items: [PROPAGATE_tok, LABEL_tok, NAME_str, TO_OUTPUT_tok?]
        non_tokens = [it for it in items if not isinstance(it, Token)]
        # Last surviving non-token is the label name; first one is fine
        # since there's only one (NAME is converted to str).
        name = non_tokens[0]
        # TO_OUTPUT remains a Token if present (no transformer override).
        to_output = any(
            isinstance(it, Token) and it.type == "TO_OUTPUT" for it in items
        )
        return _attach(
            _p.PropagateExpr(label_name=name, to_output=to_output), meta,
        )

    # -- flow rules ----------------------------------------------------

    def flow_kind(self, tok: Token) -> str:
        return str(tok).lower()

    @v_args(inline=False, meta=True)
    def flow_rule(self, meta: Any, items: list[Any]) -> _p.Rule:
        kind = items[0]
        label_expr = items[1]
        # items[2] is the FLOW_TO token (it's a terminal, not stripped
        # by the transformer because it appears literally in the rule).
        # Locate the SinkPredicate in the items for robustness.
        sink: _p.SinkPredicate | None = None
        clauses: list[tuple[str, Any]] = []
        for it in items[2:]:
            if isinstance(it, _p.SinkPredicate):
                sink = it
            elif isinstance(it, tuple) and len(it) == 2 and it[0] in ("where", "if"):
                clauses.append(it)
            # other items (terminals) are ignored
        assert sink is not None
        condition: _p.Condition | None = None
        propagate: _p.PropagateExpr | None = None
        for tag, val in clauses:
            if tag == "where":
                condition = val
            elif tag == "if":
                propagate = val
        rule = _p.Rule(
            kind=kind,
            label=label_expr,
            sink=sink,
            condition=condition,
            propagate=propagate,
        )
        line = (meta.line if not meta.empty else 1) or 1
        rule = dataclasses.replace(rule, line=line, raw=self._raw_line(line))
        return _attach(rule, meta)

    # -- require / temporal -------------------------------------------

    @v_args(inline=True, meta=True)
    def event_sink(self, meta: Any, sink: _p.SinkPredicate) -> _p.EventPredicate:
        return _attach(_p.EventPredicate(kind=sink.kind, pattern=sink.pattern), meta)

    @v_args(inline=True, meta=True)
    def event_name(self, meta: Any, name: str) -> _p.EventPredicate:
        return _attach(_p.EventPredicate(kind="event", pattern=name), meta)

    def event_pred(self, ev: _p.EventPredicate) -> _p.EventPredicate:
        return ev

    @v_args(inline=False, meta=True)
    def provenance_req(self, meta: Any, items: list[Any]) -> _p.Rule:
        # items: [PROVENANCE_COVERAGE_token, NUMBER_value, AT_token, sink]
        non_tokens = [it for it in items if not isinstance(it, Token)]
        num = non_tokens[0]
        sink = non_tokens[1]
        rule = _p.Rule(
            kind="require", label=None, sink=sink,
            requirement="provenance_coverage",
            requirement_arg=float(num),
        )
        return _attach(rule, meta)

    @v_args(inline=False, meta=True)
    def attestation_req(self, meta: Any, items: list[Any]) -> _p.Rule:
        non_tokens = [it for it in items if not isinstance(it, Token)]
        # non_tokens is [bool_value, sink]
        signed = bool(non_tokens[0])
        sink = non_tokens[1]
        rule = _p.Rule(
            kind="require", label=None, sink=sink,
            requirement="attestation_signed",
            requirement_arg=signed,
        )
        return _attach(rule, meta)

    @v_args(inline=False, meta=True)
    def temporal_req(self, meta: Any, items: list[Any]) -> _p.TemporalRule:
        # items: [event_pred, BEFORE_tok, sink_pred, when_clause?]
        non_tokens = [it for it in items if not isinstance(it, Token)]
        required = non_tokens[0]
        sink = non_tokens[1]
        when_ev: _p.EventPredicate | None = None
        if len(non_tokens) >= 3:
            when_ev = non_tokens[2]
        rule = _p.TemporalRule(
            required_event=required, sink=sink, when_preceded=when_ev,
        )
        return _attach(rule, meta)

    def when_clause(self, _kw: Any, ev: _p.EventPredicate, _preceded: Any) -> _p.EventPredicate:
        return ev

    @v_args(inline=False, meta=True)
    def require_rule(self, meta: Any, items: list[Any]) -> Any:
        # items: [REQUIRE_token, inner_rule]
        non_tokens = [it for it in items if not isinstance(it, Token)]
        rule = non_tokens[0]
        line = (meta.line if not meta.empty else 1) or 1
        rule = dataclasses.replace(rule, line=line, raw=self._raw_line(line))
        return _attach(rule, meta)

    # -- config --------------------------------------------------------

    def cfg_num(self, v: Any) -> Any:
        return v

    def cfg_str(self, v: str) -> str:
        return v

    def for_task(self, _for: Any, _task: Any, name: str) -> str:
        return name

    @v_args(inline=False, meta=True)
    def config_rule(self, meta: Any, items: list[Any]) -> _p.ConfigEntry:
        # items: [CONFIG_tok, NAME, value, for_task?]
        non_tokens = [it for it in items if not isinstance(it, Token)]
        name = non_tokens[0]
        value = non_tokens[1]
        task = non_tokens[2] if len(non_tokens) >= 3 else None
        return _attach(_p.ConfigEntry(key=name, value=value, task=task), meta)

    # -- top level -----------------------------------------------------

    def statement(self, *args: Any) -> Any:
        # The first positional arg is the rule/temporal/config; any
        # trailing DOT token is a separator we discard.
        return args[0]

    @v_args(inline=False, meta=True)
    def start(self, meta: Any, items: list[Any]) -> _p.Policy:
        policy = _p.Policy(source=self._source)
        for it in items:
            if isinstance(it, _p.TemporalRule):
                policy.temporal_rules.append(it)
            elif isinstance(it, _p.ConfigEntry):
                policy.config.append(it)
            elif isinstance(it, _p.Rule):
                policy.rules.append(it)
        _attach(policy, meta)
        return policy

    # -- helpers -------------------------------------------------------

    def _raw_line(self, line: int) -> str:
        if 1 <= line <= len(self._lines):
            return self._lines[line - 1].strip()
        return ""


# ---------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------


def parse_policy_lark(source: str) -> _p.Policy:
    """Parse ``source`` using the canonical Lark grammar."""
    parser = _get_parser()
    try:
        tree = parser.parse(source)
    except UnexpectedInput as exc:
        raw_line = getattr(exc, "line", 1)
        raw_col = getattr(exc, "column", 1)
        line = raw_line if isinstance(raw_line, int) and raw_line >= 1 else 1
        col = raw_col if isinstance(raw_col, int) and raw_col >= 1 else 1
        lines = source.splitlines()
        src_line = lines[line - 1] if 1 <= line <= len(lines) else ""
        # Best-effort "expected" rendering for legacy callers.
        expected: str | None = None
        try:
            allowed = sorted(getattr(exc, "allowed", None) or [])
            # Map terminal names back to user-visible keywords/punctuation.
            _PRETTY = {
                "FLOW_TO": "flow_to", "FORBID": "forbid", "ALLOW": "allow",
                "REDACT": "redact", "REQUIRE": "require", "CONFIG": "config",
                "LABEL": "label", "SINK": "sink", "TOOL": "tool",
                "LLM_CALL": "llm_call", "WHERE": "where", "AT": "at",
                "FOR": "for", "TASK": "task", "AND": "and", "OR": "or",
                "NOT": "not", "IN": "in", "IF": "if",
                "PROPAGATE": "propagate", "TO_OUTPUT": "to_output",
                "PROVENANCE_COVERAGE": "provenance_coverage",
                "ATTESTATION": "attestation", "SIGNED": "signed",
                "BEFORE": "before", "WHEN": "when", "PRECEDED": "preceded",
                "BOOL": "true|false", "NAME": "<name>",
                "DOTTED_IDENT": "<dotted-ident>", "STRING": "<string>",
                "NUMBER": "<number>", "STAR": "*", "DOT": "'.'",
                "EQ": "==", "NE": "!=", "LE": "<=", "GE": ">=",
                "LT": "<", "GT": ">",
            }
            pretty = [_PRETTY.get(n, n.lower()) for n in allowed]
            if pretty:
                expected = " | ".join(pretty[:8])
        except Exception:  # pragma: no cover - defensive
            expected = None
        msg = "policy parse error"
        if expected:
            msg = f"policy parse error: expected one of {expected}"
        raise _p.PolicySyntaxError(
            msg,
            line=line, col=col, source_line=src_line,
            expected=expected,
        ) from exc
    except LarkError as exc:  # pragma: no cover - rare grammar errors
        raise _p.PolicySyntaxError(
            f"policy parse error: {exc}",
            line=1, col=1, source_line="",
        ) from exc
    builder = _PolicyBuilder(source)
    return builder.transform(tree)
