"""Pretty-printer / unparser for the flowwarden Policy DSL.

This is the inverse of :func:`flowwarden.policy.parse_policy`: it takes
a :class:`~flowwarden.policy.Policy` (or any of its sub-AST nodes) and
produces a textual ``.fw`` rendering that, when re-parsed, yields the
same logical IR (modulo trivia like comments, source line numbers, and
whitespace).

Step 44 of ``docs/100_STEPS.md`` requires a round-trip
parser/printer guarantee:

    parse(unparse(parse(s))) == parse(s)   (modulo whitespace/raw/line)

This module is the printer half of that contract; tests in
``tests/test_policy_roundtrip_printer.py`` enforce it on a generative
Hypothesis corpus and on every shipped ``flowwarden/policies/*.fw``.

The printer mirrors the operator precedence in
``grammar/policy.lark``:

    or  <  and  <  not  <  atom

so an :class:`AndExpr` whose child is an :class:`OrExpr` parenthesises
the child, but the symmetric case does not. ``not`` over a non-atom is
also parenthesised, matching the grammar's ``unary: NOT unary | atom``
production.
"""
from __future__ import annotations

import re
from typing import Any

from . import policy as _p


# Identifiers that the grammar's NAME production accepts. Used to decide
# whether a string-typed attribute or condition value can be printed as
# a bare ident (NAME) or must be quoted as a STRING literal.
_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")


# Reserved words from grammar/policy.lark. Bare-emitting one of these
# would re-tokenise as a keyword on re-parse and corrupt the AST.
_RESERVED: frozenset[str] = frozenset(
    w.lower() for w in (
        "forbid", "allow", "redact", "require", "config",
        "label", "sink", "tool", "llm_call",
        "flow_to", "where", "at", "for", "task",
        "and", "or", "not", "in", "if",
        "propagate", "to_output",
        "provenance_coverage", "attestation", "signed",
        "before", "when", "preceded",
        "true", "false",
    )
)


def _is_bare_name(s: str) -> bool:
    return bool(_NAME_RE.fullmatch(s)) and s.lower() not in _RESERVED


def _quote_string(s: str) -> str:
    # Grammar's STRING is /"[^"\n]*"/ so any embedded `"` or newline is
    # un-representable. Escape conservatively rather than silently
    # corrupt — callers should not produce such literals through the
    # parser. We replace `"` with a single quote as a best effort.
    return '"' + s.replace("\n", " ").replace('"', "'") + '"'


# ---------------------------------------------------------------------------
# LabelExpr printing with precedence-aware parenthesisation
# ---------------------------------------------------------------------------

# Precedence ranks (higher = binds tighter):
#   OR=1, AND=2, NOT=3, ATOM=4
_PREC_OR = 1
_PREC_AND = 2
_PREC_NOT = 3
_PREC_ATOM = 4


def _atom_inner(atom: _p.AtomLabel) -> str:
    if atom.attrs:
        parts = []
        for k, v in atom.attrs.items():
            if isinstance(v, str) and _is_bare_name(v):
                parts.append(f"{k}={v}")
            elif isinstance(v, (int, float)) and not isinstance(v, bool):
                parts.append(f"{k}={v}")
            else:
                parts.append(f"{k}={_quote_string(str(v))}")
        return ",".join(parts)
    if atom.name == "*":
        return "*"
    return atom.name


def _print_label_expr(expr: _p.LabelExpr, parent_prec: int = 0) -> str:
    if isinstance(expr, _p.AtomLabel):
        return f"label({_atom_inner(expr)})"
    if isinstance(expr, _p.NotExpr):
        inner = _print_label_expr(expr.expr, _PREC_NOT)
        out = f"not {inner}"
        return f"({out})" if parent_prec > _PREC_NOT else out
    if isinstance(expr, _p.AndExpr):
        lhs = _print_label_expr(expr.lhs, _PREC_AND)
        # And/Or are left-associative in the grammar
        # (``and_expr: unary (AND unary)*``). A right-leaning child of
        # the same operator must be parenthesised to preserve the AST
        # shape across a round-trip; without parens the printed form
        # would re-parse as a left-leaning tree.
        rhs_prec = _PREC_AND + 1 if isinstance(expr.rhs, _p.AndExpr) else _PREC_AND
        rhs = _print_label_expr(expr.rhs, rhs_prec)
        out = f"{lhs} and {rhs}"
        return f"({out})" if parent_prec > _PREC_AND else out
    if isinstance(expr, _p.OrExpr):
        lhs = _print_label_expr(expr.lhs, _PREC_OR)
        rhs_prec = _PREC_OR + 1 if isinstance(expr.rhs, _p.OrExpr) else _PREC_OR
        rhs = _print_label_expr(expr.rhs, rhs_prec)
        out = f"{lhs} or {rhs}"
        return f"({out})" if parent_prec > _PREC_OR else out
    raise TypeError(f"unknown LabelExpr type: {type(expr).__name__}")


# ---------------------------------------------------------------------------
# Helpers for printing scalars in conditions / config / propagate
# ---------------------------------------------------------------------------

def _print_scalar(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v) if isinstance(v, float) else str(v)
    if isinstance(v, str):
        # Strings that survived the parser are stored unquoted; we
        # always re-quote on output so that values like ``"acme"``
        # round-trip even if they happen to look like bare names.
        return _quote_string(v)
    raise TypeError(f"unsupported scalar type for policy printer: {type(v).__name__}")


def _print_rhs(value: Any) -> str:
    if isinstance(value, list):
        return "[" + ", ".join(_print_list_item(it) for it in value) + "]"
    return _print_scalar(value)


def _print_list_item(v: Any) -> str:
    # Lists in conditions accept STRING | NUMBER | NAME. We always
    # emit quoted strings for stable round-trip; numbers stay numeric.
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v) if isinstance(v, float) else str(v)
    return _quote_string(str(v))


def _print_sink(sink: _p.SinkPredicate) -> str:
    return f"{sink.kind}({sink.pattern})"


def _print_condition(c: _p.CondExpr) -> str:
    """Render a (possibly compound) ``where``-clause predicate.

    Step 49: the printer handles boolean composition with the same
    operator precedence as the grammar: ``or < and < not < atom``.
    """
    return _print_cond_expr(c, parent_prec=0)


# Precedence ranks for compound conditions (higher binds tighter).
_COND_PREC_OR = 1
_COND_PREC_AND = 2
_COND_PREC_NOT = 3
_COND_PREC_ATOM = 4


def _print_cond_atom(c: _p.Condition) -> str:
    return f"{c.field} {c.op} {_print_rhs(c.value)}"


def _print_cond_expr(c: _p.CondExpr, *, parent_prec: int) -> str:
    if isinstance(c, _p.Condition):
        return _print_cond_atom(c)
    if isinstance(c, _p.NotCondition):
        inner = _print_cond_expr(c.expr, parent_prec=_COND_PREC_NOT)
        out = f"not {inner}"
        return f"({out})" if parent_prec > _COND_PREC_NOT else out
    if isinstance(c, _p.AndCondition):
        lhs = _print_cond_expr(c.lhs, parent_prec=_COND_PREC_AND)
        rhs_prec = (
            _COND_PREC_AND + 1 if isinstance(c.rhs, _p.AndCondition) else _COND_PREC_AND
        )
        rhs = _print_cond_expr(c.rhs, parent_prec=rhs_prec)
        out = f"{lhs} and {rhs}"
        return f"({out})" if parent_prec > _COND_PREC_AND else out
    if isinstance(c, _p.OrCondition):
        lhs = _print_cond_expr(c.lhs, parent_prec=_COND_PREC_OR)
        rhs_prec = (
            _COND_PREC_OR + 1 if isinstance(c.rhs, _p.OrCondition) else _COND_PREC_OR
        )
        rhs = _print_cond_expr(c.rhs, parent_prec=rhs_prec)
        out = f"{lhs} or {rhs}"
        return f"({out})" if parent_prec > _COND_PREC_OR else out
    raise TypeError(f"unknown CondExpr type: {type(c).__name__}")


def _print_propagate(p: _p.PropagateExpr) -> str:
    s = f"propagate(label={p.label_name})"
    return f"{s} to_output" if p.to_output else s


# ---------------------------------------------------------------------------
# Rule / TemporalRule / ConfigEntry / Policy
# ---------------------------------------------------------------------------

def _print_event_pred(ep: _p.EventPredicate) -> str:
    if ep.kind == "event":
        return ep.pattern
    return f"{ep.kind}({ep.pattern})"


def _print_rule(rule: _p.Rule) -> str:
    if rule.kind == "require":
        if rule.requirement == "provenance_coverage":
            arg = rule.requirement_arg
            arg_str = repr(arg) if isinstance(arg, float) else str(arg)
            return f"require provenance_coverage({arg_str}) at {_print_sink(rule.sink)}."
        if rule.requirement == "attestation_signed":
            arg = bool(rule.requirement_arg)
            return (
                f"require attestation(signed={'true' if arg else 'false'}) "
                f"at {_print_sink(rule.sink)}."
            )
        raise ValueError(f"unknown requirement kind: {rule.requirement!r}")

    # forbid / allow / redact
    assert rule.label is not None, "flow rule missing label"
    parts = [
        rule.kind,
        _print_label_expr(rule.label),
        "flow_to",
        _print_sink(rule.sink),
    ]
    if rule.condition is not None:
        parts += ["where", _print_condition(rule.condition)]
    if rule.propagate is not None:
        parts += ["if", _print_propagate(rule.propagate)]
    return " ".join(parts) + "."


def _print_temporal(rule: _p.TemporalRule) -> str:
    s = (
        f"require {_print_event_pred(rule.required_event)} "
        f"before {_print_sink(rule.sink)}"
    )
    if rule.when_preceded is not None:
        s += f" when {_print_event_pred(rule.when_preceded)} preceded"
    return s + "."


def _print_config(entry: _p.ConfigEntry) -> str:
    if isinstance(entry.value, bool):
        val = "true" if entry.value else "false"
    elif isinstance(entry.value, (int, float)):
        val = repr(entry.value) if isinstance(entry.value, float) else str(entry.value)
    else:
        val = _quote_string(str(entry.value))
    s = f"config {entry.key} = {val}"
    if entry.task is not None:
        s += f' for task("{entry.task}")'
    return s + "."


def unparse_policy(policy: _p.Policy) -> str:
    """Serialise ``policy`` back to ``.fw`` source text.

    Re-parsing the result yields a :class:`Policy` whose
    :meth:`Policy.to_dict` is equal to the original modulo metadata
    (``raw``, ``line``, ``source``).

    Notes
    -----
    The output is intentionally minimal: no comments, no blank lines,
    one statement per line. This matches the grammar's whitespace
    tolerance and gives downstream consumers a deterministic
    canonical form for hashing/diffing.
    """
    lines: list[str] = []
    for r in policy.rules:
        lines.append(_print_rule(r))
    for t in policy.temporal_rules:
        lines.append(_print_temporal(t))
    for c in policy.config:
        lines.append(_print_config(c))
    return "\n".join(lines) + ("\n" if lines else "")


__all__ = ["unparse_policy"]
