"""Policy DSL — tokenizer + recursive-descent parser + evaluator.

Replaces the previous regex-pyramid parser (see runbook 9a193f on
GOFAI smells). Grammar (v1, additive over v0):

    program        := { statement ('.' | EOL) } EOF
    statement      := flow_rule | require_rule | config_rule
    flow_rule      := ('forbid' | 'allow' | 'redact')
                      label_expr 'flow_to' sink_pred
                      [ 'where' condition ]
                      [ 'if' propagate_expr ]
    label_expr     := or_expr
    or_expr        := and_expr { 'or' and_expr }
    and_expr       := unary    { 'and' unary }
    unary          := 'not' unary | atom
    atom           := 'label' '(' (NAME | NAME '=' VALUE | '*') ')'
                    | '(' label_expr ')'
    sink_pred      := ('sink'|'tool'|'llm_call') '(' (NAME | '*') ')'
    condition      := cond_or
    cond_or        := cond_and { 'or' cond_and }
    cond_and       := cond_unary { 'and' cond_unary }
    cond_unary     := 'not' cond_unary | cond_atom
    cond_atom      := '(' condition ')' | DOTTED_IDENT op rhs
    op             := '==' | '!=' | '<' | '<=' | '>' | '>='
                    | 'in' | 'not' 'in'
    rhs            := STRING | NUMBER | '[' STRING { ',' STRING } ']'
    propagate_expr := 'propagate' '(' 'label' '=' NAME ')' [ 'to_output' ]
    require_rule   := 'require' ('provenance_coverage' '(' NUMBER ')'
                                | 'attestation' '(' 'signed' '=' BOOL ')')
                      'at' sink_pred
                    | 'require' event_pred 'before' sink_pred
                                [ 'when' event_pred 'preceded' ]
    event_pred     := sink_pred | IDENT       -- IDENT names a custom
                                                 agent-emitted event
                                                 (e.g. authority_check)
    config_rule    := 'config' IDENT '=' (NUMBER | STRING)
                      [ 'for' 'task' '(' STRING ')' ]

Public surface is stable: ``parse_policy(source) -> Policy`` and
``Policy.evaluate_flow(labels, kind, name, ctx, markers_preserved)``.
"""
from __future__ import annotations

import dataclasses
import fnmatch
import hashlib
import json
import re
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path
from typing import Any, Iterable, Union

from .labels import Label, LabelSet


# ---------------------------------------------------------------------------
# Source position tracking
# ---------------------------------------------------------------------------


@dataclass
class SrcPos:
    """Source position for an AST node (1-indexed line and column).

    ``bool(pos)`` is True iff ``line > 0`` (i.e. the position is known).
    ``end_line`` / ``end_col`` default to the start position when not given.
    """

    line: int = 0
    col: int = 1
    end_line: int = 0
    end_col: int = 0

    def __post_init__(self) -> None:
        if self.end_line == 0:
            self.end_line = self.line
        if self.end_col == 0:
            self.end_col = self.col

    def __bool__(self) -> bool:
        return self.line > 0


def format_position(pos: SrcPos | None, source: str) -> str:
    """Render a caret-annotated source snippet for ``pos`` within ``source``.

    Returns an empty string when the position is unknown (``pos`` is ``None``
    or ``bool(pos)`` is ``False``).  Returns ``"line L:C"`` when the line
    falls outside the available source text.
    """
    if pos is None or not pos:
        return ""
    header = f"line {pos.line}:{pos.col}"
    lines = source.splitlines()
    if pos.line < 1 or pos.line > len(lines):
        return header
    src_line = lines[pos.line - 1]
    indent = "    "
    col = max(1, pos.col)
    span = max(1, pos.end_col - pos.col) if pos.end_col > pos.col else 1
    caret = " " * (col - 1) + "^" * span
    return f"{header}\n{indent}{src_line}\n{indent}{caret}"


# ---------------------------------------------------------------------------
# Decisions and enums
# ---------------------------------------------------------------------------


class Decision(str, Enum):
    ALLOW = "allow"
    FORBID = "forbid"
    REDACT = "redact"
    REQUIRE_OK = "require_ok"
    REQUIRE_FAIL = "require_fail"


# ---------------------------------------------------------------------------
# Tokenizer
# ---------------------------------------------------------------------------


_KEYWORDS = frozenset({
    "forbid", "allow", "redact", "require", "config",
    "label", "sink", "tool", "llm_call",
    "flow_to", "where", "at", "for", "task",
    "and", "or", "not", "in", "if",
    "propagate", "to_output",
    "true", "false",
    "provenance_coverage", "attestation", "signed",
    "before", "when", "preceded",
})

_TOKEN_SPEC: list[tuple[str, str]] = [
    ("COMMENT",  r"\#[^\n]*"),
    ("NEWLINE",  r"\n"),
    ("WS",       r"[ \t\r]+"),
    ("DOT",      r"\."),
    ("COMMA",    r","),
    ("LPAREN",   r"\("),
    ("RPAREN",   r"\)"),
    ("LBRACK",   r"\["),
    ("RBRACK",   r"\]"),
    ("OP_EQ",    r"=="),
    ("OP_NE",    r"!="),
    ("OP_LE",    r"<="),
    ("OP_GE",    r">="),
    ("OP_LT",    r"<"),
    ("OP_GT",    r">"),
    ("EQUALS",   r"="),
    ("STAR",     r"\*"),
    ("STRING",   r'"[^"\n]*"'),
    ("NUMBER",   r"-?\d+(?:\.\d+)?"),
    # IDENT permits dotted form `tool.tenant` for condition LHS.
    ("IDENT",    r"[A-Za-z_][\w-]*(?:\.[A-Za-z_][\w-]*)*"),
]

_TOKEN_RE = re.compile(
    "|".join(f"(?P<{name}>{pat})" for name, pat in _TOKEN_SPEC)
)


@dataclass
class Token:
    kind: str
    value: str
    line: int
    col: int

    def __repr__(self) -> str:  # pragma: no cover - debugging only
        return f"Token({self.kind}, {self.value!r}, L{self.line}:C{self.col})"


class PolicySyntaxError(SyntaxError):
    """Parser error with line/col and a caret-rendered source slice."""

    def __init__(
        self,
        message: str,
        *,
        line: int,
        col: int,
        source_line: str = "",
        expected: str | None = None,
        got: str | None = None,
    ) -> None:
        self.line = line
        self.col = col
        self.source_line = source_line
        self.expected = expected
        self.got = got
        rendered = f"line {line}:{col}: {message}"
        if source_line:
            indent = " " * 4
            caret = " " * max(0, col - 1) + "^"
            rendered = f"{rendered}\n{indent}{source_line}\n{indent}{caret}"
        super().__init__(rendered)


def _tokenize(source: str) -> list[Token]:
    tokens: list[Token] = []
    line = 1
    line_start = 0
    pos = 0
    n = len(source)
    while pos < n:
        m = _TOKEN_RE.match(source, pos)
        if not m:
            col = pos - line_start + 1
            src_line = source.splitlines()[line - 1] if source else ""
            raise PolicySyntaxError(
                f"unexpected character {source[pos]!r}",
                line=line, col=col, source_line=src_line,
            )
        kind = m.lastgroup
        value = m.group()
        col = pos - line_start + 1
        if kind == "NEWLINE":
            line += 1
            line_start = m.end()
            pos = m.end()
            continue
        if kind in ("WS", "COMMENT"):
            pos = m.end()
            continue
        if kind == "IDENT" and value in _KEYWORDS:
            kind = "KW_" + value.upper()
        elif kind == "IDENT" and value.lower() in _KEYWORDS:
            # Keywords are case-insensitive at the lexer level.
            kind = "KW_" + value.lower().upper()
        tokens.append(Token(kind=kind, value=value, line=line, col=col))
        pos = m.end()
    tokens.append(Token(kind="EOF", value="", line=line, col=pos - line_start + 1))
    return tokens


# ---------------------------------------------------------------------------
# AST: label expressions
# ---------------------------------------------------------------------------


class LabelExpr:
    """Boolean-algebra base for label predicates."""

    def matches(self, labels: LabelSet) -> bool:  # pragma: no cover - abstract
        raise NotImplementedError

    def to_dict(self) -> dict[str, Any]:  # pragma: no cover - abstract
        raise NotImplementedError

    @staticmethod
    def from_dict(d: dict[str, Any]) -> "LabelExpr":
        op = d["op"]
        if op == "atom":
            return AtomLabel(name=d["name"], attrs=dict(d.get("attrs") or {}))
        if op == "and":
            return AndExpr(LabelExpr.from_dict(d["lhs"]), LabelExpr.from_dict(d["rhs"]))
        if op == "or":
            return OrExpr(LabelExpr.from_dict(d["lhs"]), LabelExpr.from_dict(d["rhs"]))
        if op == "not":
            return NotExpr(LabelExpr.from_dict(d["expr"]))
        raise ValueError(f"unknown LabelExpr op {op!r}")


@dataclass(frozen=True)
class AtomLabel(LabelExpr):
    name: str
    attrs: dict[str, str] = field(default_factory=dict)
    pos: SrcPos | None = field(default=None, compare=False, hash=False, init=False, repr=False)

    def matches(self, labels: LabelSet) -> bool:
        for label in labels:
            if self.name != "*" and label.name != self.name:
                continue
            own = dict(label.attrs)
            if all(own.get(k) == v for k, v in self.attrs.items()):
                return True
        return False

    def to_dict(self) -> dict[str, Any]:
        return {"op": "atom", "name": self.name, "attrs": dict(self.attrs)}

    def __str__(self) -> str:
        if self.attrs:
            return "label(" + ",".join(f"{k}={v}" for k, v in self.attrs.items()) + ")"
        return f"label({self.name})"


# Back-compat alias: external code (and the static analyser) imports
# ``LabelPredicate`` from this module. AtomLabel preserves its
# ``name``/``attrs`` attributes and ``matches`` signature.
LabelPredicate = AtomLabel


@dataclass(frozen=True)
class NotExpr(LabelExpr):
    expr: LabelExpr
    pos: SrcPos | None = field(default=None, compare=False, hash=False, init=False, repr=False)

    def matches(self, labels: LabelSet) -> bool:
        return not self.expr.matches(labels)

    def to_dict(self) -> dict[str, Any]:
        return {"op": "not", "expr": self.expr.to_dict()}

    def __str__(self) -> str:
        return f"not {self.expr}"


@dataclass(frozen=True)
class AndExpr(LabelExpr):
    lhs: LabelExpr
    rhs: LabelExpr
    pos: SrcPos | None = field(default=None, compare=False, hash=False, init=False, repr=False)

    def matches(self, labels: LabelSet) -> bool:
        return self.lhs.matches(labels) and self.rhs.matches(labels)

    def to_dict(self) -> dict[str, Any]:
        return {"op": "and", "lhs": self.lhs.to_dict(), "rhs": self.rhs.to_dict()}

    def __str__(self) -> str:
        return f"{self.lhs} and {self.rhs}"


@dataclass(frozen=True)
class OrExpr(LabelExpr):
    lhs: LabelExpr
    rhs: LabelExpr
    pos: SrcPos | None = field(default=None, compare=False, hash=False, init=False, repr=False)

    def matches(self, labels: LabelSet) -> bool:
        return self.lhs.matches(labels) or self.rhs.matches(labels)

    def to_dict(self) -> dict[str, Any]:
        return {"op": "or", "lhs": self.lhs.to_dict(), "rhs": self.rhs.to_dict()}

    def __str__(self) -> str:
        return f"{self.lhs} or {self.rhs}"


# ---------------------------------------------------------------------------
# AST: sinks, conditions, propagate, rules, config
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SinkPredicate:
    kind: str  # "sink" | "tool" | "llm_call"
    pattern: str
    pos: SrcPos | None = field(default=None, compare=False, hash=False, init=False, repr=False)

    def matches(self, *, kind: str, name: str) -> bool:
        if self.kind != kind:
            return False
        return fnmatch.fnmatchcase(name, self.pattern)

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "pattern": self.pattern}

    def __str__(self) -> str:
        return f"{self.kind}({self.pattern})"


def _resolve_dotted(ctx: dict[str, Any], path: str) -> Any:
    cur: Any = ctx
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        else:
            cur = getattr(cur, part, None)
        if cur is None:
            return None
    return cur


def _coerce_numeric(value: Any) -> tuple[bool, float]:
    if isinstance(value, (int, float)):
        return True, float(value)
    if isinstance(value, str):
        try:
            return True, float(value)
        except ValueError:
            return False, 0.0
    return False, 0.0


def _resolve_label_attr(labels: LabelSet, attr: str) -> list[Any]:
    """Collect all values of ``attr`` across every label in the set.

    ``attr == "level"`` resolves the ``Label.level`` field directly.
    Anything else looks up ``label.attrs``.
    """
    out: list[Any] = []
    for lbl in labels:
        if attr == "level":
            out.append(lbl.level)
        else:
            d = dict(lbl.attrs)
            if attr in d:
                out.append(d[attr])
    return out


class CondExpr:
    """Abstract base class for condition expressions in ``where`` clauses."""

    def evaluate(self, ctx: dict[str, Any], labels: LabelSet | None = None) -> bool:  # pragma: no cover
        raise NotImplementedError

    def to_dict(self) -> dict[str, Any]:  # pragma: no cover
        raise NotImplementedError

    @staticmethod
    def from_dict(d: dict[str, Any]) -> "CondExpr":
        """Reconstruct a ``CondExpr`` from its ``to_dict()`` representation.

        Also handles the legacy atomic shape ``{field, op, value}`` that
        lacks a top-level ``op`` discriminator.
        """
        op = d.get("op")
        if op == "and":
            return AndCondition(
                lhs=CondExpr.from_dict(d["lhs"]),
                rhs=CondExpr.from_dict(d["rhs"]),
            )
        if op == "or":
            return OrCondition(
                lhs=CondExpr.from_dict(d["lhs"]),
                rhs=CondExpr.from_dict(d["rhs"]),
            )
        if op == "not":
            return NotCondition(expr=CondExpr.from_dict(d["expr"]))
        # Atomic condition — ``op`` here is the comparison operator, not
        # the combinator. ``field`` must be present.
        if "field" in d:
            cond = Condition(field=d["field"], op=d["op"], value=d["value"])
            return cond
        raise ValueError(f"cannot deserialise CondExpr from {d!r}")


@dataclass(frozen=True)
class Condition(CondExpr):
    """A ``DOTTED_IDENT op rhs`` condition.

    ``op`` extended over v0 to ``<``, ``<=``, ``>``, ``>=``, ``in``,
    ``not in``. RHS may be a string, a number, or a list of strings.

    When the LHS starts with ``label.`` the condition resolves
    existentially over the matched ``LabelSet`` rather than ``ctx``.
    """

    field: str
    op: str
    value: Any  # str | float | list[str]
    pos: SrcPos | None = field(default=None, compare=False, hash=False, init=False, repr=False)

    def evaluate(self, ctx: dict[str, Any], labels: LabelSet | None = None) -> bool:
        if self.field.startswith("label."):
            return self._evaluate_label(self.field[len("label."):], labels or LabelSet())
        actual = _resolve_dotted(ctx, self.field)
        return self._compare(actual, self.op, self.value)

    def _evaluate_label(self, attr: str, labels: LabelSet) -> bool:
        values = _resolve_label_attr(labels, attr)
        op = self.op
        if op == "==":
            return self.value in values
        if op == "!=":
            return self.value not in values
        if op == "in":
            assert isinstance(self.value, (list, tuple, set, frozenset))
            return any(v in self.value for v in values)
        if op == "not in":
            assert isinstance(self.value, (list, tuple, set, frozenset))
            return all(v not in self.value for v in values)
        if op in ("<", "<=", ">", ">="):
            return any(
                self._numeric_compare(v, op, self.value) for v in values
            )
        return False

    @staticmethod
    def _numeric_compare(a: Any, op: str, b: Any) -> bool:
        ok_a, fa = _coerce_numeric(a)
        ok_b, fb = _coerce_numeric(b)
        if not (ok_a and ok_b):
            return False
        return {"<": fa < fb, "<=": fa <= fb, ">": fa > fb, ">=": fa >= fb}[op]

    @staticmethod
    def _compare(actual: Any, op: str, value: Any) -> bool:
        if op == "==":
            return actual == value
        if op == "!=":
            return actual != value
        if op in ("in", "not in"):
            assert isinstance(value, (list, tuple, set, frozenset))
            present = actual in value
            return present if op == "in" else not present
        if op in ("<", "<=", ">", ">="):
            ok_a, fa = _coerce_numeric(actual)
            ok_b, fb = _coerce_numeric(value)
            if not (ok_a and ok_b):
                return False
            return {"<": fa < fb, "<=": fa <= fb, ">": fa > fb, ">=": fa >= fb}[op]
        return False

    def to_dict(self) -> dict[str, Any]:
        return {"field": self.field, "op": self.op, "value": self.value}


@dataclass(frozen=True)
class AndCondition(CondExpr):
    """Logical conjunction of two ``CondExpr`` nodes."""

    lhs: CondExpr
    rhs: CondExpr

    def evaluate(self, ctx: dict[str, Any], labels: LabelSet | None = None) -> bool:
        return self.lhs.evaluate(ctx, labels) and self.rhs.evaluate(ctx, labels)

    def to_dict(self) -> dict[str, Any]:
        return {"op": "and", "lhs": self.lhs.to_dict(), "rhs": self.rhs.to_dict()}


@dataclass(frozen=True)
class OrCondition(CondExpr):
    """Logical disjunction of two ``CondExpr`` nodes."""

    lhs: CondExpr
    rhs: CondExpr

    def evaluate(self, ctx: dict[str, Any], labels: LabelSet | None = None) -> bool:
        return self.lhs.evaluate(ctx, labels) or self.rhs.evaluate(ctx, labels)

    def to_dict(self) -> dict[str, Any]:
        return {"op": "or", "lhs": self.lhs.to_dict(), "rhs": self.rhs.to_dict()}


@dataclass(frozen=True)
class NotCondition(CondExpr):
    """Logical negation of a ``CondExpr`` node."""

    expr: CondExpr

    def evaluate(self, ctx: dict[str, Any], labels: LabelSet | None = None) -> bool:
        return not self.expr.evaluate(ctx, labels)

    def to_dict(self) -> dict[str, Any]:
        return {"op": "not", "expr": self.expr.to_dict()}


@dataclass(frozen=True)
class PropagateExpr:
    """``propagate(label=NAME) [to_output]`` — guards an allow-rule."""

    label_name: str
    to_output: bool = False
    pos: SrcPos | None = field(default=None, compare=False, hash=False, init=False, repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {"label_name": self.label_name, "to_output": self.to_output}

    def __str__(self) -> str:
        s = f"propagate(label={self.label_name})"
        return s + " to_output" if self.to_output else s


@dataclass(frozen=True)
class Rule:
    kind: str  # "forbid" | "allow" | "redact" | "require"
    label: LabelExpr | None
    sink: SinkPredicate
    condition: CondExpr | None = None
    propagate: PropagateExpr | None = None
    requirement: str | None = None
    requirement_arg: float | bool | None = None
    raw: str = ""
    line: int = 0
    pos: SrcPos | None = field(default=None, compare=False, hash=False, init=False, repr=False)

    def __str__(self) -> str:
        if self.raw:
            return self.raw
        if self.kind == "require":
            return f"require {self.requirement}({self.requirement_arg}) at {self.sink}"
        parts = [self.kind, str(self.label), "flow_to", str(self.sink)]
        if self.condition is not None:
            parts += ["where", f"{self.condition.field} {self.condition.op} {self.condition.value!r}"]
        if self.propagate is not None:
            parts += ["if", str(self.propagate)]
        return " ".join(parts)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "kind": self.kind,
            "sink": self.sink.to_dict(),
            "raw": self.raw,
            "line": self.line,
        }
        if self.label is not None:
            out["label"] = self.label.to_dict()
        if self.condition is not None:
            out["condition"] = self.condition.to_dict()
        if self.propagate is not None:
            out["propagate"] = self.propagate.to_dict()
        if self.requirement is not None:
            out["requirement"] = self.requirement
            out["requirement_arg"] = self.requirement_arg
        return out

    @staticmethod
    def from_dict(d: dict[str, Any]) -> "Rule":
        sink = SinkPredicate(**d["sink"])
        label = LabelExpr.from_dict(d["label"]) if d.get("label") else None
        condition = None
        if d.get("condition"):
            cd = d["condition"]
            condition = Condition(field=cd["field"], op=cd["op"], value=cd["value"])
        propagate = None
        if d.get("propagate"):
            pd = d["propagate"]
            propagate = PropagateExpr(label_name=pd["label_name"], to_output=pd.get("to_output", False))
        return Rule(
            kind=d["kind"],
            label=label,
            sink=sink,
            condition=condition,
            propagate=propagate,
            requirement=d.get("requirement"),
            requirement_arg=d.get("requirement_arg"),
            raw=d.get("raw", ""),
            line=d.get("line", 0),
        )


@dataclass(frozen=True)
class EventPredicate:
    """Matches an entry in the AgentRun event log.

    Two shapes:

    * ``kind="event"``: matches a custom agent-emitted event whose
      name equals (or fnmatches) ``pattern``. Emitted via
      ``AgentRun.declare_event(name)``.
    * ``kind in ("tool","llm_call","sink")``: matches a sink event
      of that kind whose name fnmatches ``pattern`` — these are
      auto-recorded by ``invoke_tool`` / ``llm_call``.
    """
    kind: str
    pattern: str
    pos: SrcPos | None = field(default=None, compare=False, hash=False, init=False, repr=False)

    def matches_event(self, ev: dict[str, Any]) -> bool:
        if ev.get("kind") != self.kind:
            return False
        return fnmatch.fnmatchcase(ev.get("name", ""), self.pattern)

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "pattern": self.pattern}

    def __str__(self) -> str:
        if self.kind == "event":
            return self.pattern
        return f"{self.kind}({self.pattern})"


@dataclass(frozen=True)
class TemporalRule:
    """``require <event> before <sink> [when <event> preceded]``.

    Semantics on a tool/llm sink invocation matching ``sink``:

    * If ``when_preceded`` is None, ``required_event`` must have
      been emitted at least once before this invocation.
    * If ``when_preceded`` is set, the rule is only enforced when
      ``when_preceded`` event has occurred earlier; in that case
      ``required_event`` must occur AFTER the most recent
      ``when_preceded`` event AND before the current invocation.

    Failure raises ``FlowViolation`` at runtime.
    """
    required_event: EventPredicate
    sink: SinkPredicate
    when_preceded: EventPredicate | None = None
    raw: str = ""
    line: int = 0
    pos: SrcPos | None = field(default=None, compare=False, hash=False, init=False, repr=False)

    def __str__(self) -> str:
        if self.raw:
            return self.raw
        s = f"require {self.required_event} before {self.sink}"
        if self.when_preceded is not None:
            s += f" when {self.when_preceded} preceded"
        return s

    def evaluate(self, *, kind: str, name: str, event_log: list[dict[str, Any]]) -> bool:
        """Return True if the temporal precondition holds for this sink."""
        if not self.sink.matches(kind=kind, name=name):
            return True  # rule does not apply
        if self.when_preceded is not None:
            # Find most-recent matching ``when_preceded`` event index;
            # if none, the rule is vacuously satisfied.
            anchor_idx: int | None = None
            for i, ev in enumerate(event_log):
                if self.when_preceded.matches_event(ev):
                    anchor_idx = i
            if anchor_idx is None:
                return True
            # Required event must appear strictly after the anchor.
            for ev in event_log[anchor_idx + 1:]:
                if self.required_event.matches_event(ev):
                    return True
            return False
        # Unconditional form: required event must have happened at all.
        return any(self.required_event.matches_event(ev) for ev in event_log)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": "temporal",
            "required_event": self.required_event.to_dict(),
            "sink": self.sink.to_dict(),
            "when_preceded": self.when_preceded.to_dict() if self.when_preceded else None,
            "raw": self.raw,
            "line": self.line,
        }

    @staticmethod
    def from_dict(d: dict[str, Any]) -> "TemporalRule":
        wp = d.get("when_preceded")
        return TemporalRule(
            required_event=EventPredicate(**d["required_event"]),
            sink=SinkPredicate(**d["sink"]),
            when_preceded=EventPredicate(**wp) if wp else None,
            raw=d.get("raw", ""),
            line=d.get("line", 0),
        )


@dataclass(frozen=True)
class ConfigEntry:
    key: str
    value: Any
    task: str | None = None
    pos: SrcPos | None = field(default=None, compare=False, hash=False, init=False, repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {"key": self.key, "value": self.value, "task": self.task}


@dataclass(frozen=True)
class Policy:
    rules: list[Rule] = field(default_factory=list)
    config: list[ConfigEntry] = field(default_factory=list)
    temporal_rules: list[TemporalRule] = field(default_factory=list)
    source: str = ""
    version: str = "v1"
    pos: SrcPos | None = field(default=None, compare=False, hash=False, init=False, repr=False)

    def get_config(self, key: str, task: str | None = None, default: Any = None) -> Any:
        match = None
        for entry in self.config:
            if entry.key != key:
                continue
            if entry.task is None or entry.task == task:
                match = entry
        return match.value if match else default

    def evaluate_flow(
        self,
        labels: LabelSet,
        *,
        kind: str,
        name: str,
        ctx: dict[str, Any] | None = None,
        markers_preserved: Iterable[str] = (),
    ) -> list[tuple[Rule, Decision]]:
        ctx = ctx or {}
        preserved = set(markers_preserved)
        decisions: list[tuple[Rule, Decision]] = []
        for rule in self.rules:
            if rule.kind not in ("forbid", "allow", "redact"):
                continue
            assert rule.label is not None
            if not rule.sink.matches(kind=kind, name=name):
                continue
            if not rule.label.matches(labels):
                continue
            if rule.condition is not None and not rule.condition.evaluate(ctx, labels):
                continue
            if rule.propagate is not None:
                # An allow-rule with a propagate-clause is honoured only
                # when the marker for the named label survived the rewrite.
                if rule.propagate.label_name not in preserved:
                    continue
            decision_map = {
                "forbid": Decision.FORBID,
                "allow": Decision.ALLOW,
                "redact": Decision.REDACT,
            }
            decisions.append((rule, decision_map[rule.kind]))
        return decisions

    def evaluate_requirement(
        self,
        rule: Rule,
        *,
        coverage: float = 1.0,
        signed: bool = False,
    ) -> Decision:
        if rule.requirement == "provenance_coverage":
            return Decision.REQUIRE_OK if coverage >= float(rule.requirement_arg or 0) else Decision.REQUIRE_FAIL
        if rule.requirement == "attestation_signed":
            return Decision.REQUIRE_OK if signed == bool(rule.requirement_arg) else Decision.REQUIRE_FAIL
        return Decision.REQUIRE_OK

    def evaluate_temporal(
        self,
        *,
        kind: str,
        name: str,
        event_log: list[dict[str, Any]],
    ) -> list[tuple[TemporalRule, Decision]]:
        """Evaluate every applicable temporal rule against ``event_log``.

        Returns ``(rule, REQUIRE_OK | REQUIRE_FAIL)`` for each rule
        whose ``sink`` matches (kind, name). Caller decides what to
        do on ``REQUIRE_FAIL`` (the runtime raises ``FlowViolation``).
        """
        out: list[tuple[TemporalRule, Decision]] = []
        for rule in self.temporal_rules:
            if not rule.sink.matches(kind=kind, name=name):
                continue
            ok = rule.evaluate(kind=kind, name=name, event_log=event_log)
            out.append((rule, Decision.REQUIRE_OK if ok else Decision.REQUIRE_FAIL))
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "rules": [r.to_dict() for r in self.rules],
            "config": [c.to_dict() for c in self.config],
            "temporal_rules": [r.to_dict() for r in self.temporal_rules],
        }

    @staticmethod
    def from_dict(d: dict[str, Any]) -> "Policy":
        return Policy(
            version=d.get("version", "v1"),
            rules=[Rule.from_dict(r) for r in d.get("rules", [])],
            config=[ConfigEntry(**c) for c in d.get("config", [])],
            temporal_rules=[TemporalRule.from_dict(r) for r in d.get("temporal_rules", [])],
        )


def combine_decisions(decisions: list[tuple[Rule, Decision]]) -> Decision:
    """Collapse a list of (rule, decision) pairs into one verdict.

    Precedence (high to low): FORBID = REQUIRE_FAIL > REDACT > ALLOW =
    REQUIRE_OK. With no matches the default is ALLOW, matching the
    runtime's existing permit-by-default. Any unknown Decision value
    is treated as FORBID (fail-closed) so a future enum addition can't
    silently downgrade to ALLOW.
    """
    order = {
        Decision.FORBID: 3,
        Decision.REQUIRE_FAIL: 3,
        Decision.REDACT: 2,
        Decision.ALLOW: 1,
        Decision.REQUIRE_OK: 1,
    }
    if not decisions:
        return Decision.ALLOW
    # Fail-closed: unknown decisions default to FORBID-tier priority.
    return max((d for _, d in decisions), key=lambda d: order.get(d, 3))


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------


class _Parser:
    def __init__(self, tokens: list[Token], source: str) -> None:
        self.tokens = tokens
        self.source = source
        self.lines = source.splitlines()
        self.pos = 0

    # -- helpers ---------------------------------------------------------

    def _peek(self, offset: int = 0) -> Token:
        return self.tokens[min(self.pos + offset, len(self.tokens) - 1)]

    def _advance(self) -> Token:
        t = self.tokens[self.pos]
        if self.pos < len(self.tokens) - 1:
            self.pos += 1
        return t

    def _accept(self, *kinds: str) -> Token | None:
        if self._peek().kind in kinds:
            return self._advance()
        return None

    def _expect(self, kind: str, *, label: str | None = None) -> Token:
        t = self._peek()
        if t.kind != kind:
            self._fail(t, expected=label or kind)
        return self._advance()

    def _src_line(self, line: int) -> str:
        if 1 <= line <= len(self.lines):
            return self.lines[line - 1]
        return ""

    def _fail(self, tok: Token, *, expected: str) -> None:
        got = tok.value if tok.kind != "EOF" else "<eof>"
        raise PolicySyntaxError(
            f"expected {expected}, got {got!r}",
            line=tok.line,
            col=tok.col,
            source_line=self._src_line(tok.line),
            expected=expected,
            got=got,
        )

    # -- top level -------------------------------------------------------

    def parse(self) -> Policy:
        first = self._peek()
        policy = Policy(source=self.source)
        # Set policy position to start of source
        p = SrcPos(line=max(1, first.line), col=first.col)
        object.__setattr__(policy, "pos", p)
        while self._peek().kind != "EOF":
            tok = self._peek()
            start_line = tok.line
            if tok.kind == "KW_FORBID":
                rule = self._parse_flow_rule("forbid")
            elif tok.kind == "KW_ALLOW":
                rule = self._parse_flow_rule("allow")
            elif tok.kind == "KW_REDACT":
                rule = self._parse_flow_rule("redact")
            elif tok.kind == "KW_REQUIRE":
                rule_or_temporal = self._parse_require_rule()
                if isinstance(rule_or_temporal, TemporalRule):
                    self._accept("DOT")
                    rule_or_temporal = replace(
                        rule_or_temporal,
                        line=start_line,
                        raw=self._src_line(start_line).strip(),
                    )
                    object.__setattr__(rule_or_temporal, "pos", SrcPos(line=start_line, col=tok.col))
                    policy.temporal_rules.append(rule_or_temporal)
                    continue
                rule = rule_or_temporal
            elif tok.kind == "KW_CONFIG":
                self._parse_config_rule(policy)
                self._accept("DOT")
                continue
            else:
                self._fail(tok, expected="forbid|allow|redact|require|config")
            self._accept("DOT")
            rule = replace(rule, line=start_line, raw=self._src_line(start_line).strip())
            object.__setattr__(rule, "pos", SrcPos(line=start_line, col=tok.col))
            policy.rules.append(rule)
        return policy

    # -- flow rules ------------------------------------------------------

    def _parse_flow_rule(self, kind: str) -> Rule:
        self._advance()  # consume forbid/allow/redact
        label = self._parse_label_expr()
        self._expect("KW_FLOW_TO", label="'flow_to'")
        sink = self._parse_sink_pred()
        condition = None
        propagate = None
        # Order-independent optional clauses: where / if propagate.
        for _ in range(2):
            if self._accept("KW_WHERE"):
                condition = self._parse_condition()
            elif self._accept("KW_IF"):
                propagate = self._parse_propagate_expr()
            else:
                break
        return Rule(kind=kind, label=label, sink=sink,
                    condition=condition, propagate=propagate)

    # -- label expressions (or > and > not > atom) -----------------------

    def _parse_label_expr(self) -> LabelExpr:
        return self._parse_or()

    def _parse_or(self) -> LabelExpr:
        start = self._peek()
        node = self._parse_and()
        while self._accept("KW_OR"):
            rhs = self._parse_and()
            combined = OrExpr(node, rhs)
            object.__setattr__(combined, "pos", SrcPos(line=start.line, col=start.col))
            node = combined
        return node

    def _parse_and(self) -> LabelExpr:
        start = self._peek()
        node = self._parse_unary()
        while self._accept("KW_AND"):
            rhs = self._parse_unary()
            combined = AndExpr(node, rhs)
            object.__setattr__(combined, "pos", SrcPos(line=start.line, col=start.col))
            node = combined
        return node

    def _parse_unary(self) -> LabelExpr:
        if tok := self._accept("KW_NOT"):
            inner = self._parse_unary()
            n = NotExpr(inner)
            object.__setattr__(n, "pos", SrcPos(line=tok.line, col=tok.col))
            return n
        return self._parse_atom()

    def _parse_atom(self) -> LabelExpr:
        if self._accept("LPAREN"):
            expr = self._parse_label_expr()
            self._expect("RPAREN", label="')'")
            return expr
        label_tok = self._expect("KW_LABEL", label="'label'")
        self._expect("LPAREN", label="'('")
        tok = self._advance()
        name: str
        attrs: dict[str, str] = {}
        if tok.kind == "STAR":
            name = "*"
        elif tok.kind == "IDENT":
            name = tok.value
            if self._accept("EQUALS"):
                val_tok = self._advance()
                if val_tok.kind == "STRING":
                    val = val_tok.value.strip('"')
                elif val_tok.kind in ("IDENT", "NUMBER"):
                    val = val_tok.value
                else:
                    self._fail(val_tok, expected="label value")
                attrs[name] = val
        else:
            self._fail(tok, expected="label name or '*'")
        close_paren = self._expect("RPAREN", label="')'")
        atom = AtomLabel(name=name, attrs=attrs)
        # Position spans from "label" keyword through closing paren.
        end_col = close_paren.col + 1  # one past the ')'
        object.__setattr__(atom, "pos", SrcPos(
            line=label_tok.line, col=label_tok.col,
            end_line=close_paren.line, end_col=end_col,
        ))
        return atom

    # -- sinks -----------------------------------------------------------

    def _parse_sink_pred(self) -> SinkPredicate:
        start_tok = self._advance()
        if start_tok.kind not in ("KW_SINK", "KW_TOOL", "KW_LLM_CALL"):
            self._fail(start_tok, expected="sink|tool|llm_call")
        kind = start_tok.value
        self._expect("LPAREN", label="'('")
        nm = self._advance()
        if nm.kind == "STAR":
            pattern = "*"
        elif nm.kind == "IDENT":
            pattern = nm.value
            # Allow a trailing '*' for prefix patterns: tool(send_*)
            star = self._accept("STAR")
            if star:
                pattern = pattern + "*"
        else:
            self._fail(nm, expected="sink name or '*'")
        close_paren = self._expect("RPAREN", label="')'")
        sp = SinkPredicate(kind=kind, pattern=pattern)
        object.__setattr__(sp, "pos", SrcPos(
            line=start_tok.line, col=start_tok.col,
            end_line=close_paren.line, end_col=close_paren.col + 1,
        ))
        return sp

    # -- conditions (or > and > not > atom) ------------------------------

    def _parse_condition(self) -> CondExpr:
        return self._parse_cond_or()

    def _parse_cond_or(self) -> CondExpr:
        start = self._peek()
        node = self._parse_cond_and()
        while self._accept("KW_OR"):
            rhs = self._parse_cond_and()
            node = OrCondition(lhs=node, rhs=rhs)
        return node

    def _parse_cond_and(self) -> CondExpr:
        node = self._parse_cond_unary()
        while self._accept("KW_AND"):
            rhs = self._parse_cond_unary()
            node = AndCondition(lhs=node, rhs=rhs)
        return node

    def _parse_cond_unary(self) -> CondExpr:
        if self._accept("KW_NOT"):
            return NotCondition(expr=self._parse_cond_unary())
        return self._parse_cond_atom()

    def _parse_cond_atom(self) -> CondExpr:
        if self._accept("LPAREN"):
            cond = self._parse_cond_or()
            self._expect("RPAREN", label="')'")
            return cond
        start_tok = self._expect("IDENT", label="condition LHS identifier")
        op_tok = self._peek()
        op_map = {
            "OP_EQ": "==", "OP_NE": "!=",
            "OP_LE": "<=", "OP_GE": ">=",
            "OP_LT": "<",  "OP_GT": ">",
        }
        if op_tok.kind in op_map:
            self._advance()
            op = op_map[op_tok.kind]
        elif op_tok.kind == "KW_IN":
            self._advance()
            op = "in"
        elif op_tok.kind == "KW_NOT":
            self._advance()
            self._expect("KW_IN", label="'in' after 'not'")
            op = "not in"
        else:
            self._fail(op_tok, expected="condition operator")
            op = "=="  # unreachable (helps the type checker)
        value = self._parse_rhs()
        cond = Condition(field=start_tok.value, op=op, value=value)
        object.__setattr__(cond, "pos", SrcPos(line=start_tok.line, col=start_tok.col))
        return cond

    def _parse_rhs(self) -> Any:
        tok = self._advance()
        if tok.kind == "STRING":
            return tok.value.strip('"')
        if tok.kind == "NUMBER":
            return float(tok.value) if "." in tok.value else int(tok.value)
        if tok.kind == "LBRACK":
            items: list[Any] = []
            if self._peek().kind != "RBRACK":
                while True:
                    item_tok = self._advance()
                    if item_tok.kind == "STRING":
                        items.append(item_tok.value.strip('"'))
                    elif item_tok.kind == "NUMBER":
                        items.append(float(item_tok.value) if "." in item_tok.value else int(item_tok.value))
                    elif item_tok.kind == "IDENT":
                        items.append(item_tok.value)
                    else:
                        self._fail(item_tok, expected="list item")
                    if not self._accept("COMMA"):
                        break
            self._expect("RBRACK", label="']'")
            return items
        self._fail(tok, expected="condition value")
        return None  # unreachable

    # -- propagate clause -----------------------------------------------

    def _parse_propagate_expr(self) -> PropagateExpr:
        start_tok = self._expect("KW_PROPAGATE", label="'propagate'")
        self._expect("LPAREN", label="'('")
        self._expect("KW_LABEL", label="'label'")
        self._expect("EQUALS", label="'='")
        nm = self._expect("IDENT", label="label name")
        self._expect("RPAREN", label="')'")
        to_output = bool(self._accept("KW_TO_OUTPUT"))
        prop = PropagateExpr(label_name=nm.value, to_output=to_output)
        object.__setattr__(prop, "pos", SrcPos(line=start_tok.line, col=start_tok.col))
        return prop

    # -- require ---------------------------------------------------------

    def _parse_require_rule(self) -> "Rule | TemporalRule":
        self._advance()  # 'require'
        head = self._peek()
        if head.kind == "KW_PROVENANCE_COVERAGE":
            self._advance()
            self._expect("LPAREN", label="'('")
            num = self._expect("NUMBER", label="number")
            self._expect("RPAREN", label="')'")
            arg: Any = float(num.value)
            req = "provenance_coverage"
            self._expect("KW_AT", label="'at'")
            sink = self._parse_sink_pred()
            return Rule(kind="require", label=None, sink=sink,
                        requirement=req, requirement_arg=arg)
        if head.kind == "KW_ATTESTATION":
            self._advance()
            self._expect("LPAREN", label="'('")
            self._expect("KW_SIGNED", label="'signed'")
            self._expect("EQUALS", label="'='")
            bool_tok = self._advance()
            if bool_tok.kind not in ("KW_TRUE", "KW_FALSE"):
                self._fail(bool_tok, expected="true|false")
            arg = bool_tok.kind == "KW_TRUE"
            self._expect("RPAREN", label="')'")
            req = "attestation_signed"
            self._expect("KW_AT", label="'at'")
            sink = self._parse_sink_pred()
            return Rule(kind="require", label=None, sink=sink,
                        requirement=req, requirement_arg=arg)
        # Temporal form: ``require <event> before <sink>
        #                 [when <event> preceded]``
        required = self._parse_event_pred()
        self._expect("KW_BEFORE", label="'before'")
        sink = self._parse_sink_pred()
        when_ev: EventPredicate | None = None
        if self._accept("KW_WHEN"):
            when_ev = self._parse_event_pred()
            self._expect("KW_PRECEDED", label="'preceded'")
        return TemporalRule(required_event=required, sink=sink, when_preceded=when_ev)

    def _parse_event_pred(self) -> EventPredicate:
        """Parse either ``tool(p)``/``llm_call(p)``/``sink(p)`` or a bare IDENT."""
        tok = self._peek()
        if tok.kind in ("KW_TOOL", "KW_LLM_CALL", "KW_SINK"):
            sp = self._parse_sink_pred()
            ep = EventPredicate(kind=sp.kind, pattern=sp.pattern)
            object.__setattr__(ep, "pos", sp.pos)
            return ep
        if tok.kind == "IDENT":
            self._advance()
            ep = EventPredicate(kind="event", pattern=tok.value)
            object.__setattr__(ep, "pos", SrcPos(line=tok.line, col=tok.col))
            return ep
        self._fail(tok, expected="event name or tool(...)/llm_call(...)/sink(...)")
        return EventPredicate(kind="event", pattern="")  # unreachable

    # -- config ----------------------------------------------------------

    def _parse_config_rule(self, policy: Policy) -> None:
        start_tok = self._advance()  # 'config'
        key = self._expect("IDENT", label="config key")
        self._expect("EQUALS", label="'='")
        val_tok = self._advance()
        if val_tok.kind == "NUMBER":
            value: Any = float(val_tok.value) if "." in val_tok.value else int(val_tok.value)
        elif val_tok.kind == "STRING":
            value = val_tok.value.strip('"')
        else:
            self._fail(val_tok, expected="number or string")
            value = None  # unreachable
        task: str | None = None
        if self._accept("KW_FOR"):
            self._expect("KW_TASK", label="'task'")
            self._expect("LPAREN", label="'('")
            task_tok = self._expect("STRING", label="task name string")
            task = task_tok.value.strip('"')
            self._expect("RPAREN", label="')'")
        entry = ConfigEntry(key=key.value, value=value, task=task)
        object.__setattr__(entry, "pos", SrcPos(line=start_tok.line, col=start_tok.col))
        policy.config.append(entry)


def parse_policy(source: str) -> Policy:
    """Parse policy source into a :class:`Policy`."""
    tokens = _tokenize(source)
    return _Parser(tokens, source).parse()


#: Legacy alias — the current parser already tracks positions.
_parse_policy_legacy = parse_policy


# ---------------------------------------------------------------------------
# Policy content addressing
# ---------------------------------------------------------------------------

#: Regex that matches a full or short policy content URI.
#: Shape: ``<name>@sha256:<12-64 lowercase hex chars>``
POLICY_URI_RE: re.Pattern[str] = re.compile(
    r"^[A-Za-z0-9_][A-Za-z0-9_.+-]*@sha256:[0-9a-f]{12,64}$"
)

#: Number of hex digits used for the short form of a policy content URI.
POLICY_URI_SHORT_LEN: int = 12

#: Valid name characters: word chars, dots, hyphens, plus signs.
_POLICY_NAME_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.+-]*$")


def normalise_policy_source(source: Union[str, bytes]) -> str:
    """Return a normalised version of *source* suitable for stable hashing.

    Normalisation removes:
    * UTF-8 BOM (``\\ufeff``)
    * Carriage returns (CRLF → LF)
    * Lines whose stripped content starts with ``#`` (comments)
    * Trailing whitespace on every remaining line
    * Runs of blank lines (collapsed to a single blank line)

    The result is a string with a single trailing newline.  Two sources
    that differ only in comments, blank lines, CRLF line-endings, or a
    leading BOM will produce identical output.
    """
    if isinstance(source, (bytes, bytearray)):
        source = source.decode("utf-8", errors="replace")
    source = source.lstrip("\ufeff")
    source = source.replace("\r\n", "\n").replace("\r", "\n")
    lines = source.splitlines()
    out: list[str] = []
    prev_blank = True  # suppress leading blanks
    for line in lines:
        stripped = line.rstrip()
        if stripped.lstrip().startswith("#"):
            continue
        if stripped == "":
            if not prev_blank:
                out.append("")
            prev_blank = True
        else:
            out.append(stripped)
            prev_blank = False
    # Remove trailing blank lines.
    while out and out[-1] == "":
        out.pop()
    return "\n".join(out) + "\n" if out else ""


def _canonical_policy_text(policy: "Policy") -> str:
    """Serialize *policy* to a deterministic canonical text for hashing.

    This strips source-position metadata (``raw``, ``line``) and serializes
    the semantic AST as canonical JSON so that any two ``Policy`` objects
    with identical rules/config produce identical digests regardless of the
    original whitespace or comments in the source.
    """

    def _rule_dict(r: "Rule") -> dict[str, Any]:
        d = r.to_dict()
        d.pop("raw", None)
        d.pop("line", None)
        return d

    def _temporal_dict(r: "TemporalRule") -> dict[str, Any]:
        d = r.to_dict()
        d.pop("raw", None)
        d.pop("line", None)
        return d

    canonical: dict[str, Any] = {
        "version": policy.version,
        "rules": [_rule_dict(r) for r in policy.rules],
        "config": [c.to_dict() for c in policy.config],
        "temporal_rules": [_temporal_dict(r) for r in policy.temporal_rules],
    }
    return json.dumps(canonical, sort_keys=True, separators=(",", ":"))


def policy_content_uri(
    source: Union[str, bytes, "Policy"],
    *,
    name: str = "policy.fw",
    short: bool = False,
) -> str:
    """Return a stable content-addressing URI for *source*.

    The URI has the form ``<name>@sha256:<hex>`` where *hex* is 64 lowercase
    hex digits (or ``POLICY_URI_SHORT_LEN`` digits when ``short=True``).

    The digest is **stable** under comments, whitespace changes, CRLF line
    endings, and a leading BOM.  Semantic changes (different rules, labels,
    thresholds) produce a different digest.

    *source* may be:
    * a ``str`` or ``bytes`` policy source — will be parsed if possible;
    * a :class:`Policy` object — its AST is serialized directly.

    Raises :class:`ValueError` if *name* is empty, contains whitespace, or
    contains ``@``.
    """
    if not name:
        raise ValueError("policy name must not be empty")
    if not _POLICY_NAME_RE.match(name):
        raise ValueError(
            f"policy name {name!r} contains invalid characters; "
            "use only word chars, dots, hyphens, and plus signs"
        )

    if isinstance(source, Policy):
        canonical = _canonical_policy_text(source)
    elif isinstance(source, (bytes, bytearray)):
        text = source.decode("utf-8", errors="replace")
        canonical = _policy_canonical_from_text(text)
    else:
        canonical = _policy_canonical_from_text(source)

    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    if short:
        digest = digest[:POLICY_URI_SHORT_LEN]
    return f"{name}@sha256:{digest}"


def _policy_canonical_from_text(source: str) -> str:
    """Try to parse *source* and return canonical JSON; fall back to normalised text."""
    # Strip BOM and normalize line endings before parsing so the parser
    # sees clean input, making the canonical form BOM- and CRLF-independent.
    clean = source.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    try:
        policy = parse_policy(clean)
        return _canonical_policy_text(policy)
    except Exception:
        return normalise_policy_source(clean)


def policy_content_uri_from_path(path: Union[str, "Path"]) -> str:
    """Read the file at *path* and return its content URI.

    The name component of the URI is the file's basename (e.g. ``starter.fw``).
    """
    p = Path(path)
    content = p.read_text(encoding="utf-8")
    return policy_content_uri(content, name=p.name)


def parse_policy_content_uri(uri: str) -> tuple[str, str]:
    """Parse a policy content URI and return ``(name, hex_digest)``.

    Raises :class:`ValueError` if *uri* is not a well-formed policy content URI
    (wrong prefix, wrong hash algorithm, or non-hex digest characters).
    """
    if not POLICY_URI_RE.match(uri):
        # Diagnose the error for helpful messages.
        if "@sha256:" not in uri:
            raise ValueError(
                f"not a policy content URI (expected '<name>@sha256:<hex>'): {uri!r}"
            )
        algo_part = uri.split("@", 1)[1]
        if not algo_part.startswith("sha256:"):
            raise ValueError(
                f"unsupported hash algorithm in policy URI (only sha256 is supported): {uri!r}"
            )
        hex_part = algo_part[len("sha256:"):]
        if not all(c in "0123456789abcdef" for c in hex_part):
            raise ValueError(
                f"policy content URI digest contains non-hex characters: {uri!r}"
            )
        raise ValueError(f"malformed policy content URI: {uri!r}")
    name, rest = uri.split("@", 1)
    hex_digest = rest[len("sha256:"):]
    return name, hex_digest
