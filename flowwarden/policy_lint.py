"""Policy linter — flags unused predicates, shadowed rules, and
unreachable ``allow`` clauses (100_STEPS step #47).

The linter operates on a parsed :class:`flowwarden.policy.Policy`. It is
purely static: it does not require any agent code, runlogs, or runtime
context. Findings are returned as :class:`LintFinding` records and can
be rendered to the terminal by :func:`format_findings`.

Lint rules
----------

W001 unknown-config-key
    A ``config <key> = ...`` entry whose key is not consumed by any
    flowwarden subsystem. Currently the only known key is
    ``embedding_theta`` (used by the sidechannel embedding fallback).

W002 duplicate-rule
    A flow rule whose AST is byte-identical (modulo source trivia) to
    an earlier rule.

W003 shadowed-rule
    A flow rule fully subsumed by an earlier rule of the same kind:
    every label set / sink invocation that triggers the later rule
    also triggers the earlier one, with no extra constraints. The
    later rule is dead.

W004 unreachable-allow
    An ``allow`` rule that can never produce an ALLOW verdict because
    an earlier ``forbid`` rule of broader-or-equal scope (no condition,
    no propagate guard) always co-fires; combined-decision precedence
    (FORBID > REDACT > ALLOW) means the allow verdict is always
    overridden.

W005 unused-propagate-label
    An ``allow ... if propagate(label=X)`` whose ``X`` does not appear
    as an atom in the rule's own label expression. The propagate guard
    requires a marker for a label the rule never matches, so the rule
    can never fire.
"""
from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from typing import Iterable

from .policy import (
    AndExpr,
    AtomLabel,
    LabelExpr,
    NotExpr,
    OrExpr,
    Policy,
    Rule,
    SinkPredicate,
)


# ---------------------------------------------------------------------------
# Public types
# ---------------------------------------------------------------------------


KNOWN_CONFIG_KEYS: frozenset[str] = frozenset({"embedding_theta"})


@dataclass(frozen=True)
class LintFinding:
    """A single lint observation.

    Attributes
    ----------
    code:
        Stable rule identifier, e.g. ``"W003"``.
    severity:
        ``"warning"`` (default) or ``"info"``.
    line:
        1-indexed source line of the offending construct, or ``0`` if
        unknown.
    message:
        Human-readable explanation suitable for terminal output.
    """

    code: str
    message: str
    line: int = 0
    severity: str = "warning"

    def render(self, *, source: str | None = None) -> str:
        loc = f"line {self.line}" if self.line else "policy"
        prefix = f"{self.severity}: {loc} [{self.code}] "
        return prefix + self.message


# ---------------------------------------------------------------------------
# Helpers — label-expression structural reasoning
# ---------------------------------------------------------------------------


def _atom_names(expr: LabelExpr | None) -> set[str]:
    """All atom names mentioned anywhere inside ``expr``."""
    if expr is None:
        return set()
    if isinstance(expr, AtomLabel):
        return {expr.name} if expr.name != "*" else set()
    if isinstance(expr, NotExpr):
        return _atom_names(expr.expr)
    if isinstance(expr, (AndExpr, OrExpr)):
        return _atom_names(expr.lhs) | _atom_names(expr.rhs)
    return set()


def _required_atoms(expr: LabelExpr | None) -> set[tuple[str, frozenset[tuple[str, str]]]]:
    """Atoms that *must* be present in any labelset that satisfies ``expr``.

    Conservatively returns a subset of the genuinely required atoms —
    used for shadowing/coverage analysis. We treat:

    * Atom: itself is required.
    * And: union of children's required sets.
    * Or:  intersection (both branches must require an atom for it to
      be required overall).
    * Not / star atom: contribute nothing.
    """
    if expr is None:
        return set()
    if isinstance(expr, AtomLabel):
        if expr.name == "*":
            return set()
        return {(expr.name, frozenset(expr.attrs.items()))}
    if isinstance(expr, AndExpr):
        return _required_atoms(expr.lhs) | _required_atoms(expr.rhs)
    if isinstance(expr, OrExpr):
        return _required_atoms(expr.lhs) & _required_atoms(expr.rhs)
    if isinstance(expr, NotExpr):
        return set()
    return set()


def _is_pure_conjunction(expr: LabelExpr | None) -> bool:
    """True if ``expr`` is an ``And``-tree of bare atoms (no ``or``/``not``)."""
    if expr is None:
        return False
    if isinstance(expr, AtomLabel):
        return True
    if isinstance(expr, AndExpr):
        return _is_pure_conjunction(expr.lhs) and _is_pure_conjunction(expr.rhs)
    return False


def _atom_subsumes(outer: tuple[str, frozenset[tuple[str, str]]],
                   inner: tuple[str, frozenset[tuple[str, str]]]) -> bool:
    """Return True if ``outer`` matches every label that ``inner`` matches.

    ``outer`` subsumes ``inner`` iff names match (or outer is ``*``-ish,
    but we strip ``*`` upstream) and outer's required attrs are a
    subset of inner's required attrs.
    """
    outer_name, outer_attrs = outer
    inner_name, inner_attrs = inner
    if outer_name != inner_name:
        return False
    return outer_attrs.issubset(inner_attrs)


def _label_covers(outer: LabelExpr | None, inner: LabelExpr | None) -> bool:
    """Conservative test: does ``outer`` match every labelset that ``inner`` does?

    Only sound for the limited shapes flowwarden policies typically
    use. Returns False for any expression containing ``not`` or for
    pathological ``or`` trees we can't analyse, which keeps the linter
    free of false positives at the cost of false negatives.
    """
    if outer is None or inner is None:
        return False
    if not _is_pure_conjunction(outer):
        return False
    outer_atoms = _required_atoms(outer)
    inner_atoms = _required_atoms(inner)
    if not outer_atoms or not inner_atoms:
        return False
    # Every required atom of outer must be subsumed by some required
    # atom of inner.
    for o in outer_atoms:
        if not any(_atom_subsumes(o, i) for i in inner_atoms):
            return False
    return True


# ---------------------------------------------------------------------------
# Helpers — sink coverage
# ---------------------------------------------------------------------------


def _sink_covers(outer: SinkPredicate, inner: SinkPredicate) -> bool:
    """Does ``outer`` match every (kind, name) that ``inner`` matches?"""
    if outer.kind != inner.kind:
        return False
    op, ip = outer.pattern, inner.pattern
    if op == ip:
        return True
    if op == "*":
        return True
    # Prefix glob: ``foo*`` covers ``foobar`` and ``foo*``.
    if op.endswith("*") and not op[:-1].endswith("*"):
        prefix = op[:-1]
        # inner must always start with prefix (any char it can match
        # under fnmatch must begin with prefix).
        if "*" not in ip and "?" not in ip and "[" not in ip:
            return ip.startswith(prefix)
        # If inner is a prefix glob with same-or-longer prefix, it's
        # covered.
        if ip.endswith("*") and ip[:-1].startswith(prefix):
            return True
        return False
    # Otherwise fall back to a single-shot fnmatch on the *literal*
    # form of inner (only meaningful if inner has no wildcards).
    if "*" not in ip and "?" not in ip and "[" not in ip:
        return fnmatch.fnmatchcase(ip, op)
    return False


# ---------------------------------------------------------------------------
# Rule-equality (modulo source trivia)
# ---------------------------------------------------------------------------


def _rule_signature(rule: Rule) -> tuple:
    """A hashable signature of the semantic content of ``rule``."""
    label = rule.label.to_dict() if rule.label is not None else None
    cond = rule.condition.to_dict() if rule.condition is not None else None
    prop = rule.propagate.to_dict() if rule.propagate is not None else None
    return (
        rule.kind,
        _freeze(label),
        _freeze(rule.sink.to_dict()),
        _freeze(cond),
        _freeze(prop),
        rule.requirement,
        rule.requirement_arg,
    )


def _freeze(obj):
    if isinstance(obj, dict):
        return tuple(sorted((k, _freeze(v)) for k, v in obj.items()))
    if isinstance(obj, list):
        return tuple(_freeze(v) for v in obj)
    return obj


# ---------------------------------------------------------------------------
# Lint passes
# ---------------------------------------------------------------------------


def _lint_config(policy: Policy) -> list[LintFinding]:
    out: list[LintFinding] = []
    for entry in policy.config:
        if entry.key not in KNOWN_CONFIG_KEYS:
            out.append(LintFinding(
                code="W001",
                message=(
                    f"config key {entry.key!r} is not consumed by any "
                    f"flowwarden subsystem (known keys: "
                    f"{', '.join(sorted(KNOWN_CONFIG_KEYS))})"
                ),
                line=getattr(entry.pos, "line", 0) if entry.pos else 0,
            ))
    return out


def _lint_duplicates_and_shadowing(policy: Policy) -> list[LintFinding]:
    out: list[LintFinding] = []
    seen_signatures: dict[tuple, Rule] = {}
    flow_rules = [r for r in policy.rules if r.kind in ("forbid", "allow", "redact")]
    for i, rule in enumerate(flow_rules):
        sig = _rule_signature(rule)
        if sig in seen_signatures:
            earlier = seen_signatures[sig]
            out.append(LintFinding(
                code="W002",
                message=(
                    f"duplicate of the rule on line {earlier.line}: "
                    f"{rule}"
                ),
                line=rule.line,
            ))
            continue
        seen_signatures[sig] = rule

        # Shadowing check: any earlier same-kind rule whose label/sink
        # is broader-or-equal AND has no extra condition/propagate.
        for earlier in flow_rules[:i]:
            if earlier.kind != rule.kind:
                continue
            if _rule_signature(earlier) == sig:
                continue  # caught by duplicate pass
            if earlier.condition is not None or earlier.propagate is not None:
                continue
            if not _sink_covers(earlier.sink, rule.sink):
                continue
            if not _label_covers(earlier.label, rule.label):
                continue
            out.append(LintFinding(
                code="W003",
                message=(
                    f"rule is shadowed by the broader {earlier.kind} on "
                    f"line {earlier.line}: every match of this rule is "
                    f"already matched there"
                ),
                line=rule.line,
            ))
            break
    return out


def _lint_unreachable_allow(policy: Policy) -> list[LintFinding]:
    out: list[LintFinding] = []
    flow_rules = [r for r in policy.rules if r.kind in ("forbid", "allow", "redact")]
    for i, rule in enumerate(flow_rules):
        if rule.kind != "allow":
            continue
        for earlier in flow_rules[:i]:
            if earlier.kind != "forbid":
                continue
            if earlier.condition is not None or earlier.propagate is not None:
                continue
            if not _sink_covers(earlier.sink, rule.sink):
                continue
            if not _label_covers(earlier.label, rule.label):
                continue
            out.append(LintFinding(
                code="W004",
                message=(
                    f"allow rule is unreachable: forbid on line "
                    f"{earlier.line} covers the same label/sink and "
                    f"has higher decision precedence (FORBID > ALLOW)"
                ),
                line=rule.line,
            ))
            break
    return out


def _lint_propagate_labels(policy: Policy) -> list[LintFinding]:
    out: list[LintFinding] = []
    for rule in policy.rules:
        if rule.propagate is None:
            continue
        names = _atom_names(rule.label)
        if rule.propagate.label_name not in names:
            out.append(LintFinding(
                code="W005",
                message=(
                    f"propagate(label={rule.propagate.label_name}) refers "
                    f"to a label name that does not appear in this rule's "
                    f"label expression "
                    f"({sorted(names) if names else 'no atoms'}); the "
                    f"rule can never fire"
                ),
                line=rule.line,
            ))
    return out


# ---------------------------------------------------------------------------
# Public entry points
# ---------------------------------------------------------------------------


def lint(policy: Policy) -> list[LintFinding]:
    """Run every lint pass against ``policy`` and return all findings.

    Findings are returned in source-line order (with deterministic
    ordering for findings on the same line by ``code``).
    """
    findings: list[LintFinding] = []
    findings += _lint_config(policy)
    findings += _lint_duplicates_and_shadowing(policy)
    findings += _lint_unreachable_allow(policy)
    findings += _lint_propagate_labels(policy)
    findings.sort(key=lambda f: (f.line, f.code))
    return findings


def format_findings(
    findings: Iterable[LintFinding],
    *,
    source: str | None = None,
) -> str:
    lines = [f.render(source=source) for f in findings]
    return "\n".join(lines)


__all__ = [
    "LintFinding",
    "KNOWN_CONFIG_KEYS",
    "lint",
    "format_findings",
]
