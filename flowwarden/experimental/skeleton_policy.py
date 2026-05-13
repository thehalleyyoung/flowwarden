"""Pure-Python reference implementation of the FW-IFC *skeleton* policy
grammar shared with the Rust ``fw_policy`` crate.

This is **not** the full ``.fw`` DSL — that grammar is implemented by
:mod:`flowwarden.policy` and remains authoritative. The skeleton grammar
exists so that the Python and Rust parsers can be cross-checked over
generated inputs as part of the FW-IFC v0.1 conformance work
(see ``100_STEPS.md`` §39, §40).

Skeleton grammar::

    rule NAME if LABEL effect (allow|deny|audit)
    # comments and blank lines are ignored

Whitespace between tokens is ASCII-whitespace-separated. ``rule``,
``if``, ``effect`` and the effect keyword are case-insensitive. Names
and labels must not contain control characters. Any other line is
recorded as a parse error rather than silently dropped.

Evaluation is deny-overrides: any matching ``deny`` is final, otherwise
the first matching ``audit``/``allow`` is returned, otherwise allow.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Iterable


class SkeletonEffect(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    AUDIT = "audit"


@dataclass(frozen=True)
class SkeletonRule:
    name: str
    if_label: str
    effect: SkeletonEffect


@dataclass
class SkeletonPolicy:
    rules: list[SkeletonRule] = field(default_factory=list)

    def __len__(self) -> int:
        return len(self.rules)

    def evaluate(self, labels: Iterable[str]) -> tuple[SkeletonEffect, str | None]:
        label_set = {str(x) for x in labels}
        first_non_deny: SkeletonRule | None = None
        for rule in self.rules:
            if rule.if_label in label_set:
                if rule.effect is SkeletonEffect.DENY:
                    return SkeletonEffect.DENY, rule.name
                if first_non_deny is None:
                    first_non_deny = rule
        if first_non_deny is not None:
            return first_non_deny.effect, first_non_deny.name
        return SkeletonEffect.ALLOW, None


@dataclass
class SkeletonParseReport:
    policy: SkeletonPolicy
    errors: list[str] = field(default_factory=list)


_EFFECT_KEYWORDS = {
    "allow": SkeletonEffect.ALLOW,
    "deny": SkeletonEffect.DENY,
    "audit": SkeletonEffect.AUDIT,
}


def _has_control_char(s: str) -> bool:
    return any(_is_control(c) for c in s)


def _is_control(ch: str) -> bool:
    # Mirrors Rust `char::is_control`: characters in Unicode "Cc" general
    # category (U+0000..U+001F and U+007F..U+009F).
    cp = ord(ch)
    return cp < 0x20 or 0x7F <= cp <= 0x9F


# Unicode `White_Space` codepoints recognized by Rust's
# `char::is_whitespace`. Python's `str.split()` / `str.strip()` use a
# *different* whitespace set (notably treating ASCII control chars
# 0x1C..0x1F as whitespace), so we cannot rely on them here without
# diverging from the Rust skeleton parser.
_RS_WHITESPACE = frozenset(
    [
        "\u0009", "\u000A", "\u000B", "\u000C", "\u000D",
        "\u0020", "\u0085", "\u00A0", "\u1680",
        "\u2000", "\u2001", "\u2002", "\u2003", "\u2004", "\u2005",
        "\u2006", "\u2007", "\u2008", "\u2009", "\u200A",
        "\u2028", "\u2029", "\u202F", "\u205F", "\u3000",
    ]
)


def _rs_trim(s: str) -> str:
    start = 0
    end = len(s)
    while start < end and s[start] in _RS_WHITESPACE:
        start += 1
    while end > start and s[end - 1] in _RS_WHITESPACE:
        end -= 1
    return s[start:end]


def _rs_split_whitespace(s: str) -> list[str]:
    out: list[str] = []
    cur: list[str] = []
    for ch in s:
        if ch in _RS_WHITESPACE:
            if cur:
                out.append("".join(cur))
                cur = []
        else:
            cur.append(ch)
    if cur:
        out.append("".join(cur))
    return out


def _rs_lines(text: str) -> list[str]:
    """Mirror Rust `str::lines`: split on `\\n` (stripping a trailing
    `\\r` on each line), and drop a trailing empty line if `text` ends
    with `\\n`.
    """

    if not text:
        return []
    parts = text.split("\n")
    # Rust's `lines()` does not yield a trailing empty line for a final
    # `\n`; Python's `split("\n")` does, so drop it.
    if parts and parts[-1] == "":
        parts = parts[:-1]
    return [p[:-1] if p.endswith("\r") else p for p in parts]


def parse_skeleton_policy(text: str) -> SkeletonParseReport:
    """Parse the skeleton grammar described in the module docstring.

    Returns a :class:`SkeletonParseReport`. Arbitrary input must never
    raise; structural problems are reported in ``errors`` and matching
    rules in ``policy.rules``.
    """
    policy = SkeletonPolicy()
    errors: list[str] = []
    for lineno, raw in enumerate(_rs_lines(text), start=1):
        line = _rs_trim(raw)
        if not line or line.startswith("#"):
            continue
        toks = _rs_split_whitespace(line)
        if (
            len(toks) != 6
            or toks[0].lower() != "rule"
            or toks[2].lower() != "if"
            or toks[4].lower() != "effect"
        ):
            errors.append(f"line {lineno}: malformed rule")
            continue
        effect_kw = toks[5].lower()
        if effect_kw not in _EFFECT_KEYWORDS:
            errors.append(f'line {lineno}: unknown effect "{toks[5]}"')
            continue
        if _has_control_char(toks[1]) or _has_control_char(toks[3]):
            errors.append(f"line {lineno}: control char in name/label")
            continue
        policy.rules.append(
            SkeletonRule(
                name=toks[1],
                if_label=toks[3],
                effect=_EFFECT_KEYWORDS[effect_kw],
            )
        )
    return SkeletonParseReport(policy=policy, errors=errors)


__all__ = [
    "SkeletonEffect",
    "SkeletonRule",
    "SkeletonPolicy",
    "SkeletonParseReport",
    "parse_skeleton_policy",
]
