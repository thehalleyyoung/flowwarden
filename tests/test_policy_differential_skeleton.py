"""Differential tests between the Python and Rust skeleton-policy parsers.

The full FW-IFC ``.fw`` grammar is implemented only by the Python
parser in :mod:`flowwarden.policy`; the Rust crate
``flowwarden-core/crates/fw_policy`` ships a deliberately conservative
*skeleton* grammar (``rule NAME if LABEL effect EFFECT``) so that
language bindings have a panic-free entry point. ``100_STEPS.md`` §39
asks for differential tests between the two parsers — these are the
generation-based tests that lock down semantic agreement on the shared
subset and robustness on arbitrary input.

The tests fall into three buckets:

1. *Hand-written corpus parity.* Fixed inputs cover comments, blank
   lines, casing, malformed rules, unknown effects, control characters,
   precedence semantics, and Unicode in label/rule names.

2. *Hypothesis-generated parity.* Random skeleton policies are parsed
   by both implementations; rule shape, effect, label, error count, and
   per-rule evaluation decisions over generated label sets must agree.

3. *Robustness on real ``.fw`` files.* The bundled `flowwarden/policies/`
   files use the full DSL, which the Rust skeleton parser cannot
   understand. We assert the skeleton parser refuses cleanly (via
   recorded ``errors``) without panicking, raising, or silently
   accepting full-DSL constructs as valid skeleton rules.

Tests requiring the compiled extension are skipped when
``flowwarden.experimental.core.AVAILABLE`` is False (mirroring the
existing pattern in ``tests/test_experimental_core.py``).
"""
from __future__ import annotations

from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

from flowwarden.experimental import core
from flowwarden.experimental.skeleton_policy import (
    SkeletonEffect,
    parse_skeleton_policy as py_parse_skeleton_policy,
)

ext_required = pytest.mark.skipif(
    not core.AVAILABLE,
    reason=(
        "flowwarden_core extension not built; run `maturin develop "
        "--manifest-path flowwarden-core/python/pyproject.toml` to enable "
        "Python<->Rust differential tests"
    ),
)


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

_RS_EFFECT_NAMES = {"Allow": "allow", "Deny": "deny", "Audit": "audit"}


def _rs_effect_name(eff) -> str:
    """Normalise a Rust ``Effect`` enum value to its lowercase keyword."""

    name = getattr(eff, "name", None) or repr(eff)
    if name in _RS_EFFECT_NAMES:
        return _RS_EFFECT_NAMES[name]
    # PyO3 may str() to e.g. "Effect.Deny" — fall back to suffix split.
    return str(eff).rsplit(".", 1)[-1].lower()


def _rs_parse(text: str):
    """Parse with the Rust skeleton parser, returning (rules, errors).

    Each ``rule`` is a ``(name, label, effect_str)`` tuple to make
    comparisons against the Python reference implementation trivial.
    """

    policy, errors = core.parse_skeleton_policy(text)
    out = []
    for rule in policy.rules():
        out.append((rule.name, rule.if_label.name, _rs_effect_name(rule.effect)))
    return out, list(errors), policy


def _py_parse(text: str):
    report = py_parse_skeleton_policy(text)
    out = [
        (r.name, r.if_label, r.effect.value) for r in report.policy.rules
    ]
    return out, list(report.errors), report.policy


# ---------------------------------------------------------------------------
# Hand-written corpus
# ---------------------------------------------------------------------------

CORPUS_AGREE = [
    "",
    "# only a comment\n",
    "rule audit-pii if PII effect audit\n",
    "rule deny-secret if Secret effect deny\n",
    "rule allow-public if Public effect allow\n",
    # Mixed casing on keywords is permitted.
    "RULE r1 IF X EFFECT DENY\n",
    "Rule r1 If X Effect Audit\n",
    # Trailing blank lines and comments interleaved.
    "\n# leading comment\nrule a if L effect allow\n\n# trailing\n",
    # Unicode characters in name/label that are *not* control chars.
    "rule règle if étiquette effect deny\n",
    # Multiple rules.
    "rule r1 if A effect audit\nrule r2 if B effect deny\nrule r3 if C effect allow\n",
]

CORPUS_ERRORS = [
    "rule\n",
    "rule x if y effect bogus\n",
    "rule x if y effect\n",
    "rule x if y\n",
    "if x effect deny\n",
    "rule x if y effect deny extra\n",
]


@pytest.mark.parametrize("text", CORPUS_AGREE + CORPUS_ERRORS)
def test_python_skeleton_parser_never_raises(text: str) -> None:
    py_parse_skeleton_policy(text)


@ext_required
@pytest.mark.parametrize("text", CORPUS_AGREE)
def test_corpus_parity_accepted(text: str) -> None:
    py_rules, py_errs, _ = _py_parse(text)
    rs_rules, rs_errs, _ = _rs_parse(text)
    assert py_rules == rs_rules
    assert py_errs == rs_errs


@ext_required
@pytest.mark.parametrize("text", CORPUS_ERRORS)
def test_corpus_parity_errors(text: str) -> None:
    py_rules, py_errs, _ = _py_parse(text)
    rs_rules, rs_errs, _ = _rs_parse(text)
    assert py_rules == rs_rules
    assert py_errs == rs_errs
    # Both implementations must report at least one error and zero rules
    # for these inputs.
    assert py_rules == []
    assert len(py_errs) >= 1


# ---------------------------------------------------------------------------
# Hypothesis-driven parity
# ---------------------------------------------------------------------------

# Identifier-ish strategy: ASCII letters / digits / underscore / hyphen,
# 1..16 chars, no leading hyphen (cosmetic, doesn't affect parse).
_id_chars = st.text(
    alphabet=st.characters(
        whitelist_categories=("Ll", "Lu", "Nd"),
        whitelist_characters="_-",
        max_codepoint=0x7E,
    ),
    min_size=1,
    max_size=12,
)

_effect = st.sampled_from(["allow", "deny", "audit"])


@st.composite
def _skeleton_rule_line(draw) -> str:
    name = draw(_id_chars)
    label = draw(_id_chars)
    eff = draw(_effect)
    # Randomly vary keyword casing to exercise case-insensitivity.
    rule_kw = draw(st.sampled_from(["rule", "Rule", "RULE"]))
    if_kw = draw(st.sampled_from(["if", "If", "IF"]))
    eff_kw = draw(st.sampled_from(["effect", "Effect", "EFFECT"]))
    eff_val = draw(st.sampled_from([eff, eff.upper(), eff.capitalize()]))
    return f"{rule_kw} {name} {if_kw} {label} {eff_kw} {eff_val}"


@st.composite
def _skeleton_policy_text(draw) -> str:
    n = draw(st.integers(min_value=0, max_value=8))
    lines: list[str] = []
    for _ in range(n):
        kind = draw(st.sampled_from(["rule", "comment", "blank"]))
        if kind == "rule":
            lines.append(draw(_skeleton_rule_line()))
        elif kind == "comment":
            lines.append("# " + draw(st.text(max_size=20)))
        else:
            lines.append("")
    return "\n".join(lines)


@ext_required
@settings(
    max_examples=80,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(text=_skeleton_policy_text())
def test_generated_well_formed_policies_parse_identically(text: str) -> None:
    py_rules, py_errs, py_policy = _py_parse(text)
    rs_rules, rs_errs, rs_policy = _rs_parse(text)
    # Normalise effect casing on both sides for comparison.
    py_norm = [(n, l, e.lower()) for n, l, e in py_rules]
    rs_norm = [(n, l, e.lower()) for n, l, e in rs_rules]
    assert py_norm == rs_norm, (py_norm, rs_norm)
    assert py_errs == rs_errs


@ext_required
@settings(
    max_examples=60,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(text=_skeleton_policy_text(), labels=st.lists(_id_chars, max_size=6))
def test_generated_policies_evaluate_identically(text: str, labels) -> None:
    py_rules, _, py_policy = _py_parse(text)
    rs_rules, _, rs_policy = _rs_parse(text)
    if not py_rules:
        return  # nothing to evaluate; covered by the parse-parity test
    rs_decision = rs_policy.evaluate(core.LabelSet(list(labels)))
    py_effect, py_match = py_policy.evaluate(labels)
    assert _rs_effect_name(rs_decision.effect) == py_effect.value
    assert rs_decision.matched_rule == py_match


# ---------------------------------------------------------------------------
# Adversarial / fuzzy inputs — both parsers must agree on rejection,
# and neither may panic.
# ---------------------------------------------------------------------------

_arbitrary_bytes = st.text(
    alphabet=st.characters(min_codepoint=0, max_codepoint=0x2FFF),
    max_size=80,
)


@settings(
    max_examples=120,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(text=_arbitrary_bytes)
def test_python_parser_does_not_raise_on_arbitrary_text(text: str) -> None:
    py_parse_skeleton_policy(text)


@ext_required
@settings(
    max_examples=120,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(text=_arbitrary_bytes)
def test_arbitrary_text_parses_identically(text: str) -> None:
    py_rules, py_errs, _ = _py_parse(text)
    rs_rules, rs_errs, _ = _rs_parse(text)
    py_norm = [(n, l, e.lower()) for n, l, e in py_rules]
    rs_norm = [(n, l, e.lower()) for n, l, e in rs_rules]
    assert py_norm == rs_norm
    # Error *messages* are part of the contract — the Python skeleton
    # parser is implemented to be byte-for-byte identical with the Rust
    # parser's error strings on shared inputs.
    assert py_errs == rs_errs


# ---------------------------------------------------------------------------
# Real .fw file robustness
# ---------------------------------------------------------------------------

_POLICY_DIR = Path(__file__).resolve().parent.parent / "flowwarden" / "policies"


def _bundled_policy_files() -> list[Path]:
    if not _POLICY_DIR.is_dir():  # pragma: no cover - sanity guard
        return []
    return sorted(_POLICY_DIR.glob("*.fw"))


@pytest.mark.parametrize("policy_file", _bundled_policy_files(), ids=lambda p: p.name)
def test_python_skeleton_rejects_full_dsl_files(policy_file: Path) -> None:
    """The skeleton grammar cannot represent the full .fw DSL.

    The bundled policies use ``forbid``/``require`` and structured label
    expressions; the skeleton parser must therefore record at least one
    error per non-comment line, must accept zero rules, and must not
    raise.
    """

    text = policy_file.read_text(encoding="utf-8")
    report = py_parse_skeleton_policy(text)
    non_blank = [
        ln for ln in text.splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    assert report.policy.rules == [], (
        f"skeleton parser unexpectedly accepted rules from {policy_file.name}: "
        f"{report.policy.rules!r}"
    )
    assert len(report.errors) == len(non_blank), (
        f"expected one error per non-comment line in {policy_file.name}; "
        f"got {len(report.errors)} errors for {len(non_blank)} lines"
    )


@ext_required
@pytest.mark.parametrize("policy_file", _bundled_policy_files(), ids=lambda p: p.name)
def test_rust_skeleton_matches_python_on_full_dsl_files(policy_file: Path) -> None:
    text = policy_file.read_text(encoding="utf-8")
    py_rules, py_errs, _ = _py_parse(text)
    rs_rules, rs_errs, _ = _rs_parse(text)
    assert py_rules == rs_rules == []
    assert py_errs == rs_errs


# ---------------------------------------------------------------------------
# Compatibility surface
# ---------------------------------------------------------------------------


def test_skeleton_module_publicly_exported() -> None:
    import flowwarden.experimental as exp

    assert "skeleton_policy" in exp.__all__
    assert exp.skeleton_policy is __import__(
        "flowwarden.experimental.skeleton_policy", fromlist=["_"]
    )


def test_core_module_lists_parse_skeleton_policy() -> None:
    assert "parse_skeleton_policy" in core.__all__
    assert hasattr(core, "parse_skeleton_policy")


@ext_required
def test_extension_parse_skeleton_policy_returns_pair() -> None:
    pair = core.parse_skeleton_policy("rule r if L effect deny\n")
    assert isinstance(pair, tuple) and len(pair) == 2
    policy, errors = pair
    assert list(errors) == []
    assert len(policy) == 1
