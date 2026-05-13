"""Round-trip parser/printer tests for the Policy DSL (step 44).

These tests pin the contract that ``parse_policy`` and the
:mod:`flowwarden.policy_print` printer are inverses modulo trivia
(comments, source line numbers, and the ``raw``/``source`` strings
that the parser stamps onto each AST node):

    parse(unparse(parse(s))).to_dict() == parse(s).to_dict()
        modulo {raw, line, source}

We exercise three corpora:

1.  A Hypothesis generator that emits arbitrary syntactically-valid
    policies covering ``forbid``/``allow``/``redact`` rules with
    optional ``where`` and ``if`` clauses, ``require`` rules in both
    threshold and temporal forms, and ``config`` entries.
2.  Hand-rolled policies that exercise corner cases of the printer's
    precedence-aware parenthesisation (``and``-of-``or``, ``not``
    over a non-atom, deeply nested boolean expressions).
3.  Every shipped ``flowwarden/policies/*.fw`` preset.
"""
from __future__ import annotations

import pathlib

from hypothesis import HealthCheck, given, settings, strategies as st

from flowwarden.policy import (
    AndExpr,
    AtomLabel,
    Condition,
    NotExpr,
    OrExpr,
    Policy,
    Rule,
    SinkPredicate,
    parse_policy,
)
from flowwarden.policy_print import unparse_policy


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _strip_trivia(d: object) -> object:
    """Drop fields that are allowed to differ across a parse/print/parse
    round-trip: source text, raw line snippets, and 1-based line
    numbers stamped by the parser."""
    if isinstance(d, dict):
        return {k: _strip_trivia(v) for k, v in d.items()
                if k not in ("raw", "line", "source")}
    if isinstance(d, list):
        return [_strip_trivia(v) for v in d]
    return d


def _assert_round_trips(text: str) -> None:
    pol1 = parse_policy(text)
    printed = unparse_policy(pol1)
    pol2 = parse_policy(printed)
    a = _strip_trivia(pol1.to_dict())
    b = _strip_trivia(pol2.to_dict())
    assert a == b, (
        "parse/print/parse drift\n"
        f"  source: {text!r}\n"
        f"  printed: {printed!r}\n"
        f"  before: {a}\n"
        f"  after:  {b}"
    )
    # Idempotence: a second print produces the same string.
    assert unparse_policy(pol2) == printed


# ---------------------------------------------------------------------------
# Hypothesis generators (a strict subset of what the grammar accepts so
# that every example is parseable; the printer must accept the full
# parser output via the targeted unit tests below).
# ---------------------------------------------------------------------------

_NAME = st.sampled_from([
    "pii", "phi", "pci", "secret", "credential", "untrusted", "internal",
    "external", "tenant", "api_key", "private_key", "session_token", "jwt",
    "audit", "compliance", "x_custom", "foo", "bar", "baz",
])
_TENANT = st.sampled_from(["acme", "globex", "initech", "umbrella"])
_GLOB = st.sampled_from([
    "send_email", "send_*", "http_post", "shell_exec", "filesystem_write",
    "db_admin", "audit_export", "compliance_submit", "public_*", "*",
])

_SETTINGS = settings(
    max_examples=80,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much],
)


@st.composite
def _atom(draw) -> str:
    name = draw(_NAME)
    if draw(st.booleans()):
        return f"label({name})"
    return f"label({name}={draw(_TENANT)})"


@st.composite
def _label_expr(draw, depth: int = 0) -> str:
    if depth >= 2 or draw(st.integers(0, 3)) == 0:
        return draw(_atom())
    op = draw(st.sampled_from(["and", "or", "not"]))
    if op == "not":
        return f"not {draw(_atom())}"
    lhs = draw(_label_expr(depth=depth + 1))
    rhs = draw(_label_expr(depth=depth + 1))
    return f"({lhs}) {op} ({rhs})"


@st.composite
def _sink(draw) -> str:
    family = draw(st.sampled_from(["tool", "llm_call", "sink"]))
    return f"{family}({draw(_GLOB)})"


@st.composite
def _flow_rule(draw) -> str:
    verb = draw(st.sampled_from(["forbid", "allow", "redact"]))
    le = draw(_label_expr())
    sk = draw(_sink())
    where = draw(st.sampled_from([
        "",
        ' where tool.tenant != "acme"',
        ' where tool.tenant == "acme"',
        ' where tool.tenant in ["acme", "globex"]',
        ' where tool.priority >= 5',
    ]))
    return f"{verb} {le} flow_to {sk}{where}."


@st.composite
def _require_rule(draw) -> str:
    return draw(st.sampled_from([
        "require provenance_coverage(0.5) at sink(audit).",
        "require provenance_coverage(0.9) at sink(audit_export).",
        "require attestation(signed=true) at sink(compliance_submit).",
        "require attestation(signed=false) at sink(audit_export).",
        "require dlp_scan before tool(send_email).",
        "require sink(authority_check) before tool(db_admin) when sink(login) preceded.",
    ]))


@st.composite
def _config_rule(draw) -> str:
    key = draw(st.sampled_from(["embedding_theta", "propagation_mode", "x_custom"]))
    val = draw(st.one_of(
        st.floats(min_value=0.0, max_value=1.0, allow_nan=False, allow_infinity=False)
            .map(lambda f: f"{f:.4f}"),
        st.sampled_from(['"strict"', '"loose"', '"marker_then_embedding"']),
        st.integers(min_value=0, max_value=100).map(str),
    ))
    return f"config {key} = {val}."


@st.composite
def _policy_source(draw) -> str:
    n = draw(st.integers(min_value=1, max_value=5))
    parts = [
        draw(st.one_of(_flow_rule(), _require_rule(), _config_rule()))
        for _ in range(n)
    ]
    return "\n".join(parts) + "\n"


# ---------------------------------------------------------------------------
# Property tests
# ---------------------------------------------------------------------------

@_SETTINGS
@given(_policy_source())
def test_random_policies_round_trip(text: str) -> None:
    _assert_round_trips(text)


@_SETTINGS
@given(_label_expr())
def test_random_label_exprs_round_trip(expr: str) -> None:
    _assert_round_trips(f"forbid {expr} flow_to tool(send_email).")


# ---------------------------------------------------------------------------
# Hand-rolled corner cases
# ---------------------------------------------------------------------------

def test_simple_forbid() -> None:
    _assert_round_trips("forbid label(pii) flow_to tool(send_email).\n")


def test_forbid_with_where_string() -> None:
    _assert_round_trips(
        'forbid label(tenant=acme) flow_to tool(*) where tool.tenant != "acme".\n'
    )


def test_forbid_with_where_in_list() -> None:
    _assert_round_trips(
        'forbid label(secret) flow_to tool(*) where tool.zone in ["prod", "stg"].\n'
    )


def test_forbid_with_where_numeric() -> None:
    _assert_round_trips(
        'forbid label(pii) flow_to tool(*) where tool.priority >= 5.\n'
    )


def test_allow_with_propagate_to_output() -> None:
    _assert_round_trips(
        'allow label(pii) flow_to tool(send_email) if propagate(label=pii) to_output.\n'
    )


def test_allow_with_propagate_no_output() -> None:
    _assert_round_trips(
        'allow label(pii) flow_to tool(send_email) if propagate(label=pii).\n'
    )


def test_redact_rule() -> None:
    _assert_round_trips('redact label(secret) flow_to llm_call(*).\n')


def test_require_provenance_coverage() -> None:
    _assert_round_trips('require provenance_coverage(0.8) at sink(audit_export).\n')


def test_require_attestation_signed_true() -> None:
    _assert_round_trips('require attestation(signed=true) at sink(compliance_submit).\n')


def test_require_attestation_signed_false() -> None:
    _assert_round_trips('require attestation(signed=false) at sink(audit_export).\n')


def test_require_temporal_unconditional() -> None:
    _assert_round_trips('require dlp_scan before tool(send_email).\n')


def test_require_temporal_when_preceded() -> None:
    _assert_round_trips(
        'require sink(authority_check) before tool(db_admin) '
        'when sink(login) preceded.\n'
    )


def test_config_numeric() -> None:
    _assert_round_trips('config embedding_theta = 0.78.\n')


def test_config_string() -> None:
    _assert_round_trips('config propagation_mode = "marker_then_embedding".\n')


def test_config_for_task() -> None:
    _assert_round_trips(
        'config embedding_theta = 0.85 for task("summarise").\n'
    )


def test_label_star() -> None:
    _assert_round_trips('forbid label(*) flow_to tool(public_*).\n')


def test_and_of_atoms() -> None:
    _assert_round_trips(
        'forbid label(pii) and label(tenant=acme) flow_to tool(send_email).\n'
    )


def test_or_of_atoms() -> None:
    _assert_round_trips(
        'forbid label(pii) or label(phi) flow_to tool(send_email).\n'
    )


def test_not_atom() -> None:
    _assert_round_trips(
        'forbid not label(internal) flow_to tool(public_*).\n'
    )


def test_and_of_or_requires_parens() -> None:
    """``(A or B) and C`` must keep parens after a round-trip; without
    them the printed form would re-parse as ``A or (B and C)``."""
    src = (
        '(label(pii) or label(phi)) and label(tenant=acme)'
    )
    _assert_round_trips(f'forbid {src} flow_to tool(send_email).\n')


def test_nested_and_or_and() -> None:
    _assert_round_trips(
        'forbid (label(pii) or label(phi)) and (label(tenant=acme) or label(tenant=globex)) '
        'flow_to tool(send_email).\n'
    )


def test_not_over_or_requires_parens() -> None:
    _assert_round_trips(
        'forbid not (label(pii) or label(phi)) flow_to tool(send_email).\n'
    )


def test_double_not() -> None:
    _assert_round_trips('forbid not not label(pii) flow_to tool(send_email).\n')


# ---------------------------------------------------------------------------
# Bundled policies
# ---------------------------------------------------------------------------

def test_bundled_policies_round_trip() -> None:
    pol_dir = pathlib.Path(__file__).resolve().parent.parent / "flowwarden" / "policies"
    files = sorted(pol_dir.rglob("*.fw"))
    assert files, "no bundled policies found"
    for fw in files:
        src = fw.read_text()
        _assert_round_trips(src)


# ---------------------------------------------------------------------------
# IR-constructed policies (the printer must also handle ASTs that did
# not originate from the parser, e.g. ones built programmatically by
# external tools).
# ---------------------------------------------------------------------------

def test_programmatic_policy_round_trips() -> None:
    pol = Policy()
    pol.rules.append(Rule(
        kind="forbid",
        label=AndExpr(
            OrExpr(AtomLabel("pii"), AtomLabel("phi")),
            NotExpr(AtomLabel("internal")),
        ),
        sink=SinkPredicate(kind="tool", pattern="send_*"),
        condition=Condition(field="tool.tenant", op="!=", value="acme"),
    ))
    text = unparse_policy(pol)
    pol2 = parse_policy(text)
    assert _strip_trivia(pol.to_dict()) == _strip_trivia(pol2.to_dict())
