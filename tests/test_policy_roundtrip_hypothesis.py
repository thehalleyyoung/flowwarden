"""Property-based round-trip tests for the policy parser & IR.

The DSL has no native pretty-printer, but it has two canonical
representations that *must* survive a round-trip:

1.  Source text ``.fw`` ->  :class:`Policy` IR  ->  ``Policy.to_dict()``
    JSON IR  ->  :meth:`Policy.from_dict` ->  IR equal to the original.
2.  IR  ->  ``to_dict``  ->  ``from_dict``  ->  IR equal to original
    for every IR sub-node (``Rule``, ``LabelExpr``, ``SinkPredicate``,
    ``Condition``, ``ConfigEntry``, ``TemporalRule``).

Both round-trips are required by the FW-IFC spec track: external
implementations consume the JSON IR, so any silent loss in
``to_dict``/``from_dict`` would be a wire-format break.
"""
from __future__ import annotations

from hypothesis import HealthCheck, given, settings, strategies as st

from flowwarden.policy import Policy, parse_policy


_NAME = st.sampled_from([
    "pii", "phi", "pci", "secret", "credential", "untrusted", "internal",
    "external", "tenant", "api_key", "private_key", "session_token", "jwt",
    "audit", "compliance", "x_custom", "foo", "bar", "baz",
])
_TENANT = st.sampled_from(["acme", "globex", "initech", "umbrella"])
_GLOB = st.one_of(
    st.sampled_from([
        "send_email", "send_*", "http_post", "shell_exec", "filesystem_write",
        "db_admin", "audit_export", "compliance_submit", "public_*", "*",
    ]),
)


_SETTINGS = settings(
    max_examples=150,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much],
)


# ---------------------------------------------------------------------------
# Generators of valid .fw rule fragments
# ---------------------------------------------------------------------------

@st.composite
def simple_label_expr(draw) -> str:
    """A label predicate the parser accepts: ``label(name)`` or
    ``label(k=v)`` joined with and/or/not."""
    name = draw(_NAME)
    kind = draw(st.sampled_from(["bare", "attr"]))
    if kind == "bare":
        atom = f"label({name})"
    else:
        v = draw(_TENANT)
        atom = f"label({name}={v})"
    op = draw(st.sampled_from(["plain", "and", "or", "not"]))
    if op == "plain":
        return atom
    other_name = draw(_NAME)
    other = f"label({other_name})"
    if op == "and":
        return f"{atom} and {other}"
    if op == "or":
        return f"{atom} or {other}"
    return f"not {atom}"


@st.composite
def sink_predicate(draw) -> str:
    family = draw(st.sampled_from(["tool", "llm_call", "sink"]))
    target = draw(_GLOB)
    return f"{family}({target})"


@st.composite
def forbid_or_allow_or_redact_rule(draw) -> str:
    verb = draw(st.sampled_from(["forbid", "allow", "redact"]))
    le = draw(simple_label_expr())
    sk = draw(sink_predicate())
    optional_where = draw(st.sampled_from([
        "",
        " where tool.tenant != \"acme\"",
        " where tool.tenant == \"acme\"",
    ]))
    return f"{verb} {le} flow_to {sk}{optional_where}."


@st.composite
def require_rule(draw) -> str:
    kind = draw(st.sampled_from([
        "require provenance_coverage(0.5) at sink(audit).",
        "require provenance_coverage(0.9) at sink(audit_export).",
        "require attestation(signed=true) at sink(compliance_submit).",
        "require attestation(signed=false) at sink(audit_export).",
    ]))
    return kind


@st.composite
def config_rule(draw) -> str:
    key = draw(st.sampled_from(["embedding_theta", "propagation_mode", "x_custom"]))
    val = draw(st.one_of(
        st.floats(min_value=0.0, max_value=1.0, allow_nan=False, allow_infinity=False)
            .map(lambda f: f"{f:.6f}"),
        st.sampled_from(["\"strict\"", "\"loose\"", "\"marker_then_embedding\""]),
        st.integers(min_value=0, max_value=100).map(str),
    ))
    return f"config {key} = {val}."


@st.composite
def policy_source(draw) -> str:
    n = draw(st.integers(min_value=1, max_value=6))
    parts: list[str] = []
    for _ in range(n):
        parts.append(draw(st.one_of(
            forbid_or_allow_or_redact_rule(),
            require_rule(),
            config_rule(),
        )))
    return "\n".join(parts) + "\n"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _normalise(d: dict) -> dict:
    """Strip metadata fields that legitimately differ across round-trips
    (source text, comments, line numbers if any)."""
    out = dict(d)
    out.pop("source", None)
    return out


# ---------------------------------------------------------------------------
# Round-trip 1: source text -> IR -> JSON IR -> IR
# ---------------------------------------------------------------------------

@_SETTINGS
@given(policy_source())
def test_source_parses_then_json_ir_round_trips(text: str) -> None:
    pol = parse_policy(text)
    d = pol.to_dict()
    pol2 = Policy.from_dict(d)
    assert _normalise(pol2.to_dict()) == _normalise(d)


# ---------------------------------------------------------------------------
# Round-trip 2: parse twice from the same source -> identical IR
# ---------------------------------------------------------------------------

@_SETTINGS
@given(policy_source())
def test_parse_is_deterministic(text: str) -> None:
    a = parse_policy(text).to_dict()
    b = parse_policy(text).to_dict()
    assert _normalise(a) == _normalise(b)


# ---------------------------------------------------------------------------
# Round-trip 3: each individual rule round-trips via Rule.to_dict /
# Rule.from_dict, preserving label-expression structure (including
# and/or/not nesting).
# ---------------------------------------------------------------------------

@_SETTINGS
@given(policy_source())
def test_each_rule_to_dict_from_dict_round_trips(text: str) -> None:
    from flowwarden.policy import Rule

    pol = parse_policy(text)
    for rule in pol.rules:
        d1 = rule.to_dict()
        rule2 = Rule.from_dict(d1)
        d2 = rule2.to_dict()
        assert d1 == d2


# ---------------------------------------------------------------------------
# Round-trip 4: a generated rule's IR has stable kind/sink fields after
# round-trip (sanity check that we are not constructing trivially-empty
# policies that pass equality vacuously).
# ---------------------------------------------------------------------------

@_SETTINGS
@given(policy_source())
def test_round_trip_preserves_rule_count_and_kinds(text: str) -> None:
    pol = parse_policy(text)
    pol2 = Policy.from_dict(pol.to_dict())
    assert len(pol.rules) == len(pol2.rules)
    assert [r.kind for r in pol.rules] == [r.kind for r in pol2.rules]
    assert len(pol.config) == len(pol2.config)
    assert len(pol.temporal_rules) == len(pol2.temporal_rules)


# ---------------------------------------------------------------------------
# Round-trip 5: bundled real-world policies (the regression fixtures)
# also survive an IR round-trip. This is a regression guard against
# subtle changes to the IR schema breaking shipped presets.
# ---------------------------------------------------------------------------

def test_bundled_policies_round_trip() -> None:
    import pathlib

    pol_dir = pathlib.Path(__file__).resolve().parent.parent / "flowwarden" / "policies"
    files = sorted(pol_dir.glob("*.fw"))
    assert files, "no bundled policies found"
    for fw in files:
        pol = parse_policy(fw.read_text())
        d = pol.to_dict()
        pol2 = Policy.from_dict(d)
        assert _normalise(pol2.to_dict()) == _normalise(d), f"{fw.name} did not round-trip"
