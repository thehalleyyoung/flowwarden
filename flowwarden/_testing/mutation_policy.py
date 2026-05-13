"""Mutation-testing harness for the policy evaluator (100_STEPS.md §41).

The goal of this module is *not* to ship a general-purpose mutation
tester (the ecosystem already has ``mutmut`` / ``cosmic-ray`` for that).
What it gives us is something stronger and faster for the specific
property called out in step 41: **mutants that flip the
deny / allow / audit (redact) precedence — or otherwise corrupt the
evaluator's branch logic — must be killed by the test suite.**

How it works
------------

Each mutation is a plain ``(needle, replacement)`` text patch against
``flowwarden/policy.py``. ``needle`` must occur *exactly once* in the
source so the patch is unambiguous. We load the patched source as a
fresh module under a unique synthetic name (``flowwarden._mutated_policy_<id>``)
via ``importlib.util.spec_from_loader``, leaving the real
``flowwarden.policy`` import in the parent process untouched.

We then run a battery of "killer fixtures" — minimal policies plus the
expected verdicts under the *unmutated* evaluator — against the freshly
loaded mutated module. A mutant is **killed** when any fixture either
raises *or* produces a verdict that disagrees with the unmutated
baseline. A mutant that survives every fixture is a real correctness
gap and the test fails loudly with the surviving mutation listed.

The mutations are intentionally focused on the parts of ``policy.py``
where a silent flip would be *security-critical*:

* ``combine_decisions`` precedence ordering and empty / unknown defaults
  (FORBID > REDACT > ALLOW; empty -> ALLOW; unknown -> fail-closed).
* The ``decision_map`` inside ``Policy.evaluate_flow`` (forbid/allow/redact
  must map to the matching ``Decision`` member).
* Each ``continue`` guard inside ``evaluate_flow`` (sink mismatch, label
  mismatch, condition mismatch, propagate-marker missing).
* The boundary comparisons in ``evaluate_requirement``
  (``coverage >= threshold`` and ``signed == expected``).

Adding a mutation here is the cheapest way to assert a new evaluator
invariant: pick a one-character flip that should change behaviour, list
a fixture that exercises it, and the harness will fail until either the
fixture exists or the source no longer contains the needle (which is
itself useful — it surfaces refactors that may have eroded the original
guard).
"""

from __future__ import annotations

import importlib.util
import sys
import textwrap
import types
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

import flowwarden.policy as _real_policy
from flowwarden.labels import Label, LabelSet


_POLICY_PATH = Path(_real_policy.__file__)


@dataclass(frozen=True)
class Mutation:
    """A single source-level mutation to apply to ``policy.py``.

    ``needle`` MUST occur exactly once in the source; this keeps the
    patch unambiguous and forces a maintainer who renames code to also
    update the harness (the mutation will fail to apply, raising
    ``MutationApplyError``, which surfaces the drift).
    """

    name: str
    needle: str
    replacement: str
    description: str = ""


class MutationApplyError(RuntimeError):
    """Raised when a mutation's needle is missing or non-unique."""


def policy_source() -> str:
    """Return the current text of ``flowwarden/policy.py``."""
    return _POLICY_PATH.read_text(encoding="utf-8")


def apply_mutation(source: str, mutation: Mutation) -> str:
    occurrences = source.count(mutation.needle)
    if occurrences == 0:
        raise MutationApplyError(
            f"mutation {mutation.name!r}: needle not found in policy.py — "
            "the source has drifted. Update or remove the mutation."
        )
    if occurrences > 1:
        raise MutationApplyError(
            f"mutation {mutation.name!r}: needle is not unique "
            f"({occurrences} occurrences). Add more context to the needle."
        )
    return source.replace(mutation.needle, mutation.replacement, 1)


_MODULE_COUNTER = 0


def _parse_in_module(mod: types.ModuleType, src: str) -> Any:
    """Parse *src* using *mod*'s ``parse_policy`` and bind the result to *mod*'s ``Policy`` class.

    When ``parse_policy`` delegates to ``policy_lark``, the returned ``Policy``
    object belongs to the real (unmutated) ``flowwarden.policy`` module.  To
    ensure mutations to ``evaluate_flow`` / ``evaluate_temporal`` are exercised,
    we transfer the rules into a fresh instance of the *mutated* module's
    ``Policy`` class.
    """
    parsed = mod.parse_policy(src)
    if type(parsed).__module__ == mod.__name__:
        return parsed
    mut_pol = mod.Policy()
    mut_pol.rules = parsed.rules
    mut_pol.config = parsed.config
    mut_pol.temporal_rules = parsed.temporal_rules
    mut_pol.source = parsed.source
    mut_pol.version = parsed.version
    mut_pol.pos = parsed.pos
    return mut_pol


def load_mutated_module(source: str) -> types.ModuleType:
    """Compile ``source`` into a fresh module without touching ``flowwarden.policy``.

    The new module is registered under a unique synthetic name so that
    repeated calls within a single test process do not collide. We also
    ensure the module's package metadata points at ``flowwarden`` so the
    relative ``from .labels import ...`` works.
    """

    global _MODULE_COUNTER
    _MODULE_COUNTER += 1
    name = f"flowwarden._mutated_policy_{_MODULE_COUNTER}"

    spec = importlib.util.spec_from_loader(name, loader=None, origin=str(_POLICY_PATH))
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    module.__package__ = "flowwarden"
    module.__file__ = str(_POLICY_PATH)
    sys.modules[name] = module
    try:
        code = compile(source, str(_POLICY_PATH), "exec")
        exec(code, module.__dict__)
    except Exception:
        sys.modules.pop(name, None)
        raise
    return module


# ---------------------------------------------------------------------------
# Killer fixtures
# ---------------------------------------------------------------------------


@dataclass
class FixtureResult:
    """The verdict a fixture produced under a particular evaluator."""

    name: str
    value: Any


@dataclass
class FixtureOutcome:
    """Per-fixture diff between baseline and mutated module."""

    name: str
    baseline: Any
    mutated: Any
    error: str | None = None

    @property
    def killed(self) -> bool:
        if self.error is not None:
            return True
        return self.baseline != self.mutated


KillerFn = Callable[[types.ModuleType], Any]


@dataclass
class Killer:
    """A small probe that asks the evaluator a yes/no-style question.

    The body should be a function that takes the (possibly mutated)
    policy module and returns *some* hashable / comparable value (a
    ``Decision``, a tuple, a list of ``Decision``s, etc). The harness
    only cares that the value is **identical** between baseline and
    mutant when the mutant has *not* affected the probe's path.
    """

    name: str
    fn: KillerFn


def _ls(*names: str) -> LabelSet:
    return LabelSet({Label(n) for n in names})


def _all_killers() -> list[Killer]:
    """Return every killer fixture, in stable order.

    Each killer pokes a specific branch of the evaluator. Together they
    must distinguish every listed mutation from the unmutated baseline.
    """

    killers: list[Killer] = []

    # ------------------------------------------------------------------
    # combine_decisions: precedence + defaults
    # ------------------------------------------------------------------

    def k_combine_forbid_beats_allow(mod: types.ModuleType) -> Any:
        D = mod.Decision
        # No real Rule needed: combine_decisions only inspects the second
        # element of each tuple. Pass ``None`` for the rule slot.
        return mod.combine_decisions([(None, D.ALLOW), (None, D.FORBID)])

    def k_combine_forbid_beats_redact(mod: types.ModuleType) -> Any:
        D = mod.Decision
        return mod.combine_decisions([(None, D.REDACT), (None, D.FORBID)])

    def k_combine_redact_beats_allow(mod: types.ModuleType) -> Any:
        D = mod.Decision
        return mod.combine_decisions([(None, D.ALLOW), (None, D.REDACT)])

    def k_combine_require_fail_beats_allow(mod: types.ModuleType) -> Any:
        D = mod.Decision
        return mod.combine_decisions([(None, D.ALLOW), (None, D.REQUIRE_FAIL)])

    def k_combine_empty_default(mod: types.ModuleType) -> Any:
        return mod.combine_decisions([])

    def k_combine_unknown_failclosed(mod: types.ModuleType) -> Any:
        # Inject a value that the precedence map does not list. The
        # documented contract is that unknown decisions get FORBID-tier
        # priority (fail-closed). A mutation that silently ALLOW-defaults
        # them (`order.get(d, 1)`) must show up here.
        D = mod.Decision
        sentinel = "__never_listed__"
        return mod.combine_decisions([(None, D.ALLOW), (None, sentinel)])

    killers += [
        Killer("combine_forbid_beats_allow", k_combine_forbid_beats_allow),
        Killer("combine_forbid_beats_redact", k_combine_forbid_beats_redact),
        Killer("combine_redact_beats_allow", k_combine_redact_beats_allow),
        Killer("combine_require_fail_beats_allow", k_combine_require_fail_beats_allow),
        Killer("combine_empty_default", k_combine_empty_default),
        Killer("combine_unknown_failclosed", k_combine_unknown_failclosed),
    ]

    # ------------------------------------------------------------------
    # evaluate_flow: decision_map + continue guards
    # ------------------------------------------------------------------

    forbid_pol_src = (
        'forbid label(pii) flow_to tool(send_email).\n'
        'redact label(pii) flow_to tool(summarise).\n'
        'allow  label(public) flow_to tool(send_email).\n'
    )

    def _build(mod: types.ModuleType, src: str = forbid_pol_src) -> Any:
        return _parse_in_module(mod, src)

    def k_eval_forbid_maps_to_forbid(mod: types.ModuleType) -> Any:
        pol = _build(mod)
        decisions = pol.evaluate_flow(_ls("pii"), kind="tool", name="send_email")
        return tuple(d for _, d in decisions)

    def k_eval_redact_maps_to_redact(mod: types.ModuleType) -> Any:
        pol = _build(mod)
        decisions = pol.evaluate_flow(_ls("pii"), kind="tool", name="summarise")
        return tuple(d for _, d in decisions)

    def k_eval_allow_maps_to_allow(mod: types.ModuleType) -> Any:
        pol = _build(mod)
        decisions = pol.evaluate_flow(_ls("public"), kind="tool", name="send_email")
        return tuple(d for _, d in decisions)

    def k_eval_sink_mismatch_filters(mod: types.ModuleType) -> Any:
        # ``send_email`` rule must NOT fire for ``other_sink``. If the
        # ``if not rule.sink.matches(...): continue`` guard is inverted,
        # this fixture starts emitting a FORBID where baseline emits
        # nothing.
        pol = _build(mod)
        return tuple(d for _, d in pol.evaluate_flow(
            _ls("pii"), kind="tool", name="other_sink"
        ))

    def k_eval_label_mismatch_filters(mod: types.ModuleType) -> Any:
        # ``label(pii)`` must NOT match a flow whose only label is
        # ``public``. Inverting the label-match guard would emit FORBID.
        pol = _build(mod)
        return tuple(d for _, d in pol.evaluate_flow(
            _ls("public"), kind="tool", name="send_email"
        ))

    cond_pol_src = (
        'forbid label(pii) flow_to tool(send_email)\n'
        '  where ctx.coverage < 0.8.\n'
    )

    def k_eval_condition_filters(mod: types.ModuleType) -> Any:
        # Condition is `coverage < 0.8`; with coverage=0.9 the rule must
        # NOT fire. Inverting `if not rule.condition.evaluate(ctx): continue`
        # would let it through.
        pol = _parse_in_module(mod, cond_pol_src)
        return tuple(d for _, d in pol.evaluate_flow(
            _ls("pii"), kind="tool", name="send_email", ctx={"coverage": 0.9}
        ))

    def k_eval_condition_fires(mod: types.ModuleType) -> Any:
        # Same policy, coverage=0.5 — rule MUST fire (FORBID).
        pol = _parse_in_module(mod, cond_pol_src)
        return tuple(d for _, d in pol.evaluate_flow(
            _ls("pii"), kind="tool", name="send_email", ctx={"coverage": 0.5}
        ))

    propagate_pol_src = (
        'allow label(pii) flow_to tool(summariser)\n'
        '  if propagate(label=pii) to_output.\n'
        'forbid label(pii) flow_to tool(summariser).\n'
    )

    def k_eval_propagate_missing_drops_allow(mod: types.ModuleType) -> Any:
        # Without the marker preserved, the allow-with-propagate must
        # drop and only the FORBID survives. A mutation that flips
        # ``not in preserved`` -> ``in preserved`` would let the allow
        # through alongside the forbid.
        pol = _parse_in_module(mod, propagate_pol_src)
        return tuple(sorted(
            (d.value for _, d in pol.evaluate_flow(
                _ls("pii"), kind="tool", name="summariser",
                markers_preserved=(),
            ))
        ))

    def k_eval_propagate_present_keeps_allow(mod: types.ModuleType) -> Any:
        pol = _parse_in_module(mod, propagate_pol_src)
        return tuple(sorted(
            (d.value for _, d in pol.evaluate_flow(
                _ls("pii"), kind="tool", name="summariser",
                markers_preserved=("pii",),
            ))
        ))

    killers += [
        Killer("eval_forbid_maps_to_forbid", k_eval_forbid_maps_to_forbid),
        Killer("eval_redact_maps_to_redact", k_eval_redact_maps_to_redact),
        Killer("eval_allow_maps_to_allow", k_eval_allow_maps_to_allow),
        Killer("eval_sink_mismatch_filters", k_eval_sink_mismatch_filters),
        Killer("eval_label_mismatch_filters", k_eval_label_mismatch_filters),
        Killer("eval_condition_filters", k_eval_condition_filters),
        Killer("eval_condition_fires", k_eval_condition_fires),
        Killer("eval_propagate_missing_drops_allow",
               k_eval_propagate_missing_drops_allow),
        Killer("eval_propagate_present_keeps_allow",
               k_eval_propagate_present_keeps_allow),
    ]

    # ------------------------------------------------------------------
    # evaluate_requirement: boundary comparisons
    # ------------------------------------------------------------------

    require_pol_src = (
        'require provenance_coverage(0.8) at tool(send_email).\n'
        'require attestation(signed=true) at tool(send_email).\n'
    )

    def _require_rules(mod: types.ModuleType) -> tuple[Any, Any]:
        pol = _parse_in_module(mod, require_pol_src)
        cov = next(r for r in pol.rules if r.requirement == "provenance_coverage")
        sig = next(r for r in pol.rules if r.requirement == "attestation_signed")
        return cov, sig

    def k_req_coverage_above(mod: types.ModuleType) -> Any:
        cov, _ = _require_rules(mod)
        return mod.Policy().evaluate_requirement(cov, coverage=0.99).value

    def k_req_coverage_at_threshold(mod: types.ModuleType) -> Any:
        # Boundary case: coverage == threshold must pass with `>=`.
        # A `>` mutation flips this to REQUIRE_FAIL.
        cov, _ = _require_rules(mod)
        return mod.Policy().evaluate_requirement(cov, coverage=0.8).value

    def k_req_coverage_below(mod: types.ModuleType) -> Any:
        cov, _ = _require_rules(mod)
        return mod.Policy().evaluate_requirement(cov, coverage=0.5).value

    def k_req_signed_match(mod: types.ModuleType) -> Any:
        _, sig = _require_rules(mod)
        return mod.Policy().evaluate_requirement(sig, signed=True).value

    def k_req_signed_mismatch(mod: types.ModuleType) -> Any:
        _, sig = _require_rules(mod)
        return mod.Policy().evaluate_requirement(sig, signed=False).value

    killers += [
        Killer("req_coverage_above", k_req_coverage_above),
        Killer("req_coverage_at_threshold", k_req_coverage_at_threshold),
        Killer("req_coverage_below", k_req_coverage_below),
        Killer("req_signed_match", k_req_signed_match),
        Killer("req_signed_mismatch", k_req_signed_mismatch),
    ]

    # ------------------------------------------------------------------
    # evaluate_temporal: sink-match guard
    # ------------------------------------------------------------------

    temporal_pol_src = (
        "require authority_check before tool(send_email).\n"
    )

    def k_temporal_sink_mismatch_filters(mod: types.ModuleType) -> Any:
        # The temporal rule targets ``tool(send_email)`` — querying a
        # different sink must produce zero verdicts. Inverting the
        # ``if not rule.sink.matches(...): continue`` guard inside
        # evaluate_temporal would emit a REQUIRE_FAIL here.
        pol = _parse_in_module(mod, temporal_pol_src)
        return tuple(d.value for _, d in pol.evaluate_temporal(
            kind="tool", name="other_sink", event_log=[],
        ))

    def k_temporal_sink_match_fires(mod: types.ModuleType) -> Any:
        # Same policy with the matching sink and an empty event log:
        # ``authority_check`` was never observed so the temporal rule
        # MUST emit REQUIRE_FAIL.
        pol = _parse_in_module(mod, temporal_pol_src)
        return tuple(d.value for _, d in pol.evaluate_temporal(
            kind="tool", name="send_email", event_log=[],
        ))

    killers += [
        Killer("temporal_sink_mismatch_filters", k_temporal_sink_mismatch_filters),
        Killer("temporal_sink_match_fires", k_temporal_sink_match_fires),
    ]

    return killers


def killer_fixtures() -> list[Killer]:
    """Return the standard killer set."""
    return _all_killers()


# ---------------------------------------------------------------------------
# Mutation catalogue
# ---------------------------------------------------------------------------


def policy_mutations() -> list[Mutation]:
    """Curated mutations against the policy evaluator.

    Each entry includes prose justifying *why* this mutation matters
    for IFC correctness — keep the ``description`` field populated so a
    reviewer can tell at a glance what invariant a surviving mutant
    would violate.
    """

    return [
        # ----- combine_decisions precedence flips -----
        Mutation(
            name="combine_swap_forbid_allow_priority",
            needle="Decision.FORBID: 3,\n        Decision.REQUIRE_FAIL: 3,\n"
                   "        Decision.REDACT: 2,\n        Decision.ALLOW: 1,\n"
                   "        Decision.REQUIRE_OK: 1,",
            replacement="Decision.FORBID: 1,\n        Decision.REQUIRE_FAIL: 1,\n"
                        "        Decision.REDACT: 2,\n        Decision.ALLOW: 3,\n"
                        "        Decision.REQUIRE_OK: 3,",
            description="Inverts deny vs allow precedence: any FORBID mixed with"
                        " an ALLOW must still resolve to FORBID.",
        ),
        Mutation(
            name="combine_redact_demoted_below_allow",
            needle="Decision.REDACT: 2,\n        Decision.ALLOW: 1,",
            replacement="Decision.REDACT: 0,\n        Decision.ALLOW: 1,",
            description="Demotes REDACT below ALLOW; redaction must always"
                        " supersede a permissive verdict.",
        ),
        Mutation(
            name="combine_empty_defaults_to_forbid",
            needle="if not decisions:\n        return Decision.ALLOW",
            replacement="if not decisions:\n        return Decision.FORBID",
            description="Empty decision lists default to ALLOW (permit-by-default"
                        " runtime behaviour). Flipping this would silently break"
                        " every flow.",
        ),
        Mutation(
            name="combine_unknown_defaults_to_allow",
            needle="key=lambda d: order.get(d, 3)",
            replacement="key=lambda d: order.get(d, 1)",
            description="Unknown Decision values must be treated as fail-closed"
                        " (FORBID-tier). A future enum addition that demotes to"
                        " ALLOW-tier silently downgrades security.",
        ),
        # ----- evaluate_flow decision_map flips -----
        Mutation(
            name="eval_decision_map_swap_forbid_allow",
            needle='"forbid": Decision.FORBID,\n                "allow": Decision.ALLOW,',
            replacement='"forbid": Decision.ALLOW,\n                "allow": Decision.FORBID,',
            description="Swap FORBID/ALLOW in the rule-kind dispatch — a literal"
                        " inversion of every flow rule's effect.",
        ),
        Mutation(
            name="eval_decision_map_swap_forbid_redact",
            needle='"forbid": Decision.FORBID,',
            replacement='"forbid": Decision.REDACT,',
            description="A `forbid` rule must produce FORBID, not REDACT — a"
                        " mutation here downgrades a hard deny into a soft redact.",
        ),
        Mutation(
            name="eval_decision_map_redact_to_allow",
            needle='"redact": Decision.REDACT,',
            replacement='"redact": Decision.ALLOW,',
            description="Maps `redact` to ALLOW — silently drops redaction.",
        ),
        # ----- evaluate_flow continue-guard inversions -----
        Mutation(
            name="eval_flow_invert_sink_match_guard",
            needle=(
                "            assert rule.label is not None\n"
                "            if not rule.sink.matches(kind=kind, name=name):\n"
                "                continue\n"
                "            if not rule.label.matches(labels):"
            ),
            replacement=(
                "            assert rule.label is not None\n"
                "            if rule.sink.matches(kind=kind, name=name):\n"
                "                continue\n"
                "            if not rule.label.matches(labels):"
            ),
            description="Inverts the sink-match guard inside evaluate_flow —"
                        " flow rules would fire on every sink EXCEPT the one"
                        " they target.",
        ),
        Mutation(
            name="eval_temporal_invert_sink_match_guard",
            needle=(
                "        for rule in self.temporal_rules:\n"
                "            if not rule.sink.matches(kind=kind, name=name):"
            ),
            replacement=(
                "        for rule in self.temporal_rules:\n"
                "            if rule.sink.matches(kind=kind, name=name):"
            ),
            description="Inverts the sink-match guard inside"
                        " evaluate_temporal — temporal rules would fire on"
                        " every sink EXCEPT the targeted one.",
        ),
        Mutation(
            name="eval_invert_label_match_guard",
            needle="if not rule.label.matches(labels):",
            replacement="if rule.label.matches(labels):",
            description="Inverts the label-match guard — rules would fire on"
                        " flows that don't carry the targeted label.",
        ),
        Mutation(
            name="eval_invert_condition_guard",
            needle="if rule.condition is not None and not rule.condition.evaluate(ctx, labels):",
            replacement="if rule.condition is not None and rule.condition.evaluate(ctx, labels):",
            description="Inverts the `where` clause — rules fire only when their"
                        " condition is FALSE.",
        ),
        Mutation(
            name="eval_invert_propagate_guard",
            needle="                evidence = rule.propagate.label_name in preserved\n"
                   "                if not evidence and provenance is not None:",
            replacement="                evidence = rule.propagate.label_name not in preserved\n"
                        "                if not evidence and provenance is not None:",
            description="Inverts the propagate-marker guard — an allow-rule"
                        " gated on a surviving marker would fire only when the"
                        " marker was lost (the security-critical case).",
        ),
        # ----- evaluate_requirement boundary flips -----
        Mutation(
            name="req_coverage_strict_inequality",
            needle="return Decision.REQUIRE_OK if coverage >= float(rule.requirement_arg or 0) else Decision.REQUIRE_FAIL",
            replacement="return Decision.REQUIRE_OK if coverage > float(rule.requirement_arg or 0) else Decision.REQUIRE_FAIL",
            description="Off-by-epsilon: coverage exactly meeting the threshold"
                        " must satisfy the requirement.",
        ),
        Mutation(
            name="req_coverage_swap_ok_fail",
            needle="return Decision.REQUIRE_OK if coverage >= float(rule.requirement_arg or 0) else Decision.REQUIRE_FAIL",
            replacement="return Decision.REQUIRE_FAIL if coverage >= float(rule.requirement_arg or 0) else Decision.REQUIRE_OK",
            description="Inverts the coverage requirement verdict.",
        ),
        Mutation(
            name="req_signed_swap_ok_fail",
            needle="return Decision.REQUIRE_OK if signed == bool(rule.requirement_arg) else Decision.REQUIRE_FAIL",
            replacement="return Decision.REQUIRE_FAIL if signed == bool(rule.requirement_arg) else Decision.REQUIRE_OK",
            description="Inverts the attestation-signed requirement verdict.",
        ),
    ]


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------


@dataclass
class MutationReport:
    mutation: Mutation
    killed: bool
    surviving_outcomes: list[FixtureOutcome] = field(default_factory=list)
    killing_outcomes: list[FixtureOutcome] = field(default_factory=list)
    apply_error: str | None = None

    def render(self) -> str:
        if self.apply_error is not None:
            return f"[apply-error] {self.mutation.name}: {self.apply_error}"
        if self.killed:
            killing = ", ".join(o.name for o in self.killing_outcomes)
            return f"[killed]    {self.mutation.name}  by: {killing}"
        return (
            f"[SURVIVED]  {self.mutation.name} — every fixture agreed with"
            f" baseline. Description: {self.mutation.description}"
        )


def run_mutation_round(
    mutations: Iterable[Mutation] | None = None,
    killers: Iterable[Killer] | None = None,
) -> list[MutationReport]:
    """Apply each mutation, run every killer, return a per-mutation report."""

    mutations = list(mutations) if mutations is not None else policy_mutations()
    killers = list(killers) if killers is not None else killer_fixtures()
    base_source = policy_source()

    # Compute baseline once against the *real* module — this avoids a
    # tautology where a buggy fixture would compare a mutant against
    # itself.
    baseline: dict[str, FixtureResult] = {}
    for k in killers:
        try:
            baseline[k.name] = FixtureResult(k.name, k.fn(_real_policy))
        except Exception as exc:  # pragma: no cover — fixture bug
            raise RuntimeError(
                f"Killer fixture {k.name!r} failed against the unmutated module: {exc!r}"
            ) from exc

    reports: list[MutationReport] = []
    for mutation in mutations:
        try:
            patched = apply_mutation(base_source, mutation)
        except MutationApplyError as exc:
            reports.append(MutationReport(mutation, killed=False, apply_error=str(exc)))
            continue

        try:
            mutated_mod = load_mutated_module(patched)
        except Exception as exc:
            # A SyntaxError or import-time crash is itself a kill: the
            # mutation is detected (the module won't even load).
            reports.append(MutationReport(
                mutation,
                killed=True,
                killing_outcomes=[FixtureOutcome(
                    name="<module-import>",
                    baseline="<imports>",
                    mutated="<crashed>",
                    error=repr(exc),
                )],
            ))
            continue

        outcomes: list[FixtureOutcome] = []
        for k in killers:
            base_value = baseline[k.name].value
            try:
                mutated_value = k.fn(mutated_mod)
            except Exception as exc:
                outcomes.append(FixtureOutcome(
                    name=k.name,
                    baseline=base_value,
                    mutated=None,
                    error=repr(exc),
                ))
                continue
            outcomes.append(FixtureOutcome(
                name=k.name,
                baseline=base_value,
                mutated=mutated_value,
            ))

        killed = [o for o in outcomes if o.killed]
        surviving = [o for o in outcomes if not o.killed]
        reports.append(MutationReport(
            mutation,
            killed=bool(killed),
            killing_outcomes=killed,
            surviving_outcomes=surviving,
        ))

    return reports


def render_report(reports: list[MutationReport]) -> str:
    lines = [r.render() for r in reports]
    survivors = [r for r in reports if not r.killed and r.apply_error is None]
    apply_errors = [r for r in reports if r.apply_error is not None]
    summary = (
        f"\nmutation summary: total={len(reports)} "
        f"killed={sum(1 for r in reports if r.killed)} "
        f"survived={len(survivors)} apply_errors={len(apply_errors)}"
    )
    return "\n".join(lines) + summary
