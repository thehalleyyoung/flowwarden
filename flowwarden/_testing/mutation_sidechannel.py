"""Mutation-testing harness for marker verification (100_STEPS.md §42).

Companion to ``flowwarden/_testing/mutation_policy.py`` — same shape,
different target. Step 42 calls out three security-critical classes of
silent regression in ``flowwarden/sidechannel.py`` that the test suite
must detect:

1. **Removing ``hmac.compare_digest``** — replacing the constant-time
   verification with a literal pass-through (``return True``) or a
   short-circuit that ignores tampering.
2. **Accepting bad MACs** — flipping the verdict, accepting unsigned
   spans as if they were signed, or omitting the ``id`` / ``labels`` /
   ``body`` from the signed message so a swap-attack succeeds.
3. **Ignoring nesting** — the stack-based ``_build_spans`` walker must
   reflect physical nesting in the returned ``MarkerSpan.inner`` lists
   *and* must drop unbalanced close events without popping into garbage.

How it works
------------

Each mutation is a one-shot ``(needle, replacement)`` source patch
against ``flowwarden/sidechannel.py``. The patched source is compiled
into a fresh module (``flowwarden._mutated_sidechannel_<n>``) without
disturbing the real ``flowwarden.sidechannel`` import in the parent
process. We then run a battery of "killer fixtures" against both the
unmutated and mutated modules; a mutation is **killed** when at least
one fixture produces a different value (or raises) under the mutant.

A surviving mutant means the suite has a real coverage gap — either
add a fixture that distinguishes it, or remove the mutation if the
source has changed in a way that makes the mutation a no-op (in which
case the harness will already be loudly complaining that the needle
drifted).

Mutations targeting purely *non-functional* properties of
``hmac.compare_digest`` (e.g. constant-time-vs-``==`` timing, which is
behaviourally indistinguishable in a single-process unit test) are
deliberately *not* listed here — they are covered separately by the
constant-time review in step 56 / ``test_sidechannel_constant_time``.
This harness focuses on the verdicts that flip *visibly* under attack.
"""

from __future__ import annotations

import importlib.util
import sys
import types
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

import flowwarden.sidechannel as _real_sc
from flowwarden.labels import Label, LabelSet


_SIDECHANNEL_PATH = Path(_real_sc.__file__)


# Reuse the same dataclass + error shapes as the policy harness so a
# downstream tool (CI summariser, IDE plugin) can render both reports
# the same way without learning two schemas.
from flowwarden._testing.mutation_policy import (  # noqa: E402
    Mutation,
    MutationApplyError,
    MutationReport,
    Killer,
    FixtureResult,
    FixtureOutcome,
    apply_mutation,
)


_MODULE_COUNTER = 0


def sidechannel_source() -> str:
    """Return the current text of ``flowwarden/sidechannel.py``."""
    return _SIDECHANNEL_PATH.read_text(encoding="utf-8")


def load_mutated_module(source: str) -> types.ModuleType:
    """Compile ``source`` as a fresh sibling of ``flowwarden.sidechannel``.

    Registered under a synthetic name so repeated calls within one
    process do not collide; ``__package__`` is set to ``flowwarden`` so
    the module's ``from .labels import ...`` resolves correctly.
    """

    global _MODULE_COUNTER
    _MODULE_COUNTER += 1
    name = f"flowwarden._mutated_sidechannel_{_MODULE_COUNTER}"

    spec = importlib.util.spec_from_loader(
        name, loader=None, origin=str(_SIDECHANNEL_PATH)
    )
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    module.__package__ = "flowwarden"
    module.__file__ = str(_SIDECHANNEL_PATH)
    sys.modules[name] = module
    try:
        code = compile(source, str(_SIDECHANNEL_PATH), "exec")
        exec(code, module.__dict__)
    except Exception:
        sys.modules.pop(name, None)
        raise
    return module


# ---------------------------------------------------------------------------
# Killer fixtures
# ---------------------------------------------------------------------------


def _ls(*names: str) -> LabelSet:
    return LabelSet({Label(n) for n in names})


# A fixed secret keeps the harness deterministic — every killer must
# produce the same baseline value across runs so a flake can never be
# misread as a survived mutant.
_FIXED_SECRET = b"\x00" * 16


def _make_sc(mod: types.ModuleType) -> Any:
    return mod.Sidechannel(secret=_FIXED_SECRET)


def _signed_span(mod: types.ModuleType, sid: str, labels: LabelSet, body: str) -> Any:
    """Build a ``MarkerSpan`` whose ``mac`` was computed by the *unmutated*
    sign path. The mutated module sees this as an external token to
    verify, so a mutation that changes ``sign``'s message construction
    is detectable by the verdict diff against baseline.
    """
    real_sc = _make_sc(_real_sc)
    mac = real_sc.sign(sid, labels, body)
    return mod.MarkerSpan(
        id=sid,
        labels=labels,
        body=body,
        start=0,
        end=len(body),
        mac=mac,
    )


def _all_killers() -> list[Killer]:
    killers: list[Killer] = []

    # ------------------------------------------------------------------
    # Sidechannel.verify — the central trust gate
    # ------------------------------------------------------------------

    def k_verify_valid_signature_accepts(mod: types.ModuleType) -> Any:
        sc = _make_sc(mod)
        labels = _ls("pii")
        span = _signed_span(mod, "1", labels, "alice@example.com")
        return sc.verify(span)  # baseline: True

    def k_verify_unsigned_span_rejected(mod: types.ModuleType) -> Any:
        sc = _make_sc(mod)
        span = mod.MarkerSpan(
            id="1",
            labels=_ls("pii"),
            body="alice@example.com",
            start=0,
            end=17,
            mac=None,
        )
        return sc.verify(span)  # baseline: False

    def k_verify_tampered_body_rejected(mod: types.ModuleType) -> Any:
        sc = _make_sc(mod)
        span = _signed_span(mod, "1", _ls("pii"), "alice@example.com")
        span.body = "bob@example.com"  # body tampered post-sign
        return sc.verify(span)  # baseline: False; mutated `verify always True`: True

    def k_verify_tampered_label_rejected(mod: types.ModuleType) -> Any:
        sc = _make_sc(mod)
        span = _signed_span(mod, "1", _ls("pii"), "x")
        span.labels = _ls("public")  # label downgrade
        return sc.verify(span)  # baseline: False

    def k_verify_swapped_mac_rejected(mod: types.ModuleType) -> Any:
        sc = _make_sc(mod)
        # MAC computed for span A is presented on span B (different id +
        # different body). Under any sane sign() this fails. Under a
        # ``sign omits id`` mutation the MAC for two ids over the same
        # (labels, body) collide and verify accepts — see swap-id below.
        span_a = _signed_span(mod, "1", _ls("pii"), "alice@example.com")
        span_b = mod.MarkerSpan(
            id="2",
            labels=_ls("public"),
            body="bob@example.com",
            start=0,
            end=15,
            mac=span_a.mac,
        )
        return sc.verify(span_b)  # baseline: False

    def k_verify_swap_id_collision(mod: types.ModuleType) -> Any:
        # Cross-id attack: same labels + body, different id. A correct
        # sign() makes the MACs disjoint; a mutation that drops id from
        # the message lets the MAC for id=1 verify on a span carrying
        # id=2.
        sc = _make_sc(mod)
        labels = _ls("pii")
        body = "secret-token"
        span_a = _signed_span(mod, "1", labels, body)
        span_b = mod.MarkerSpan(
            id="2",
            labels=labels,
            body=body,
            start=0,
            end=len(body),
            mac=span_a.mac,
        )
        return sc.verify(span_b)  # baseline: False

    def k_verify_swap_labels_collision(mod: types.ModuleType) -> Any:
        # Same id + body, different labels. A `sign omits labels`
        # mutation makes the MACs collide so a label-downgrade attack
        # passes verify.
        sc = _make_sc(mod)
        body = "x"
        span_a = _signed_span(mod, "1", _ls("pii", "secret"), body)
        span_b = mod.MarkerSpan(
            id="1",
            labels=_ls("public"),
            body=body,
            start=0,
            end=len(body),
            mac=span_a.mac,
        )
        return sc.verify(span_b)  # baseline: False

    def k_verify_swap_body_collision(mod: types.ModuleType) -> Any:
        # Same id + labels, different body. A `sign omits body` mutation
        # lets a content-swap attack pass verify.
        sc = _make_sc(mod)
        labels = _ls("pii")
        span_a = _signed_span(mod, "1", labels, "alice@example.com")
        span_b = mod.MarkerSpan(
            id="1",
            labels=labels,
            body="bob@example.com",
            start=0,
            end=15,
            mac=span_a.mac,
        )
        return sc.verify(span_b)  # baseline: False

    killers += [
        Killer("verify_valid_signature_accepts", k_verify_valid_signature_accepts),
        Killer("verify_unsigned_span_rejected", k_verify_unsigned_span_rejected),
        Killer("verify_tampered_body_rejected", k_verify_tampered_body_rejected),
        Killer("verify_tampered_label_rejected", k_verify_tampered_label_rejected),
        Killer("verify_swapped_mac_rejected", k_verify_swapped_mac_rejected),
        Killer("verify_swap_id_collision", k_verify_swap_id_collision),
        Killer("verify_swap_labels_collision", k_verify_swap_labels_collision),
        Killer("verify_swap_body_collision", k_verify_swap_body_collision),
    ]

    # ------------------------------------------------------------------
    # parse_markers_with_rejections — require_signed gating
    # ------------------------------------------------------------------

    def _signed_payload() -> tuple[str, Any]:
        # Returns a payload + the *real* sidechannel that signed it. The
        # mutated module operates on that payload but with its own
        # (possibly mutated) verify path.
        sc = _make_sc(_real_sc)
        payload, _ = _real_sc.embed_markers(
            "alice's email is alice@example.com.",
            [("alice@example.com", _ls("pii"))],
            sidechannel=sc,
            signed=True,
        )
        return payload, sc

    def k_parse_signed_accepts_valid(mod: types.ModuleType) -> Any:
        payload, sc = _signed_payload()
        # Re-key the sidechannel into the mutated module's class so the
        # verify path under test is the mutated one.
        mut_sc = mod.Sidechannel(secret=sc.secret)
        for sid, span in sc.spans.items():
            mut_sc.spans[sid] = mod.MarkerSpan(
                id=span.id,
                labels=span.labels,
                body=span.body,
                start=span.start,
                end=span.end,
                mac=span.mac,
            )
        accepted, rejected = mod.parse_markers_with_rejections(
            payload, mut_sc, require_signed=True
        )
        return (len(accepted), len(rejected))  # baseline: (1, 0)

    def k_parse_signed_rejects_tampered(mod: types.ModuleType) -> Any:
        payload, sc = _signed_payload()
        # Tamper with the visible body so the recomputed MAC mismatches.
        tampered = payload.replace("alice@example.com", "bob@evil.com")
        mut_sc = mod.Sidechannel(secret=sc.secret)
        for sid, span in sc.spans.items():
            mut_sc.spans[sid] = mod.MarkerSpan(
                id=span.id,
                labels=span.labels,
                body=span.body,
                start=span.start,
                end=span.end,
                mac=span.mac,
            )
        accepted, rejected = mod.parse_markers_with_rejections(
            tampered, mut_sc, require_signed=True
        )
        return (len(accepted), len(rejected))  # baseline: (0, 1)

    def k_parse_signed_rejects_unsigned(mod: types.ModuleType) -> Any:
        # Build an unsigned payload but ask for require_signed=True;
        # baseline must reject every span. A mutation that flips the
        # accepted/rejected lists or accepts mac=None as if signed is
        # caught here.
        sc_unsigned = _make_sc(_real_sc)
        payload, _ = _real_sc.embed_markers(
            "x has email a@b.c",
            [("a@b.c", _ls("pii"))],
            sidechannel=sc_unsigned,
            signed=False,
        )
        mut_sc = mod.Sidechannel(secret=sc_unsigned.secret)
        for sid, span in sc_unsigned.spans.items():
            mut_sc.spans[sid] = mod.MarkerSpan(
                id=span.id,
                labels=span.labels,
                body=span.body,
                start=span.start,
                end=span.end,
                mac=None,
            )
        accepted, rejected = mod.parse_markers_with_rejections(
            payload, mut_sc, require_signed=True
        )
        return (len(accepted), len(rejected))  # baseline: (0, 1)

    killers += [
        Killer("parse_signed_accepts_valid", k_parse_signed_accepts_valid),
        Killer("parse_signed_rejects_tampered", k_parse_signed_rejects_tampered),
        Killer("parse_signed_rejects_unsigned", k_parse_signed_rejects_unsigned),
    ]

    # ------------------------------------------------------------------
    # _build_spans — nesting must be reflected in MarkerSpan.inner and
    # the close-when-stack-empty guard must drop garbage cleanly.
    # ------------------------------------------------------------------

    nested_payload = (
        '<fw:span id="1" labels="external">outer '
        '<fw:span id="2" labels="pii">alice@example.com</fw:span>'
        ' tail</fw:span>'
    )

    def k_nesting_top_level_count(mod: types.ModuleType) -> Any:
        sc = _make_sc(mod)
        top = mod.parse_markers_tree(nested_payload, sc)
        return len(top)  # baseline: 1

    def k_nesting_inner_count(mod: types.ModuleType) -> Any:
        # The crux of "ignoring nesting": baseline reports inner=[child],
        # a mutation that drops `inner.append` reports inner=[].
        sc = _make_sc(mod)
        top = mod.parse_markers_tree(nested_payload, sc)
        if not top:
            return ("no-top",)
        return tuple(child.id for child in top[0].inner)  # baseline: ("2",)

    def k_nesting_inner_label(mod: types.ModuleType) -> Any:
        sc = _make_sc(mod)
        top = mod.parse_markers_tree(nested_payload, sc)
        if not top or not top[0].inner:
            return ("no-inner",)
        return tuple(sorted(lbl.name for lbl in top[0].inner[0].labels))
        # baseline: ("pii",)

    unbalanced_payload = (
        '</fw:span>'  # stray close before any open — must be dropped
        '<fw:span id="1" labels="pii">x</fw:span>'
    )

    def k_unbalanced_close_dropped(mod: types.ModuleType) -> Any:
        # Guards the ``if not stack: continue`` branch. Inverting it to
        # ``if stack: continue`` either pops an empty stack (IndexError —
        # killed by exception) or skips the legit close (kills via
        # span count). Either way the killer fires.
        sc = _make_sc(mod)
        top = mod.parse_markers_tree(unbalanced_payload, sc)
        return tuple((s.id, s.body) for s in top)  # baseline: (("1", "x"),)

    def k_label_at_uses_innermost(mod: types.ModuleType) -> Any:
        # ``label_at`` joins labels of every enclosing span, which only
        # works if nesting is recorded. A mutation that loses inner
        # spans silently degrades the reported labelset.
        sc = _make_sc(mod)
        # Offset 0 of the inner body — pick a position that is inside
        # both the outer external and inner pii spans.
        inner_body_pos = nested_payload.index("alice")
        labels = mod.label_at(nested_payload, inner_body_pos, sc)
        return tuple(sorted(lbl.name for lbl in labels))
        # baseline: ("external", "pii")

    killers += [
        Killer("nesting_top_level_count", k_nesting_top_level_count),
        Killer("nesting_inner_count", k_nesting_inner_count),
        Killer("nesting_inner_label", k_nesting_inner_label),
        Killer("unbalanced_close_dropped", k_unbalanced_close_dropped),
        Killer("label_at_uses_innermost", k_label_at_uses_innermost),
    ]

    return killers


def killer_fixtures() -> list[Killer]:
    return _all_killers()


# ---------------------------------------------------------------------------
# Mutation catalogue
# ---------------------------------------------------------------------------


# Multi-line needles used for uniqueness — keep these in lockstep with
# the source. If a mutation fails to apply, the harness reports the
# drift loudly so the maintainer can either re-target or retire it.

_VERIFY_BODY = (
    "    def verify(self, span: MarkerSpan) -> bool:\n"
    "        if span.mac is None:\n"
    "            return False\n"
    "        expected = self.sign(span.id, span.labels, span.body)\n"
    "        ok = hmac.compare_digest(span.mac, expected)\n"
    "        _l1_emit(\n"
    "            self,\n"
    '            {"event": "hmac_verify_ok" if ok else "hmac_verify_fail",\n'
    '             "span_id": span.id},\n'
    "        )\n"
    "        return ok\n"
)

_SIGN_RETURN = (
    '        return hmac.new(self.secret, msg, hashlib.sha256).hexdigest()[:16]\n'
)

_SIGN_MSG_BLOCK = (
    "    def sign(self, sid: str, labels: LabelSet, body: str) -> str:\n"
    "        msg = (\n"
    '            f"{sid}|"\n'
    '            + ",".join(sorted(lbl.name for lbl in labels))\n'
    '            + f"|{body}"\n'
    "        ).encode(\"utf-8\")\n"
)

_BUILD_CLOSE_GUARD = (
    "        else:  # close\n"
    "            if not stack:\n"
    "                continue\n"
    "            open_ev, span = stack.pop()\n"
)

_BUILD_INNER_APPEND = (
    "            if stack:\n"
    "                stack[-1][1].inner.append(span)\n"
    "            else:\n"
    "                top.append(span)\n"
)


def sidechannel_mutations() -> list[Mutation]:
    """Curated mutations against ``flowwarden/sidechannel.py``."""

    return [
        # ---------------- verify: drop the constant-time check ----------
        Mutation(
            name="verify_strip_compare_digest_returns_true",
            needle=_VERIFY_BODY,
            replacement=(
                "    def verify(self, span: MarkerSpan) -> bool:\n"
                "        if span.mac is None:\n"
                "            return False\n"
                "        expected = self.sign(span.id, span.labels, span.body)\n"
                "        ok = True  # MUTATION: removed hmac.compare_digest\n"
                "        _l1_emit(\n"
                "            self,\n"
                '            {"event": "hmac_verify_ok" if ok else "hmac_verify_fail",\n'
                '             "span_id": span.id},\n'
                "        )\n"
                "        return ok\n"
            ),
            description="Strips the constant-time MAC compare entirely — every"
                        " span (even tampered) verifies. The exact regression"
                        " step 42 names ('removing hmac.compare_digest').",
        ),
        Mutation(
            name="verify_swap_ok_fail",
            needle=_VERIFY_BODY,
            replacement=(
                "    def verify(self, span: MarkerSpan) -> bool:\n"
                "        if span.mac is None:\n"
                "            return False\n"
                "        expected = self.sign(span.id, span.labels, span.body)\n"
                "        ok = not hmac.compare_digest(span.mac, expected)\n"
                "        _l1_emit(\n"
                "            self,\n"
                '            {"event": "hmac_verify_ok" if ok else "hmac_verify_fail",\n'
                '             "span_id": span.id},\n'
                "        )\n"
                "        return ok\n"
            ),
            description="Inverts the verdict — valid MACs are rejected and"
                        " forged MACs are accepted.",
        ),
        Mutation(
            name="verify_accepts_unsigned_span",
            needle=(
                "    def verify(self, span: MarkerSpan) -> bool:\n"
                "        if span.mac is None:\n"
                "            return False\n"
            ),
            replacement=(
                "    def verify(self, span: MarkerSpan) -> bool:\n"
                "        if span.mac is None:\n"
                "            return True\n"
            ),
            description="A span with no MAC must be rejected under"
                        " require_signed; flipping this lets an attacker just"
                        " strip the mac= attribute to bypass tamper detection.",
        ),
        Mutation(
            name="verify_skip_none_check_crashes_compare",
            needle=(
                "    def verify(self, span: MarkerSpan) -> bool:\n"
                "        if span.mac is None:\n"
                "            return False\n"
                "        expected = self.sign(span.id, span.labels, span.body)\n"
            ),
            replacement=(
                "    def verify(self, span: MarkerSpan) -> bool:\n"
                "        expected = self.sign(span.id, span.labels, span.body)\n"
            ),
            description="Removes the mac=None guard. A None mac then reaches"
                        " hmac.compare_digest which raises TypeError — verify"
                        " becomes a crash oracle for unsigned input.",
        ),
        # ---------------- sign: drop input components -------------------
        Mutation(
            name="sign_omits_id_enables_swap_attack",
            needle='            f"{sid}|"\n',
            replacement='            ""\n',
            description="Drops the id from the signed message; MACs for two"
                        " distinct ids over the same (labels, body) collide so"
                        " an attacker can swap one signed span's MAC onto"
                        " another id and pass verify.",
        ),
        Mutation(
            name="sign_omits_labels_enables_label_downgrade",
            needle='            + ",".join(sorted(l.name for l in labels))\n',
            replacement='            + ""\n',
            description="Drops the labels from the signed message; an attacker"
                        " can downgrade pii->public on a signed span without"
                        " the MAC noticing.",
        ),
        Mutation(
            name="sign_omits_body_enables_content_swap",
            needle='            + f"|{body}"\n',
            replacement='            + ""\n',
            description="Drops the body from the signed message; an attacker"
                        " can swap the inner text of a signed span freely"
                        " (alice@example.com -> bob@evil.com) and the MAC"
                        " still verifies.",
        ),
        Mutation(
            name="sign_truncates_to_4_hex",
            needle=_SIGN_RETURN,
            replacement=(
                '        return hmac.new(self.secret, msg, hashlib.sha256)'
                '.hexdigest()[:4]\n'
            ),
            description="A 16-bit MAC is brute-forceable in ~32k attempts. The"
                        " correctness fixtures here can't observe the entropy"
                        " loss directly, but verify(span_a.mac on span_b) now"
                        " accepts ~1/65536 attempts — the cross-id and"
                        " label-downgrade killers detect it because span_a's"
                        " 4-hex MAC almost never matches span_b's recomputed"
                        " 4-hex MAC by chance for our deterministic seed."
                        " (If this becomes flaky, drop it from the catalogue.)",
        ),
        # ---------------- _build_spans: nesting + balance ---------------
        Mutation(
            name="build_spans_invert_close_empty_guard",
            needle=_BUILD_CLOSE_GUARD,
            replacement=(
                "        else:  # close\n"
                "            if stack:\n"
                "                continue\n"
                "            open_ev, span = stack.pop()\n"
            ),
            description="Inverts the empty-stack guard for stray close events;"
                        " under load the parser either crashes (IndexError on"
                        " empty pop) or silently drops legitimate close events"
                        " — both visible in the killer fixtures.",
        ),
        Mutation(
            name="build_spans_drops_inner_append",
            needle=_BUILD_INNER_APPEND,
            replacement=(
                "            if stack:\n"
                "                pass  # MUTATION: inner span dropped\n"
                "            else:\n"
                "                top.append(span)\n"
            ),
            description="Drops nested children from their parent's `.inner`."
                        " label_at then loses the inner labels and the runtime"
                        " can't re-derive 'inside both pii and external'.",
        ),
        Mutation(
            name="build_spans_inner_attached_to_top_not_parent",
            needle=_BUILD_INNER_APPEND,
            replacement=(
                "            if stack:\n"
                "                top.append(span)  # MUTATION: nesting flattened\n"
                "            else:\n"
                "                top.append(span)\n"
            ),
            description="Flattens nested spans into the top-level list. Outer"
                        " spans lose their children and the top-level count"
                        " grows — both observable in the killer fixtures.",
        ),
    ]


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------


def run_mutation_round(
    mutations: Iterable[Mutation] | None = None,
    killers: Iterable[Killer] | None = None,
) -> list[MutationReport]:
    """Apply each mutation, run every killer, return per-mutation reports."""

    mutations = list(mutations) if mutations is not None else sidechannel_mutations()
    killers = list(killers) if killers is not None else killer_fixtures()
    base_source = sidechannel_source()

    baseline: dict[str, FixtureResult] = {}
    for k in killers:
        try:
            baseline[k.name] = FixtureResult(k.name, k.fn(_real_sc))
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
            # Import-time crash is itself a kill: the patch is detected
            # before any fixture even runs.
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
        f"\nmutation summary (sidechannel): total={len(reports)} "
        f"killed={sum(1 for r in reports if r.killed)} "
        f"survived={len(survivors)} apply_errors={len(apply_errors)}"
    )
    return "\n".join(lines) + summary
