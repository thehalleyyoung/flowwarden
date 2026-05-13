"""Souffle (Datalog) backend for the FW-IFC *skeleton* policy grammar.

This module is the third evaluator wired into the differential harness
described in ``docs/100_STEPS.md`` §55: pure-python (the reference in
:mod:`flowwarden.experimental.skeleton_policy`) versus a Souffle program
that encodes the same deny-overrides, first-match-wins semantics in
Datalog.  When the ``souffle`` binary is unavailable the helpers raise
:class:`SouffleUnavailableError` and the corresponding tests skip;
when it is available (the CI cross-check), every fixture must agree.

The encoded semantics mirror :meth:`SkeletonPolicy.evaluate`:

* Any matching ``deny`` rule decides the outcome — the *first* such rule
  by declaration order names the decision.
* Otherwise, the first matching ``audit`` / ``allow`` rule wins.
* Otherwise the implicit ``allow`` fires with no matched rule.

Inputs containing tab characters, newlines, or NUL bytes are rejected
before invoking Souffle, because the on-disk fact format is TSV with no
escaping.  The skeleton parsers reject control characters anyway, so
this is an internal soundness check rather than a user-facing limit.
"""
from __future__ import annotations

import csv
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .skeleton_policy import SkeletonEffect, SkeletonPolicy


class SouffleUnavailableError(RuntimeError):
    """Raised when the ``souffle`` binary cannot be located on PATH."""


_FORBIDDEN = ("\t", "\n", "\r", "\x00")

_DATALOG_PROGRAM = """\
// FW-IFC skeleton-policy evaluator (see flowwarden/experimental/souffle_backend.py).
// Semantics: deny-overrides; first matching deny by declaration index wins;
// otherwise the first non-deny match wins; otherwise allow with no matched rule.

.decl rule_d(idx:number, name:symbol, if_label:symbol, effect:symbol)
.decl in_label(l:symbol)
.input rule_d
.input in_label

.decl matched(idx:number, name:symbol, effect:symbol)
matched(i, n, e) :- rule_d(i, n, l, e), in_label(l).

.decl deny_match(idx:number, name:symbol)
deny_match(i, n) :- matched(i, n, "deny").

.decl non_deny_match(idx:number, name:symbol, effect:symbol)
non_deny_match(i, n, e) :- matched(i, n, e), e != "deny".

.decl has_deny()
has_deny() :- deny_match(_, _).

.decl first_deny_idx(idx:number)
first_deny_idx(i) :- i = min j : { deny_match(j, _) }.

.decl first_non_deny_idx(idx:number)
first_non_deny_idx(i) :- !has_deny(), i = min j : { non_deny_match(j, _, _) }.

.decl decision(effect:symbol, name:symbol)
.output decision

decision("deny", n) :- first_deny_idx(i), deny_match(i, n).
decision(e, n) :- first_non_deny_idx(i), non_deny_match(i, n, e).
decision("allow", "") :- !has_deny(), !non_deny_match(_, _, _).
"""


@dataclass(frozen=True)
class SouffleDecision:
    effect: SkeletonEffect
    matched_rule: str | None


def souffle_available() -> bool:
    """Return True iff the ``souffle`` binary is on ``PATH``."""
    return shutil.which("souffle") is not None


def _check_symbol(value: str, kind: str) -> None:
    if not isinstance(value, str):
        raise TypeError(f"{kind} must be str, got {type(value).__name__}")
    for bad in _FORBIDDEN:
        if bad in value:
            raise ValueError(
                f"{kind} {value!r} contains forbidden control "
                f"character {bad!r}; Souffle TSV facts have no escape"
            )


def _write_facts(directory: Path, policy: SkeletonPolicy, labels: Iterable[str]) -> None:
    rule_path = directory / "rule_d.facts"
    label_path = directory / "in_label.facts"

    with rule_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, delimiter="\t", lineterminator="\n")
        for idx, rule in enumerate(policy.rules):
            _check_symbol(rule.name, "rule name")
            _check_symbol(rule.if_label, "rule label")
            writer.writerow([idx, rule.name, rule.if_label, rule.effect.value])

    seen: set[str] = set()
    with label_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, delimiter="\t", lineterminator="\n")
        for label in labels:
            _check_symbol(label, "input label")
            if label in seen:
                continue
            seen.add(label)
            writer.writerow([label])


def _read_decision(directory: Path) -> SouffleDecision:
    decision_path = directory / "decision.csv"
    if not decision_path.is_file():
        # Souffle should always materialise an output file for an .output
        # relation, even when empty.  An empty file means "no decision row"
        # which our datalog program guarantees never happens, so treat it
        # as an environmental error rather than silently allowing.
        raise RuntimeError("souffle produced no decision.csv")

    with decision_path.open("r", encoding="utf-8", newline="") as handle:
        rows = [r for r in csv.reader(handle, delimiter="\t") if r]

    if not rows:
        raise RuntimeError("souffle decision relation is empty")
    if len(rows) > 1:
        raise RuntimeError(
            f"souffle decision relation produced {len(rows)} rows; "
            f"the program should derive exactly one: {rows!r}"
        )
    effect_raw, name_raw = rows[0][0], rows[0][1] if len(rows[0]) > 1 else ""
    effect = SkeletonEffect(effect_raw)
    matched: str | None = name_raw if name_raw != "" else None
    return SouffleDecision(effect=effect, matched_rule=matched)


def evaluate_with_souffle(
    policy: SkeletonPolicy,
    labels: Iterable[str],
    *,
    timeout: float = 30.0,
) -> SouffleDecision:
    """Evaluate ``policy`` over ``labels`` by invoking the ``souffle`` binary.

    Parameters
    ----------
    policy:
        Skeleton policy whose rules encode the deny-overrides ordering.
    labels:
        Iterable of input labels; duplicates are deduplicated before
        being written to the fact file.
    timeout:
        Wall-clock timeout (seconds) passed to :func:`subprocess.run`.

    Raises
    ------
    SouffleUnavailableError
        If the binary is missing.
    RuntimeError
        If Souffle exits non-zero or produces an unexpected output shape.
    """
    if not souffle_available():
        raise SouffleUnavailableError(
            "the 'souffle' binary is not on PATH; install Souffle "
            "(https://souffle-lang.github.io) to run this backend"
        )

    labels_list = list(labels)
    with tempfile.TemporaryDirectory(prefix="fw-souffle-") as raw_dir:
        directory = Path(raw_dir)
        program_path = directory / "policy.dl"
        program_path.write_text(_DATALOG_PROGRAM, encoding="utf-8")
        _write_facts(directory, policy, labels_list)

        # ``souffle`` has no quiet flag; capture stderr for diagnostics
        # and silence stdout.  ``-F`` / ``-D`` point at the same dir for
        # facts in / outputs out.
        try:
            proc = subprocess.run(
                [
                    "souffle",
                    "-F",
                    str(directory),
                    "-D",
                    str(directory),
                    str(program_path),
                ],
                capture_output=True,
                timeout=timeout,
                check=False,
                env={**os.environ, "TMPDIR": str(directory)},
            )
        except FileNotFoundError as exc:
            raise SouffleUnavailableError(str(exc)) from exc

        if proc.returncode != 0:
            raise RuntimeError(
                "souffle exited with code "
                f"{proc.returncode}: stderr={proc.stderr.decode('utf-8', 'replace')!r}"
            )
        return _read_decision(directory)


__all__ = [
    "SouffleDecision",
    "SouffleUnavailableError",
    "evaluate_with_souffle",
    "souffle_available",
]
