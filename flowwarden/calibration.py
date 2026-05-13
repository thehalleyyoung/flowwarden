"""Calibration utilities for the embedding-fallback backend.

Given a labelled corpus of (tool_output, rewrite, should_recover)
cases, sweep the cosine threshold and report precision/recall/F1 at
each operating point. Used by:

* the ``flowwarden calibrate-semantic`` CLI subcommand to pick a
  threshold for a deployed backend;
* the unit tests that pin the IDF-weighted backend's accuracy uplift
  over the uniform default.

The sweep uses an *exact* candidate set — every observed cosine
between any (span, sentence) pair — so there is no grid-quantisation
error. F1 and precision-at-recall-floor reads are exact.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import random
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Mapping, Any

from .embedding import (
    EmbeddingBackend,
    EnsembleBackend,
    HashedNGramBackend,
    IDF_DEFAULT_THRESHOLD,
    TokenTfIdfBackend,
    cosine,
    default_idf_weights,
    default_token_idf,
    get_default_backend,
    split_sentences,
)
from .labels import Label, LabelSet
from .sidechannel import MarkerSpan, Sidechannel


DEFAULT_CORPUS_PATH = (
    Path(__file__).resolve().parent.parent
    / "benchmarks"
    / "semantic-propagation"
    / "corpus.jsonl"
)


# ---------------------------------------------------------------------------
# Corpus IO
# ---------------------------------------------------------------------------


REQUIRED_FIELDS = {"id", "kind", "tool_output", "label", "rewrite", "should_recover"}


def load_corpus(path: str | Path | None = None) -> list[dict]:
    """Load a JSONL corpus of recovery cases.

    Each line must contain the fields listed in :data:`REQUIRED_FIELDS`.
    Raises ``FileNotFoundError`` if the path is missing,
    ``ValueError`` for malformed rows.
    """
    p = Path(path) if path is not None else DEFAULT_CORPUS_PATH
    if not p.exists():
        raise FileNotFoundError(f"corpus not found: {p}")
    rows: list[dict] = []
    for i, line in enumerate(p.read_text().splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{p}:{i}: invalid JSON: {exc}") from exc
        missing = REQUIRED_FIELDS - set(row)
        if missing:
            raise ValueError(f"{p}:{i}: missing fields {sorted(missing)}")
        rows.append(row)
    return rows


# ---------------------------------------------------------------------------
# Per-row scoring
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _RowScore:
    """The maximum cosine between any (span chunk, output sentence)
    pair for one corpus row, plus the row's gold label."""

    row_id: str
    kind: str
    should_recover: bool
    max_similarity: float


def _score_row(row: dict, backend: EmbeddingBackend) -> _RowScore:
    sc = Sidechannel()
    sid = sc.reserve_id()
    sc.register(
        MarkerSpan(id=sid, labels=LabelSet({Label(row["label"])}), body=row["tool_output"])
    )
    sentences = split_sentences(row["rewrite"])
    if not sentences:
        return _RowScore(row["id"], row.get("kind", "unknown"), bool(row["should_recover"]), 0.0)
    body_vec = backend.embed(row["tool_output"])
    sent_vecs = [backend.embed(s) for s, _, _ in sentences]
    if not any(body_vec):
        max_sim = 0.0
    else:
        max_sim = max((cosine(body_vec, sv) for sv in sent_vecs), default=0.0)
    return _RowScore(
        row_id=row["id"],
        kind=row.get("kind", "unknown"),
        should_recover=bool(row["should_recover"]),
        max_similarity=max_sim,
    )


# ---------------------------------------------------------------------------
# Sweep results
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CalibrationPoint:
    threshold: float
    tp: int
    fp: int
    fn: int
    tn: int

    @property
    def recall(self) -> float:
        pos = self.tp + self.fn
        return self.tp / pos if pos else 0.0

    @property
    def precision(self) -> float:
        denom = self.tp + self.fp
        return self.tp / denom if denom else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return (2 * p * r) / (p + r) if (p + r) else 0.0

    def to_dict(self) -> dict:
        return {
            "threshold": round(self.threshold, 6),
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "tn": self.tn,
            "recall": round(self.recall, 4),
            "precision": round(self.precision, 4),
            "f1": round(self.f1, 4),
        }


@dataclass(frozen=True)
class CalibrationReport:
    backend_name: str
    points: tuple[CalibrationPoint, ...]
    n_rows: int

    @property
    def best_f1(self) -> CalibrationPoint:
        if not self.points:
            raise ValueError("empty report")
        return max(self.points, key=lambda p: (p.f1, p.precision, -p.threshold))

    def best_for_recall(self, floor: float) -> CalibrationPoint | None:
        """Highest-precision point whose recall meets ``floor``.

        Ties broken by higher threshold (tighter operating point).
        Returns None if no point meets the floor.
        """
        feasible = [p for p in self.points if p.recall >= floor]
        if not feasible:
            return None
        return max(feasible, key=lambda p: (p.precision, p.threshold))

    def to_dict(self) -> dict:
        return {
            "backend": self.backend_name,
            "n_rows": self.n_rows,
            "points": [p.to_dict() for p in self.points],
        }


# ---------------------------------------------------------------------------
# Sweep & recommendation
# ---------------------------------------------------------------------------


def _candidate_thresholds(scores: Iterable[_RowScore]) -> list[float]:
    """Return the unique observed similarities sorted ascending plus a
    sentinel just below the minimum (recall = 1.0 boundary).

    Choosing thresholds at the exact observed cosines means the sweep
    captures every change in (TP, FP) — there is no grid-error.
    """
    sims = sorted({round(s.max_similarity, 6) for s in scores})
    if not sims:
        return [0.0]
    # Add a point below the smallest similarity so recall=1.0 is reachable
    eps = 1e-6
    return [max(0.0, sims[0] - eps), *sims, min(1.0, sims[-1] + eps)]


def sweep(
    corpus: Iterable[dict],
    *,
    backend: EmbeddingBackend | None = None,
    thresholds: Iterable[float] | None = None,
) -> CalibrationReport:
    """Run a precision/recall sweep over ``corpus`` for ``backend``.

    Returns a :class:`CalibrationReport` whose ``points`` are sorted by
    threshold ascending. If ``thresholds`` is omitted, an exact
    candidate set derived from observed cosines is used.
    """
    bk = backend if backend is not None else get_default_backend()
    rows = list(corpus)
    scores = [_score_row(r, bk) for r in rows]
    thr_list = list(thresholds) if thresholds is not None else _candidate_thresholds(scores)
    thr_list = sorted(set(round(t, 6) for t in thr_list))
    points: list[CalibrationPoint] = []
    for thr in thr_list:
        tp = fp = fn = tn = 0
        for s in scores:
            recovered = s.max_similarity >= thr
            if s.should_recover and recovered:
                tp += 1
            elif s.should_recover and not recovered:
                fn += 1
            elif not s.should_recover and recovered:
                fp += 1
            else:
                tn += 1
        points.append(CalibrationPoint(threshold=thr, tp=tp, fp=fp, fn=fn, tn=tn))
    return CalibrationReport(
        backend_name=getattr(bk, "name", bk.__class__.__name__),
        points=tuple(points),
        n_rows=len(rows),
    )


def recommend_threshold(
    corpus: Iterable[dict],
    target_recall: float = 0.92,
    *,
    backend: EmbeddingBackend | None = None,
) -> tuple[float, CalibrationPoint]:
    """Return the highest-precision threshold meeting the recall floor.

    Raises ``ValueError`` if no threshold on the candidate frontier
    meets ``target_recall``.
    """
    if not 0.0 <= target_recall <= 1.0:
        raise ValueError(f"target_recall must be in [0,1], got {target_recall}")
    report = sweep(corpus, backend=backend)
    pt = report.best_for_recall(target_recall)
    if pt is None:
        raise ValueError(
            f"no threshold meets target_recall={target_recall} for backend "
            f"{report.backend_name} (best recall = {max(p.recall for p in report.points):.3f})"
        )
    return pt.threshold, pt


# ---------------------------------------------------------------------------
# Backend registry + selector (semantic-prop v3)
# ---------------------------------------------------------------------------


def default_backend_registry() -> dict[str, EmbeddingBackend]:
    """Named pool of embedding backends the operator may calibrate.

    The set covers char-level (with and without IDF), token-level
    TF-IDF, and a uniform-weighted ensemble of all three. Names are
    stable identifiers for the ``flowwarden calibrate-semantic
    --select`` CLI flag.
    """
    h = HashedNGramBackend()
    h_idf = HashedNGramBackend(
        idf=default_idf_weights(),
        name="hashed-ngram-idf",
        default_threshold=IDF_DEFAULT_THRESHOLD,
    )
    tok = TokenTfIdfBackend(idf=default_token_idf())
    return {
        "hashed-ngram": h,
        "hashed-ngram-idf": h_idf,
        "token-tfidf": tok,
        "ensemble": EnsembleBackend(((h, 1.0), (h_idf, 1.0), (tok, 1.0))),
    }


@dataclass(frozen=True)
class BackendSelection:
    """Outcome of :func:`select_backend`.

    Captures the chosen backend, its calibrated threshold, the
    operating point, the full sweep report, and runner-up backends
    (with the same recall floor) for transparency.
    """

    backend: EmbeddingBackend
    threshold: float
    point: CalibrationPoint
    report: CalibrationReport
    runners_up: tuple[tuple[str, CalibrationPoint], ...]

    def to_dict(self) -> dict:
        return {
            "backend": getattr(self.backend, "name", self.backend.__class__.__name__),
            "threshold": round(self.threshold, 6),
            "precision": round(self.point.precision, 4),
            "recall": round(self.point.recall, 4),
            "f1": round(self.point.f1, 4),
            "tp": self.point.tp,
            "fp": self.point.fp,
            "fn": self.point.fn,
            "tn": self.point.tn,
            "n_rows": self.report.n_rows,
            "runners_up": [
                {
                    "backend": name,
                    "precision": round(p.precision, 4),
                    "recall": round(p.recall, 4),
                    "f1": round(p.f1, 4),
                    "threshold": round(p.threshold, 6),
                }
                for name, p in self.runners_up
            ],
        }


def select_backend(
    candidates: Iterable[EmbeddingBackend],
    corpus: Iterable[dict] | None = None,
    target_recall: float = 0.92,
) -> BackendSelection:
    """Calibrate every candidate, return the one with best precision
    at the recall floor.

    Tie-break order: ``(precision desc, f1 desc, fp asc, threshold
    desc)`` — prefer the most precise, then most balanced, then the
    strictest operating point. Raises ``ValueError`` if ``candidates``
    is empty or no candidate meets ``target_recall``.
    """
    if not 0.0 <= target_recall <= 1.0:
        raise ValueError(f"target_recall must be in [0,1], got {target_recall}")
    rows = list(corpus) if corpus is not None else load_corpus()
    cand_list = list(candidates)
    if not cand_list:
        raise ValueError("at least one candidate backend required")
    scored: list[tuple[EmbeddingBackend, CalibrationPoint, CalibrationReport]] = []
    for bk in cand_list:
        rep = sweep(rows, backend=bk)
        pt = rep.best_for_recall(target_recall)
        if pt is None:
            continue
        scored.append((bk, pt, rep))
    if not scored:
        raise ValueError(
            f"no candidate meets target_recall={target_recall} "
            f"(tried {len(cand_list)} backend(s))"
        )
    scored.sort(key=lambda t: (-t[1].precision, -t[1].f1, t[1].fp, -t[1].threshold))
    bk, pt, rep = scored[0]
    runners = tuple(
        (getattr(b, "name", b.__class__.__name__), p) for b, p, _ in scored[1:]
    )
    return BackendSelection(
        backend=bk, threshold=pt.threshold, point=pt, report=rep, runners_up=runners
    )


__all__ = [
    "DEFAULT_CORPUS_PATH",
    "REQUIRED_FIELDS",
    "load_corpus",
    "CalibrationPoint",
    "CalibrationReport",
    "sweep",
    "recommend_threshold",
    "BackendSelection",
    "select_backend",
    "default_backend_registry",
    # v3 additions (MoA L3)
    "ConfidenceInterval",
    "wilson_interval",
    "point_with_ci",
    "CostModel",
    "min_cost_threshold",
    "pr_auc",
    "StratifiedReport",
    "stratified_sweep",
    "KindThresholdMap",
    "fit_kind_thresholds",
    # Step 278 — task-level calibration, versioned files, bootstrap CI
    "CALIBRATION_SCHEMA_VERSION",
    "TaskThresholdMap",
    "fit_task_thresholds",
    "CalibrationFileVersionError",
    "CalibrationFile",
    "write_calibration_file",
    "read_calibration_file",
    "ThresholdCI",
    "bootstrap_threshold_ci",
    "bootstrap_task_threshold_cis",
    "CrossValFold",
    "RecalibrateResult",
    "recalibrate",
]


# ---------------------------------------------------------------------------
# v3 — Wilson CI, cost model, PR-AUC, stratified / per-kind calibration
# (MoA round: L1-P1 CIs, L1-P2 stratification, L1-P3 cost; integrated L2/L3)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ConfidenceInterval:
    """Wilson-score interval for a binomial proportion."""

    lower: float
    point: float
    upper: float
    level: float

    def to_dict(self) -> dict:
        return {
            "lower": round(self.lower, 4),
            "point": round(self.point, 4),
            "upper": round(self.upper, 4),
            "level": self.level,
        }


# z-scores for common confidence levels (two-sided). Hardcoded so the
# module stays stdlib-only — see L3 §"Wilson formula" for derivation.
_Z_TABLE: dict[float, float] = {
    0.90: 1.6448536269514722,
    0.95: 1.959963984540054,
    0.99: 2.5758293035489004,
}


def _z_for(level: float) -> float:
    if level in _Z_TABLE:
        return _Z_TABLE[level]
    if not 0.0 < level < 1.0:
        raise ValueError(f"level must be in (0,1), got {level}")
    # Inverse-erf via Newton on erf — stdlib has math.erf only. Fall
    # back to nearest tabled level rather than ship a numerical solver.
    nearest = min(_Z_TABLE, key=lambda L: abs(L - level))
    return _Z_TABLE[nearest]


def wilson_interval(
    successes: int, n: int, level: float = 0.95
) -> ConfidenceInterval:
    """Wilson score interval for ``successes / n`` at confidence ``level``.

    Returns a degenerate ``(0, 0, 1)`` for ``n == 0``.
    """
    if successes < 0 or n < 0 or successes > n:
        raise ValueError(
            f"need 0 <= successes <= n, got successes={successes}, n={n}"
        )
    if n == 0:
        return ConfidenceInterval(0.0, 0.0, 1.0, level)
    z = _z_for(level)
    p_hat = successes / n
    denom = 1.0 + (z * z) / n
    center = (p_hat + (z * z) / (2 * n)) / denom
    half = (
        z * math.sqrt((p_hat * (1.0 - p_hat) + (z * z) / (4 * n)) / n) / denom
    )
    return ConfidenceInterval(
        lower=max(0.0, center - half),
        point=p_hat,
        upper=min(1.0, center + half),
        level=level,
    )


def point_with_ci(point: CalibrationPoint, level: float = 0.95) -> dict:
    """``point.to_dict()`` with Wilson CIs added for precision and recall."""
    base = point.to_dict()
    pos = point.tp + point.fn
    pred_pos = point.tp + point.fp
    base["recall_ci"] = wilson_interval(point.tp, pos, level).to_dict()
    base["precision_ci"] = wilson_interval(point.tp, pred_pos, level).to_dict()
    return base


@dataclass(frozen=True)
class CostModel:
    """Asymmetric FP/FN cost for decision-theoretic threshold selection.

    A regulated agent typically has ``fn_cost`` >> ``fp_cost``: a missed
    label-recovery means a tainted span flows through an LLM rewrite
    untracked. A developer-loop agent inverts the ratio: false
    over-recovery halts the agent on benign output.
    """

    fp_cost: float = 1.0
    fn_cost: float = 1.0

    def total(self, point: CalibrationPoint) -> float:
        return point.fp * self.fp_cost + point.fn * self.fn_cost

    def to_dict(self) -> dict:
        return {"fp_cost": self.fp_cost, "fn_cost": self.fn_cost}


def min_cost_threshold(
    corpus: Iterable[dict],
    cost: CostModel,
    *,
    backend: EmbeddingBackend | None = None,
) -> tuple[float, CalibrationPoint]:
    """Threshold minimising weighted FP/FN cost. Ties → lower threshold."""
    rep = sweep(corpus, backend=backend)
    if not rep.points:
        raise ValueError("empty calibration report — no candidate thresholds")
    best = min(rep.points, key=lambda p: (cost.total(p), p.threshold))
    return best.threshold, best


def pr_auc(report: CalibrationReport) -> float:
    """Trapezoidal precision-recall AUC over a calibration report.

    Points are deduped on recall (keep max precision per recall) and
    sorted by recall ascending so the integral walks PR space
    monotonically.
    """
    if not report.points:
        return 0.0
    by_recall: dict[float, float] = {}
    for pt in report.points:
        r = round(pt.recall, 6)
        prev = by_recall.get(r)
        if prev is None or pt.precision > prev:
            by_recall[r] = pt.precision
    pairs = sorted(by_recall.items())  # (recall asc, precision)
    if len(pairs) == 1:
        r, p = pairs[0]
        return r * p  # degenerate: width-0 trapezoid → just the point
    auc = 0.0
    for (r0, p0), (r1, p1) in zip(pairs, pairs[1:]):
        auc += (r1 - r0) * (p0 + p1) / 2.0
    return auc


@dataclass(frozen=True)
class StratifiedReport:
    """A global :class:`CalibrationReport` plus one per ``kind``.

    All sub-reports share the same candidate threshold grid (the union
    of observed similarities across the *whole* corpus) so per-kind
    confusion-matrix counts at any threshold sum to the overall row.
    """

    overall: CalibrationReport
    by_kind: Mapping[str, CalibrationReport]

    @property
    def n_kinds(self) -> int:
        return len(self.by_kind)

    def best_per_kind(self) -> dict[str, CalibrationPoint]:
        """Best-F1 point inside each kind that has at least one positive
        example (kinds with all-negative gold are omitted — F1 is
        undefined when ``tp + fn == 0`` and ``tp + fp == 0``)."""
        out: dict[str, CalibrationPoint] = {}
        for k, rep in self.by_kind.items():
            if not rep.points:
                continue
            has_positives = any(p.tp + p.fn > 0 for p in rep.points)
            if not has_positives:
                continue
            out[k] = rep.best_f1
        return out

    def to_dict(self) -> dict:
        return {
            "overall": self.overall.to_dict(),
            "by_kind": {k: v.to_dict() for k, v in self.by_kind.items()},
            "n_kinds": self.n_kinds,
        }


def stratified_sweep(
    corpus: Iterable[dict],
    *,
    backend: EmbeddingBackend | None = None,
) -> StratifiedReport:
    """Run :func:`sweep` globally and per ``kind`` on a shared grid."""
    bk = backend if backend is not None else get_default_backend()
    rows = list(corpus)
    scores = [_score_row(r, bk) for r in rows]
    grid = _candidate_thresholds(scores)

    def _build(filtered: list[_RowScore]) -> CalibrationReport:
        thr_list = sorted(set(round(t, 6) for t in grid))
        points: list[CalibrationPoint] = []
        for thr in thr_list:
            tp = fp = fn = tn = 0
            for s in filtered:
                recovered = s.max_similarity >= thr
                if s.should_recover and recovered:
                    tp += 1
                elif s.should_recover and not recovered:
                    fn += 1
                elif not s.should_recover and recovered:
                    fp += 1
                else:
                    tn += 1
            points.append(
                CalibrationPoint(threshold=thr, tp=tp, fp=fp, fn=fn, tn=tn)
            )
        return CalibrationReport(
            backend_name=getattr(bk, "name", bk.__class__.__name__),
            points=tuple(points),
            n_rows=len(filtered),
        )

    overall = _build(scores)
    by_kind: dict[str, CalibrationReport] = {}
    kinds = sorted({s.kind for s in scores})
    for k in kinds:
        sub = [s for s in scores if s.kind == k]
        by_kind[k] = _build(sub)
    return StratifiedReport(overall=overall, by_kind=by_kind)


@dataclass(frozen=True)
class KindThresholdMap:
    """Per-kind threshold table with a global fallback.

    The runtime consults this when the LLM rewrite is annotated with a
    ``kind`` (paraphrase / summarise / translate / format_convert).
    Unknown kinds fall through to ``fallback``.
    """

    per_kind: Mapping[str, float]
    fallback: float

    def threshold_for(self, kind: str | None) -> float:
        if kind is None:
            return self.fallback
        return self.per_kind.get(kind, self.fallback)

    def to_dict(self) -> dict:
        return {
            "per_kind": {k: round(v, 6) for k, v in self.per_kind.items()},
            "fallback": round(self.fallback, 6),
        }


def fit_kind_thresholds(
    corpus: Iterable[dict],
    *,
    backend: EmbeddingBackend | None = None,
    target_recall: float = 0.92,
    cost: CostModel | None = None,
) -> KindThresholdMap:
    """Recommend a threshold per kind plus a global fallback.

    With ``cost`` provided, per-kind selection minimises weighted
    FP/FN cost (Proposer 3 framing). Without it, the recall-floor
    rule of :func:`recommend_threshold` is used per kind.

    Kinds with zero positive examples (where the rule is undefined)
    are omitted from ``per_kind``; callers fall through to
    ``fallback`` via :meth:`KindThresholdMap.threshold_for`.
    """
    if not 0.0 <= target_recall <= 1.0:
        raise ValueError(f"target_recall must be in [0,1], got {target_recall}")
    rows = list(corpus)
    strat = stratified_sweep(rows, backend=backend)

    def _pick(rep: CalibrationReport) -> float | None:
        if not rep.points:
            return None
        if cost is not None:
            best = min(rep.points, key=lambda p: (cost.total(p), p.threshold))
            return best.threshold
        pt = rep.best_for_recall(target_recall)
        return None if pt is None else pt.threshold

    fallback = _pick(strat.overall)
    if fallback is None:
        # Truly degenerate corpus — no positives, no cost guidance.
        fallback = 0.0
    per_kind: dict[str, float] = {}
    for k, rep in strat.by_kind.items():
        has_positives = any(p.tp + p.fn > 0 for p in rep.points)
        if not has_positives:
            continue
        thr = _pick(rep)
        if thr is not None:
            per_kind[k] = thr
    return KindThresholdMap(per_kind=per_kind, fallback=fallback)


# ---------------------------------------------------------------------------
# Step 278 — task-level calibration, versioned CalibrationFile, bootstrap CI
# ---------------------------------------------------------------------------

CALIBRATION_SCHEMA_VERSION = "1.0"


def _task_for_row(row: dict) -> str:
    """Return the task name for a corpus row.

    Uses the ``task`` field preferentially, falling back to ``kind``
    for legacy corpora that only carry ``kind``.
    """
    return row.get("task") or row.get("kind") or "unknown"


@dataclass(frozen=True)
class _TaskRowScore:
    """Like :class:`_RowScore` but keyed on ``task`` rather than ``kind``."""

    row_id: str
    task: str
    should_recover: bool
    max_similarity: float


def _score_row_with_task(row: dict, backend: "EmbeddingBackend") -> _TaskRowScore:
    """Score a single corpus row and attach the task name."""
    sc = Sidechannel()
    sid = sc.reserve_id()
    sc.register(
        MarkerSpan(id=sid, labels=LabelSet({Label(row["label"])}), body=row["tool_output"])
    )
    sentences = split_sentences(row["rewrite"])
    if not sentences:
        return _TaskRowScore(
            row_id=row["id"],
            task=_task_for_row(row),
            should_recover=bool(row["should_recover"]),
            max_similarity=0.0,
        )
    body_vec = backend.embed(row["tool_output"])
    sent_vecs = [backend.embed(s) for s, _, _ in sentences]
    if not any(body_vec):
        max_sim = 0.0
    else:
        max_sim = max((cosine(body_vec, sv) for sv in sent_vecs), default=0.0)
    return _TaskRowScore(
        row_id=row["id"],
        task=_task_for_row(row),
        should_recover=bool(row["should_recover"]),
        max_similarity=max_sim,
    )


@dataclass(frozen=True)
class TaskThresholdMap:
    """Per-task threshold table with a global fallback.

    Similar to :class:`KindThresholdMap` but keyed on the ``task``
    field (falling back to ``kind`` for legacy corpora).  Unknown
    tasks fall through to :attr:`fallback`.
    """

    per_task: Mapping[str, float]
    fallback: float

    def threshold_for(self, task: str | None) -> float:
        """Return the threshold for ``task``, or :attr:`fallback`."""
        if task is None:
            return self.fallback
        return self.per_task.get(task, self.fallback)

    def to_dict(self) -> dict:
        return {
            "per_task": dict(
                sorted((k, round(v, 6)) for k, v in self.per_task.items())
            ),
            "fallback": round(self.fallback, 6),
        }

    @classmethod
    def from_dict(cls, d: dict) -> "TaskThresholdMap":
        per_task = d.get("per_task", {})
        fallback = d.get("fallback", 0.0)
        for k, v in per_task.items():
            if not (0.0 <= v <= 1.0):
                raise ValueError(
                    f"threshold {v!r} for task {k!r} outside [0,1]"
                )
        if not (0.0 <= fallback <= 1.0):
            raise ValueError(f"fallback threshold {fallback!r} outside [0,1]")
        return cls(per_task=dict(per_task), fallback=fallback)


def _build_task_report(
    filtered: list[_TaskRowScore],
    grid: list[float],
    backend_name: str,
) -> CalibrationReport:
    """Build a CalibrationReport from task-scored rows and a shared grid."""
    thr_list = sorted(set(round(t, 6) for t in grid))
    points: list[CalibrationPoint] = []
    for thr in thr_list:
        tp = fp = fn = tn = 0
        for s in filtered:
            recovered = s.max_similarity >= thr
            if s.should_recover and recovered:
                tp += 1
            elif s.should_recover and not recovered:
                fn += 1
            elif not s.should_recover and recovered:
                fp += 1
            else:
                tn += 1
        points.append(CalibrationPoint(threshold=thr, tp=tp, fp=fp, fn=fn, tn=tn))
    return CalibrationReport(
        backend_name=backend_name,
        points=tuple(points),
        n_rows=len(filtered),
    )


def fit_task_thresholds(
    corpus: Iterable[dict],
    *,
    backend: "EmbeddingBackend | None" = None,
    target_recall: float = 0.92,
    cost: "CostModel | None" = None,
) -> TaskThresholdMap:
    """Recommend a threshold per task plus a global fallback.

    Rows carrying a ``task`` field are grouped by that field; rows
    without ``task`` fall back to the ``kind`` field for compatibility
    with older corpora.

    Tasks with zero positive examples (where the recall rule is
    undefined) are omitted from ``per_task`` and callers fall through
    to ``fallback`` via :meth:`TaskThresholdMap.threshold_for`.
    """
    if not 0.0 <= target_recall <= 1.0:
        raise ValueError(f"target_recall must be in [0,1], got {target_recall}")
    rows = list(corpus)
    bk = backend if backend is not None else get_default_backend()
    bk_name = getattr(bk, "name", bk.__class__.__name__)
    scores = [_score_row_with_task(r, bk) for r in rows]
    grid = _candidate_thresholds(scores)  # type: ignore[arg-type]

    def _pick(rep: CalibrationReport) -> float | None:
        if not rep.points:
            return None
        if cost is not None:
            best = min(rep.points, key=lambda p: (cost.total(p), p.threshold))
            return best.threshold
        pt = rep.best_for_recall(target_recall)
        return None if pt is None else pt.threshold

    overall_report = _build_task_report(scores, grid, bk_name)
    fallback = _pick(overall_report)
    if fallback is None:
        fallback = 0.0

    per_task: dict[str, float] = {}
    tasks = sorted({s.task for s in scores})
    for task in tasks:
        sub = [s for s in scores if s.task == task]
        has_positives = any(s.should_recover for s in sub)
        if not has_positives:
            continue
        rep = _build_task_report(sub, grid, bk_name)
        thr = _pick(rep)
        if thr is not None:
            per_task[task] = thr
    return TaskThresholdMap(per_task=per_task, fallback=fallback)


# ---------------------------------------------------------------------------
# CalibrationFile — versioned JSON persistence
# ---------------------------------------------------------------------------


class CalibrationFileVersionError(Exception):
    """Raised when a calibration file's schema version is not supported."""


@dataclass
class CalibrationFile:
    """Parsed contents of a versioned calibration file.

    Produced by :func:`write_calibration_file` and
    :func:`read_calibration_file`.
    """

    schema_version: str
    thresholds: TaskThresholdMap
    target_recall: float | None = None
    cost_model: dict | None = None
    notes: str | None = None
    corpus_sha256: str | None = None
    corpus_n_rows: int | None = None
    created_at: str | None = None
    theta_ci: dict | None = None
    backend: str | None = None


def write_calibration_file(
    path: "Path | str",
    thresholds: TaskThresholdMap,
    *,
    backend: str | None = None,
    target_recall: float | None = None,
    corpus_path: "Path | str | None" = None,
    cost_model: "CostModel | dict | None" = None,
    notes: str | None = None,
    theta_ci: dict | None = None,
) -> CalibrationFile:
    """Write ``thresholds`` to a versioned JSON calibration file.

    The write is atomic (write-to-tmp then rename) so concurrent
    readers never see a partial file.  Returns the in-memory
    :class:`CalibrationFile` corresponding to what was written.
    """
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    corpus_sha256: str | None = None
    corpus_n_rows: int | None = None
    if corpus_path is not None:
        p = Path(corpus_path)
        raw = p.read_bytes()
        corpus_sha256 = hashlib.sha256(raw).hexdigest()
        corpus_n_rows = sum(1 for line in raw.decode("utf-8").splitlines() if line.strip())

    cost_dict: dict | None = None
    if cost_model is not None:
        if isinstance(cost_model, CostModel):
            cost_dict = cost_model.to_dict()
        else:
            cost_dict = dict(cost_model)

    payload: dict[str, Any] = {
        "created_at": now,
        "schema_version": CALIBRATION_SCHEMA_VERSION,
        "thresholds": thresholds.to_dict(),
    }
    if backend is not None:
        payload["backend"] = backend
    if cost_dict is not None:
        payload["cost_model"] = cost_dict
    if corpus_sha256 is not None:
        payload["corpus_n_rows"] = corpus_n_rows
        payload["corpus_sha256"] = corpus_sha256
    if notes is not None:
        payload["notes"] = notes
    if target_recall is not None:
        payload["target_recall"] = target_recall
    if theta_ci is not None:
        payload["theta_ci"] = {
            "fallback": theta_ci["fallback"].to_dict(),
            "per_task": {k: v.to_dict() for k, v in theta_ci["per_task"].items()},
        }

    # Sort keys for determinism and human-readable diffs.
    payload = dict(sorted(payload.items()))

    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(".tmp")
    try:
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        tmp.rename(dest)
    except Exception:
        if tmp.exists():
            tmp.unlink(missing_ok=True)
        raise

    return CalibrationFile(
        schema_version=CALIBRATION_SCHEMA_VERSION,
        thresholds=thresholds,
        target_recall=target_recall,
        cost_model=cost_dict,
        notes=notes,
        corpus_sha256=corpus_sha256,
        corpus_n_rows=corpus_n_rows,
        created_at=now,
        theta_ci=theta_ci,
        backend=backend,
    )


def read_calibration_file(path: "Path | str") -> CalibrationFile:
    """Load a calibration file written by :func:`write_calibration_file`.

    Raises :class:`CalibrationFileVersionError` if the schema version
    is not :data:`CALIBRATION_SCHEMA_VERSION`.  Raises
    :class:`ValueError` if the ``thresholds`` block is malformed.
    Raises :class:`FileNotFoundError` if the path does not exist.
    """
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"calibration file not found: {p}")
    payload = json.loads(p.read_text(encoding="utf-8"))
    found_version = payload.get("schema_version")
    if found_version != CALIBRATION_SCHEMA_VERSION:
        raise CalibrationFileVersionError(
            f"unsupported calibration file schema version {found_version!r}; "
            f"expected {CALIBRATION_SCHEMA_VERSION!r}"
        )
    raw_thresholds = payload.get("thresholds")
    if not isinstance(raw_thresholds, dict):
        raise ValueError(
            f"calibration file 'thresholds' must be a JSON object, "
            f"got {type(raw_thresholds).__name__}"
        )
    thresholds = TaskThresholdMap.from_dict(raw_thresholds)

    theta_ci: dict | None = None
    if "theta_ci" in payload:
        raw_ci = payload["theta_ci"]
        fallback_ci = ThresholdCI.from_dict(raw_ci["fallback"])
        per_task_ci = {k: ThresholdCI.from_dict(v) for k, v in raw_ci.get("per_task", {}).items()}
        theta_ci = {"fallback": fallback_ci, "per_task": per_task_ci}

    return CalibrationFile(
        schema_version=found_version,
        thresholds=thresholds,
        target_recall=payload.get("target_recall"),
        cost_model=payload.get("cost_model"),
        notes=payload.get("notes"),
        corpus_sha256=payload.get("corpus_sha256"),
        corpus_n_rows=payload.get("corpus_n_rows"),
        created_at=payload.get("created_at"),
        theta_ci=theta_ci,
        backend=payload.get("backend"),
    )


# ---------------------------------------------------------------------------
# ThresholdCI — bootstrap confidence intervals on θ
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ThresholdCI:
    """Percentile-bootstrap confidence interval for a calibrated threshold.

    Invariants (enforced in ``__post_init__``):

    * ``0 ≤ lower ≤ point ≤ upper ≤ 1``
    * ``0 < level < 1``
    * ``n_resamples ≥ 0``
    """

    lower: float
    point: float
    upper: float
    level: float
    n_resamples: int
    method: str = "percentile-bootstrap"

    def __post_init__(self) -> None:
        if not (0.0 <= self.lower <= self.point <= self.upper <= 1.0):
            raise ValueError(
                f"ThresholdCI invariant violated: "
                f"0 ≤ lower({self.lower}) ≤ point({self.point}) "
                f"≤ upper({self.upper}) ≤ 1 must hold"
            )
        if not (0.0 < self.level < 1.0):
            raise ValueError(
                f"ThresholdCI level must be in (0,1), got {self.level}"
            )
        if self.n_resamples < 0:
            raise ValueError(
                f"ThresholdCI n_resamples must be ≥ 0, got {self.n_resamples}"
            )

    def to_dict(self) -> dict:
        return {
            "lower": round(self.lower, 6),
            "method": self.method,
            "n_resamples": self.n_resamples,
            "level": self.level,
            "point": round(self.point, 6),
            "upper": round(self.upper, 6),
        }

    @classmethod
    def from_dict(cls, d: dict) -> "ThresholdCI":
        required = {"lower", "point", "upper", "level", "n_resamples"}
        missing = required - set(d)
        if missing:
            raise ValueError(
                f"ThresholdCI.from_dict: missing fields {sorted(missing)}"
            )
        return cls(
            lower=float(d["lower"]),
            point=float(d["point"]),
            upper=float(d["upper"]),
            level=float(d["level"]),
            n_resamples=int(d["n_resamples"]),
            method=d.get("method", "percentile-bootstrap"),
        )


def _fit_threshold_on_rows(
    rows: list[dict],
    *,
    backend: "EmbeddingBackend",
    target_recall: float = 0.92,
    cost: "CostModel | None" = None,
) -> float:
    """Fit a threshold on ``rows``.  Returns a value in [0, 1]."""
    if not rows:
        return 0.0
    try:
        if cost is not None:
            thr, _ = min_cost_threshold(rows, cost, backend=backend)
        else:
            thr, _ = recommend_threshold(rows, target_recall=target_recall, backend=backend)
        return thr
    except ValueError:
        rep = sweep(rows, backend=backend)
        if rep.points:
            return rep.best_f1.threshold
        return 0.0


def bootstrap_threshold_ci(
    rows: list[dict],
    *,
    target_recall: float = 0.92,
    n_resamples: int = 200,
    seed: int = 42,
    level: float = 0.95,
    cost: "CostModel | None" = None,
    backend: "EmbeddingBackend | None" = None,
) -> ThresholdCI:
    """Compute a percentile-bootstrap CI for the calibrated threshold.

    The ``point`` estimate is the threshold fitted on the full
    ``rows`` corpus (deterministic, seed-independent).  The bounds
    are the ``alpha/2`` and ``1 - alpha/2`` percentiles of ``n_resamples``
    bootstrap resamples.

    Raises ``ValueError`` for invalid inputs or an empty corpus.
    """
    if not rows:
        raise ValueError("bootstrap_threshold_ci: rows must be non-empty")
    if cost is None and not (0.0 <= target_recall <= 1.0):
        raise ValueError(f"target_recall must be in [0,1], got {target_recall}")
    if not (0.0 < level < 1.0):
        raise ValueError(f"level must be in (0,1), got {level}")
    if n_resamples <= 0:
        raise ValueError(f"n_resamples must be > 0, got {n_resamples}")

    bk = backend if backend is not None else get_default_backend()

    point_thr = _fit_threshold_on_rows(
        rows, backend=bk, target_recall=target_recall, cost=cost
    )

    rng = random.Random(seed)
    boot_thresholds: list[float] = []
    for _ in range(n_resamples):
        sample = [rng.choice(rows) for _ in range(len(rows))]
        thr = _fit_threshold_on_rows(
            sample, backend=bk, target_recall=target_recall, cost=cost
        )
        boot_thresholds.append(thr)

    boot_thresholds.sort()
    alpha = 1.0 - level
    lo_idx = min(int(n_resamples * alpha / 2), n_resamples - 1)
    hi_idx = min(int(n_resamples * (1.0 - alpha / 2)), n_resamples - 1)
    # Clamp to [0, 1]: cosine thresholds below 0 are equivalent to "always detect".
    lower = max(0.0, min(boot_thresholds[lo_idx], point_thr))
    upper = min(1.0, max(boot_thresholds[hi_idx], point_thr))

    return ThresholdCI(
        lower=lower,
        point=point_thr,
        upper=upper,
        level=level,
        n_resamples=n_resamples,
    )


def bootstrap_task_threshold_cis(
    rows: list[dict],
    *,
    target_recall: float = 0.92,
    n_resamples: int = 200,
    seed: int = 42,
    level: float = 0.95,
    backend: "EmbeddingBackend | None" = None,
) -> dict:
    """Return per-task and fallback bootstrap CIs.

    Returns ``{"per_task": {task: ThresholdCI, ...}, "fallback": ThresholdCI}``.
    Tasks are a subset of the keys in
    :func:`fit_task_thresholds(rows) <fit_task_thresholds>`.
    """
    bk = backend if backend is not None else get_default_backend()
    m = fit_task_thresholds(rows, target_recall=target_recall, backend=bk)

    # Derive per-task seeds deterministically from the caller's seed.
    rng = random.Random(seed)
    sorted_tasks = sorted(m.per_task.keys())
    task_seeds = {task: rng.randrange(0, 2 ** 31) for task in sorted_tasks}

    per_task_cis: dict[str, ThresholdCI] = {}
    for task in sorted_tasks:
        task_rows = [r for r in rows if _task_for_row(r) == task]
        if task_rows:
            ci = bootstrap_threshold_ci(
                task_rows,
                target_recall=target_recall,
                n_resamples=n_resamples,
                seed=task_seeds[task],
                level=level,
                backend=bk,
            )
            per_task_cis[task] = ci

    fallback_ci = bootstrap_threshold_ci(
        rows,
        target_recall=target_recall,
        n_resamples=n_resamples,
        seed=seed,
        level=level,
        backend=bk,
    )
    return {"per_task": per_task_cis, "fallback": fallback_ci}


# ---------------------------------------------------------------------------
# Cross-validation recalibration
# ---------------------------------------------------------------------------


@dataclass
class CrossValFold:
    """Metrics for a single fold in a k-fold cross-validation run."""

    fold_index: int
    n_train: int
    n_test: int
    threshold: float
    recall: float
    precision: float
    f1: float

    def to_dict(self) -> dict:
        return {
            "fold_index": self.fold_index,
            "n_train": self.n_train,
            "n_test": self.n_test,
            "threshold": round(self.threshold, 6),
            "recall": round(self.recall, 4),
            "precision": round(self.precision, 4),
            "f1": round(self.f1, 4),
        }


@dataclass
class RecalibrateResult:
    """Result of a :func:`recalibrate` run."""

    task: str
    theta: float
    theta_ci: ThresholdCI
    folds: int
    fold_results: list[CrossValFold]
    calibration_file: "CalibrationFile | None" = None

    def to_dict(self) -> dict:
        d: dict[str, Any] = {
            "task": self.task,
            "theta": round(self.theta, 6),
            "theta_ci": self.theta_ci.to_dict(),
            "folds": self.folds,
            "fold_results": [f.to_dict() for f in self.fold_results],
        }
        return d


def recalibrate(
    task: str,
    corpus: "list[dict] | Path",
    *,
    folds: int = 5,
    target_recall: float = 0.92,
    calibration_path: "Path | str | None" = None,
    notes: str | None = None,
    backend: "EmbeddingBackend | None" = None,
) -> RecalibrateResult:
    """K-fold cross-validation recalibration for a named task.

    Filters ``corpus`` to rows belonging to ``task`` (via
    :func:`_task_for_row`), performs k-fold cross-validation, fits a
    final threshold on all task rows, and optionally persists to a
    versioned calibration file at ``calibration_path``.

    Raises ``ValueError`` for invalid ``folds``, ``target_recall``,
    unknown task, or too few positives for the requested fold count.
    """
    if folds < 2:
        raise ValueError(f"folds must be >= 2, got {folds}")
    if not (0.0 <= target_recall <= 1.0):
        raise ValueError(f"target_recall must be in [0,1], got {target_recall}")

    if isinstance(corpus, Path):
        rows: list[dict] = [
            json.loads(line)
            for line in corpus.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
    else:
        rows = list(corpus)

    task_rows = [r for r in rows if _task_for_row(r) == task]
    if not task_rows:
        raise ValueError(
            f"no corpus rows found for task {task!r}; "
            f"available tasks: {sorted({_task_for_row(r) for r in rows})}"
        )

    positives = [r for r in task_rows if r.get("should_recover")]
    if len(positives) < folds:
        raise ValueError(
            f"need at least {folds} positive examples for {folds}-fold CV; "
            f"got {len(positives)} for task {task!r}"
        )

    bk = backend if backend is not None else get_default_backend()
    bk_name = getattr(bk, "name", bk.__class__.__name__)

    fold_results: list[CrossValFold] = []
    for k in range(folds):
        test_rows_k = [task_rows[i] for i in range(len(task_rows)) if i % folds == k]
        train_rows_k = [task_rows[i] for i in range(len(task_rows)) if i % folds != k]

        thr_k = _fit_threshold_on_rows(
            train_rows_k, backend=bk, target_recall=target_recall
        )

        test_scores = [_score_row_with_task(r, bk) for r in test_rows_k]
        tp = fp = fn = tn = 0
        for s in test_scores:
            recovered = s.max_similarity >= thr_k
            if s.should_recover and recovered:
                tp += 1
            elif s.should_recover and not recovered:
                fn += 1
            elif not s.should_recover and recovered:
                fp += 1
            else:
                tn += 1

        pos = tp + fn
        pred_pos = tp + fp
        recall_k = tp / pos if pos else 0.0
        precision_k = tp / pred_pos if pred_pos else 0.0
        f1_k = (
            2.0 * precision_k * recall_k / (precision_k + recall_k)
            if (precision_k + recall_k)
            else 0.0
        )
        fold_results.append(
            CrossValFold(
                fold_index=k,
                n_train=len(train_rows_k),
                n_test=len(test_rows_k),
                threshold=thr_k,
                recall=recall_k,
                precision=precision_k,
                f1=f1_k,
            )
        )

    theta = _fit_threshold_on_rows(task_rows, backend=bk, target_recall=target_recall)

    # CI from fold thresholds (percentile bootstrap over fold estimates).
    fold_thrs = sorted(f.threshold for f in fold_results)
    alpha = 0.05
    lo_idx = min(int(folds * alpha / 2), folds - 1)
    hi_idx = min(int(folds * (1.0 - alpha / 2)), folds - 1)
    ci_lower = min(fold_thrs[lo_idx], theta)
    ci_upper = max(fold_thrs[hi_idx], theta)
    theta_ci = ThresholdCI(
        lower=ci_lower,
        point=theta,
        upper=ci_upper,
        level=0.95,
        n_resamples=folds,
    )

    cf: CalibrationFile | None = None
    if calibration_path is not None:
        cal_path = Path(calibration_path)
        existing_per_task: dict[str, float] = {}
        existing_fallback = 0.0
        existing_notes = notes
        if cal_path.exists():
            try:
                existing_cf = read_calibration_file(cal_path)
                existing_per_task = dict(existing_cf.thresholds.per_task)
                existing_fallback = existing_cf.thresholds.fallback
                if notes is None:
                    existing_notes = existing_cf.notes
            except (CalibrationFileVersionError, ValueError, FileNotFoundError):
                pass
        existing_per_task[task] = theta
        updated_map = TaskThresholdMap(
            per_task=existing_per_task, fallback=existing_fallback
        )
        cf = write_calibration_file(cal_path, updated_map, notes=existing_notes)

    return RecalibrateResult(
        task=task,
        theta=theta,
        theta_ci=theta_ci,
        folds=folds,
        fold_results=fold_results,
        calibration_file=cf,
    )

