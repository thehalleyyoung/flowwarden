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

import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Mapping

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
