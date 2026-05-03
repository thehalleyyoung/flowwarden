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
from typing import Iterable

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
]
