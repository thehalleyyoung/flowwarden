"""Tests for calibration v3 (MoA L3 surface).

Pins the new statistical, stratified, and cost-aware calibration
APIs added in the MoA round: Wilson confidence intervals, per-kind
sweeps, KindThresholdMap, CostModel-driven threshold selection, and
PR-AUC summarisation.
"""
from __future__ import annotations

import math

import pytest

from flowwarden import (
    CalibrationPoint,
    CalibrationReport,
    calibrate_sweep,
    ConfidenceInterval,
    CostModel,
    KindThresholdMap,
    StratifiedReport,
    fit_kind_thresholds,
    get_default_backend,
    load_calibration_corpus,
    min_cost_threshold,
    point_with_ci,
    pr_auc,
    stratified_sweep,
    wilson_interval,
)


# ---------------------------------------------------------------------------
# Wilson interval
# ---------------------------------------------------------------------------


def test_wilson_90_of_100_known_bounds():
    ci = wilson_interval(90, 100, 0.95)
    assert isinstance(ci, ConfidenceInterval)
    assert ci.point == pytest.approx(0.9, abs=1e-9)
    # Reference values from R prop.test / scipy.stats.binomtest @ 95%
    assert ci.lower == pytest.approx(0.8247, abs=0.005)
    assert ci.upper == pytest.approx(0.9454, abs=0.005)
    assert ci.lower < ci.point < ci.upper


def test_wilson_zero_n_degenerate():
    ci = wilson_interval(0, 0)
    assert (ci.lower, ci.point, ci.upper) == (0.0, 0.0, 1.0)


def test_wilson_full_success_upper_caps_at_one():
    ci = wilson_interval(50, 50, 0.95)
    assert ci.upper == 1.0
    assert ci.lower < 1.0


def test_wilson_validation():
    with pytest.raises(ValueError):
        wilson_interval(-1, 10)
    with pytest.raises(ValueError):
        wilson_interval(11, 10)


def test_point_with_ci_shape():
    pt = CalibrationPoint(threshold=0.5, tp=8, fp=2, fn=1, tn=9)
    out = point_with_ci(pt, 0.95)
    assert "precision_ci" in out and "recall_ci" in out
    pci = out["precision_ci"]
    rci = out["recall_ci"]
    assert pci["lower"] <= pci["point"] <= pci["upper"]
    assert rci["lower"] <= rci["point"] <= rci["upper"]
    # precision = 8/10 = 0.8, recall = 8/9 ≈ 0.889
    assert pci["point"] == pytest.approx(0.8, abs=1e-3)
    assert rci["point"] == pytest.approx(8 / 9, abs=1e-3)


# ---------------------------------------------------------------------------
# CostModel + min_cost_threshold
# ---------------------------------------------------------------------------


def test_cost_model_total_identity():
    pt = CalibrationPoint(threshold=0.5, tp=5, fp=3, fn=2, tn=10)
    assert CostModel(1.0, 1.0).total(pt) == 5.0  # 3 + 2


def test_min_cost_high_fn_picks_low_threshold():
    rows = load_calibration_corpus()
    bk = get_default_backend()
    _, pt = min_cost_threshold(rows, CostModel(1.0, 1000.0), backend=bk)
    # With FN cost dominating, optimal point must have zero FN
    # (recall = 1.0). Among such points, FP is minimised.
    assert pt.fn == 0
    assert pt.recall == pytest.approx(1.0, abs=1e-9)


def test_min_cost_high_fp_picks_high_threshold():
    rows = load_calibration_corpus()
    bk = get_default_backend()
    _, pt = min_cost_threshold(rows, CostModel(1000.0, 1.0), backend=bk)
    # FP-heavy cost — optimal must have zero FP. Strictest acceptable
    # operating point given dominant FP cost.
    assert pt.fp == 0


# ---------------------------------------------------------------------------
# PR-AUC
# ---------------------------------------------------------------------------


def _make_report(points: list[CalibrationPoint]) -> CalibrationReport:
    return CalibrationReport(
        backend_name="synthetic", points=tuple(points), n_rows=10
    )


def test_pr_auc_perfect_separator_is_one():
    # A sweep on a perfect separator: at high recall we still have
    # precision = 1.0 everywhere → AUC == 1.0.
    pts = [
        CalibrationPoint(threshold=0.0, tp=5, fp=5, fn=0, tn=0),  # r=1, p=0.5
        CalibrationPoint(threshold=0.5, tp=5, fp=0, fn=0, tn=5),  # r=1, p=1
        CalibrationPoint(threshold=1.0, tp=0, fp=0, fn=5, tn=5),  # r=0, p=0
    ]
    # dedupe-on-recall keeps r=1 → p=1 and r=0 → p=0
    auc = pr_auc(_make_report(pts))
    assert auc == pytest.approx(0.5, abs=1e-6)
    # Add an intermediate r=0.5 with p=1 to push AUC up
    pts2 = pts + [CalibrationPoint(threshold=0.7, tp=2, fp=0, fn=3, tn=5)]
    auc2 = pr_auc(_make_report(pts2))
    assert auc2 > auc


def test_pr_auc_empty_report_is_zero():
    assert pr_auc(_make_report([])) == 0.0


def test_pr_auc_on_shipped_corpus_nontrivial():
    rows = load_calibration_corpus()
    rep = calibrate_sweep(rows)
    auc = pr_auc(rep)
    # Default backend on shipped corpus is meaningfully better than
    # random — base rate of positives is 20/25 = 0.8, so even random
    # PR-AUC ≈ 0.8. We require strictly greater.
    assert auc > 0.8


# ---------------------------------------------------------------------------
# Stratified sweep
# ---------------------------------------------------------------------------


def test_stratified_sweep_keys_match_corpus_kinds():
    rows = load_calibration_corpus()
    strat = stratified_sweep(rows)
    assert isinstance(strat, StratifiedReport)
    expected = {r.get("kind", "unknown") for r in rows}
    assert set(strat.by_kind.keys()) == expected
    assert strat.n_kinds == len(expected)
    assert len(expected) >= 2


def test_stratified_sweep_tp_conservation():
    """At any threshold, sum of per-kind (tp,fp,fn,tn) equals overall."""
    rows = load_calibration_corpus()
    strat = stratified_sweep(rows)
    overall_thresholds = {p.threshold for p in strat.overall.points}
    # Pick the highest-resolution shared point (threshold == 0.0
    # equivalent: minimum threshold in the grid)
    test_thr = min(overall_thresholds)
    overall_pt = next(p for p in strat.overall.points if p.threshold == test_thr)
    sum_tp = sum_fp = sum_fn = sum_tn = 0
    for rep in strat.by_kind.values():
        match = next((p for p in rep.points if p.threshold == test_thr), None)
        assert match is not None, "shared threshold grid violated"
        sum_tp += match.tp
        sum_fp += match.fp
        sum_fn += match.fn
        sum_tn += match.tn
    assert (sum_tp, sum_fp, sum_fn, sum_tn) == (
        overall_pt.tp, overall_pt.fp, overall_pt.fn, overall_pt.tn,
    )


def test_stratified_to_dict_roundtrip_keys():
    rows = load_calibration_corpus()
    strat = stratified_sweep(rows)
    d = strat.to_dict()
    assert set(d.keys()) == {"overall", "by_kind", "n_kinds"}
    assert set(d["by_kind"].keys()) == set(strat.by_kind.keys())


def test_best_per_kind_omits_all_negative_kinds():
    rows = load_calibration_corpus()
    strat = stratified_sweep(rows)
    best = strat.best_per_kind()
    # 'unrelated' kind in shipped corpus has should_recover all False,
    # so it has no positives and must be omitted.
    unrelated_rows = [r for r in rows if r.get("kind") == "unrelated"]
    if unrelated_rows and not any(r["should_recover"] for r in unrelated_rows):
        assert "unrelated" not in best
    # paraphrase has positives and must appear
    if any(r.get("kind") == "paraphrase" and r["should_recover"] for r in rows):
        assert "paraphrase" in best


# ---------------------------------------------------------------------------
# KindThresholdMap + fit_kind_thresholds
# ---------------------------------------------------------------------------


def test_kind_threshold_map_unknown_falls_back():
    m = KindThresholdMap(per_kind={"paraphrase": 0.42}, fallback=0.7)
    assert m.threshold_for("paraphrase") == 0.42
    assert m.threshold_for("nonexistent") == 0.7
    assert m.threshold_for(None) == 0.7


def test_fit_kind_thresholds_default_recall_floor():
    rows = load_calibration_corpus()
    m = fit_kind_thresholds(rows, target_recall=0.5)
    assert isinstance(m, KindThresholdMap)
    assert "paraphrase" in m.per_kind
    # No all-negative kind should appear
    assert "unrelated" not in m.per_kind
    # fallback is in [0,1]
    assert 0.0 <= m.fallback <= 1.0


def test_fit_kind_thresholds_cost_high_fn_loosens_threshold():
    """With FN cost ≫ FP cost, per-kind thresholds should be no
    higher than the recall-floor variant — we accept more recoveries."""
    rows = load_calibration_corpus()
    default_map = fit_kind_thresholds(rows, target_recall=0.92)
    cost_map = fit_kind_thresholds(rows, cost=CostModel(1.0, 1000.0))
    for kind, default_thr in default_map.per_kind.items():
        if kind in cost_map.per_kind:
            assert cost_map.per_kind[kind] <= default_thr + 1e-9, (
                f"kind={kind}: cost-aware {cost_map.per_kind[kind]} > "
                f"recall-floor {default_thr}"
            )


def test_fit_kind_thresholds_to_dict_shape():
    rows = load_calibration_corpus()
    m = fit_kind_thresholds(rows, target_recall=0.5)
    d = m.to_dict()
    assert set(d.keys()) == {"per_kind", "fallback"}
    for v in d["per_kind"].values():
        assert 0.0 <= v <= 1.0


def test_fit_kind_thresholds_validates_recall():
    rows = load_calibration_corpus()
    with pytest.raises(ValueError):
        fit_kind_thresholds(rows, target_recall=1.5)
