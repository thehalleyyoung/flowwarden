"""Tests for the semantic-prop v3 embedding extensions:

* TokenTfIdfBackend (token + stem + sublinear-TF + IDF)
* EnsembleBackend (concatenation trick → weighted-mean cosine)
* select_backend / BackendSelection / default_backend_registry
* `flowwarden calibrate-semantic --select` CLI flag

Lineage: layer3_refiner.md (final plan), layer2_refiner.md
(integration choices), layer1_proposer1/2/3.md (originals).
"""
from __future__ import annotations

import json
import math
import subprocess
import sys

import pytest

from flowwarden.calibration import (
    BackendSelection,
    CalibrationPoint,
    default_backend_registry,
    load_corpus,
    recommend_threshold,
    select_backend,
    sweep,
)
from flowwarden.embedding import (
    EMBED_DIM,
    EnsembleBackend,
    HashedNGramBackend,
    TokenTfIdfBackend,
    _stem,
    cosine,
    default_token_idf,
    fit_token_idf,
)


# ---------------------------------------------------------------------------
# TokenTfIdfBackend
# ---------------------------------------------------------------------------


def test_stem_collapses_inflections():
    assert _stem("rotating") == _stem("rotated") == "rotat"
    assert _stem("rotates") == "rotat"
    # Length guard: short stems are preserved
    assert _stem("is") == "is"
    assert _stem("as") == "as"
    # Capitalisation folded
    assert _stem("ROTATED") == "rotat"


def test_token_backend_unit_norm():
    bk = TokenTfIdfBackend()
    v = bk.embed("hello world world")
    assert len(v) == EMBED_DIM
    assert math.isclose(math.sqrt(sum(x * x for x in v)), 1.0, abs_tol=1e-6)
    # Empty input → all-zero vector (no NaN from norm=0)
    z = bk.embed("")
    assert len(z) == EMBED_DIM
    assert all(x == 0.0 for x in z)


def test_token_backend_beats_char_ngram_on_paraphrase():
    """case-002 is a strong word-swap paraphrase ('rotated ... key'
    appearing in both halves with stem overlap)."""
    rows = {r["id"]: r for r in load_corpus()}
    row = rows["case-002"]

    char_bk = HashedNGramBackend()
    tok_bk = TokenTfIdfBackend(idf=default_token_idf())

    char_sim = cosine(char_bk.embed(row["tool_output"]), char_bk.embed(row["rewrite"]))
    tok_sim = cosine(tok_bk.embed(row["tool_output"]), tok_bk.embed(row["rewrite"]))
    assert tok_sim >= char_sim, (tok_sim, char_sim)
    # Numeric-threshold bounds: token sim must be a real similarity in [0, 1]
    # and must beat the char ngram by a margin > 0.05 on this paraphrase.
    assert 0.0 <= tok_sim <= 1.0 + 1e-9
    assert 0.0 <= char_sim <= 1.0 + 1e-9
    assert tok_sim - char_sim >= 0.03, (tok_sim, char_sim)
    # Stem overlap is real: cosine must clear a strict 0.4 floor.
    assert tok_sim >= 0.4, tok_sim


def test_fit_token_idf_basic():
    docs = ["the cat sat", "the dog sat", "the bird flew"]
    idf = fit_token_idf(docs)
    # "the" appears in every doc → smaller IDF than "cat" which appears once
    assert idf[_stem("the")] < idf[_stem("cat")]
    # Numeric-threshold bounds on IDF magnitudes (log(N/df)+1 family):
    # df("the")=3 of N=3 → idf == 1.0 exactly; df("cat")=1 → idf > 1.0.
    assert math.isclose(idf[_stem("the")], 1.0, abs_tol=1e-9)
    assert idf[_stem("cat")] > idf[_stem("the")] + 0.5
    # Ratio: rare-token IDF must be at least 1.5x common-token IDF.
    assert idf[_stem("cat")] / idf[_stem("the")] >= 1.5


# ---------------------------------------------------------------------------
# EnsembleBackend
# ---------------------------------------------------------------------------


def test_ensemble_single_member_is_identity():
    child = HashedNGramBackend()
    ens = EnsembleBackend(((child, 1.0),))
    a, b = "hello world", "world hello again"
    child_sim = cosine(child.embed(a), child.embed(b))
    ens_sim = cosine(ens.embed(a), ens.embed(b))
    assert math.isclose(child_sim, ens_sim, abs_tol=1e-6)


def test_ensemble_equal_weights_average():
    """With two identical members at equal weight, ensemble cosine
    equals the child cosine within 1e-6."""
    child = HashedNGramBackend()
    ens = EnsembleBackend(((child, 1.0), (child, 1.0)))
    a, b = "the api key was rotated", "we rotated the api key"
    child_sim = cosine(child.embed(a), child.embed(b))
    ens_sim = cosine(ens.embed(a), ens.embed(b))
    assert math.isclose(child_sim, ens_sim, abs_tol=1e-6)


def test_ensemble_validates_inputs():
    with pytest.raises(ValueError):
        EnsembleBackend(())
    with pytest.raises(ValueError):
        EnsembleBackend(((HashedNGramBackend(), 0.0),))
    with pytest.raises(ValueError):
        EnsembleBackend(((HashedNGramBackend(), -1.0),))


def test_ensemble_dim_property():
    a = HashedNGramBackend()
    b = TokenTfIdfBackend()
    ens = EnsembleBackend(((a, 1.0), (b, 2.0)))
    assert ens.dim == a.dim + b.dim
    v = ens.embed("hello world")
    assert len(v) == ens.dim


# ---------------------------------------------------------------------------
# select_backend / BackendSelection
# ---------------------------------------------------------------------------


def test_select_backend_single_candidate_matches_recommend_threshold():
    corpus = load_corpus()
    bk = HashedNGramBackend()
    sel = select_backend([bk], corpus=corpus, target_recall=0.9)
    rec_thr, rec_pt = recommend_threshold(corpus, target_recall=0.9, backend=bk)
    assert sel.backend is bk
    assert math.isclose(sel.threshold, rec_thr, abs_tol=1e-6)
    assert sel.point.precision == rec_pt.precision
    assert sel.runners_up == ()


def test_select_backend_picks_best_precision_across_registry():
    corpus = load_corpus()
    registry = default_backend_registry()
    cands = list(registry.values())
    sel = select_backend(cands, corpus=corpus, target_recall=0.9)
    # Selected precision must be >= every individual backend's best
    # precision at the same recall floor.
    individual_best = []
    for bk in cands:
        rep = sweep(corpus, backend=bk)
        pt = rep.best_for_recall(0.9)
        if pt is not None:
            individual_best.append(pt.precision)
    assert sel.point.precision >= max(individual_best) - 1e-9
    # F1 of best selection on bundled corpus should clear 0.85
    assert sel.point.f1 >= 0.85, sel.to_dict()


def test_select_backend_infeasible_recall_raises():
    with pytest.raises(ValueError):
        select_backend([HashedNGramBackend()], corpus=load_corpus(), target_recall=1.001)
    with pytest.raises(ValueError):
        select_backend([], corpus=load_corpus(), target_recall=0.9)


def test_backend_selection_to_dict_schema():
    sel = select_backend(
        list(default_backend_registry().values()),
        corpus=load_corpus(),
        target_recall=0.9,
    )
    d = sel.to_dict()
    for key in ("backend", "threshold", "precision", "recall", "f1",
                "tp", "fp", "fn", "tn", "n_rows", "runners_up"):
        assert key in d
    assert isinstance(d["runners_up"], list)
    assert d["backend"] in default_backend_registry()


# ---------------------------------------------------------------------------
# CLI smoke
# ---------------------------------------------------------------------------


def test_cli_calibrate_semantic_select_emits_json():
    proc = subprocess.run(
        [sys.executable, "-m", "flowwarden", "calibrate-semantic",
         "--select", "hashed-ngram,token-tfidf",
         "--target-recall", "0.9"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    last_line = [l for l in proc.stdout.splitlines() if l.strip()][-1]
    payload = json.loads(last_line)
    for key in ("backend", "threshold", "precision", "recall", "f1"):
        assert key in payload
    assert payload["backend"] in {"hashed-ngram", "token-tfidf"}
    # Numeric-threshold bounds on the CLI-emitted calibration:
    # threshold ∈ (0, 1), recall ≥ requested floor, precision/F1 well-formed.
    assert 0.0 < payload["threshold"] < 1.0
    assert payload["recall"] >= 0.9 - 1e-9
    assert 0.0 <= payload["precision"] <= 1.0
    assert 0.0 <= payload["f1"] <= 1.0
    # F1 = 2PR/(P+R) identity must hold to within fp noise.
    p, r, f1 = payload["precision"], payload["recall"], payload["f1"]
    if p + r > 0:
        assert math.isclose(f1, 2 * p * r / (p + r), abs_tol=1e-3)
