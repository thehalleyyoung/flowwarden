"""Tests for step #7 of COMET_SIGMA_1000.md.

Document the flowwarden/runtime/__init__.py runtime middleware → L1
feature schema in docs/comet_sigma/l1_flowwarden.md.

These tests pin the doc ↔ code coupling: any addition to the
emitter's base-feature list, aggregate library, or window grid must
be reflected in ``docs/comet_sigma/l1_flowwarden.md`` (the canonical
schema reference for L2..L6 consumers).
"""
from __future__ import annotations

from pathlib import Path

import pytest

from flowwarden.comet_sigma.l1_runtime import (
    BASE_FEATURE_NAMES,
    DEFAULT_WINDOWS_SECONDS,
    RuntimeTemporalBasisEmitter,
    _AGGREGATES,
)
from flowwarden.comet_sigma.l1_runtime_projection import (
    AGGREGATE_NAMES,
    STANDARD_WINDOWS,
)


_DOC_PATH = (
    Path(__file__).resolve().parents[2]
    / "docs"
    / "comet_sigma"
    / "l1_flowwarden.md"
)


@pytest.fixture(scope="module")
def doc_text() -> str:
    return _DOC_PATH.read_text(encoding="utf-8")


def test_doc_exists(doc_text: str) -> None:
    assert "Step #7" in doc_text, (
        "docs/comet_sigma/l1_flowwarden.md must contain a Step #7 section "
        "documenting the runtime → L1 feature schema."
    )


def test_doc_enumerates_every_base_feature(doc_text: str) -> None:
    for name in BASE_FEATURE_NAMES:
        assert f"`{name}`" in doc_text, (
            f"Base feature {name!r} must be documented in "
            f"docs/comet_sigma/l1_flowwarden.md (Step #7 schema table)."
        )


def test_doc_enumerates_every_aggregate(doc_text: str) -> None:
    for ag_name, _fn in _AGGREGATES:
        assert f"`{ag_name}`" in doc_text, (
            f"Aggregate {ag_name!r} must be documented in the Step #7 "
            f"aggregate table."
        )
    # Pin the count so adding an aggregate forces a doc update.
    assert AGGREGATE_NAMES == tuple(name for name, _ in _AGGREGATES)


def test_doc_enumerates_every_window_label(doc_text: str) -> None:
    for spec in STANDARD_WINDOWS:
        assert f"`{spec.label}`" in doc_text, (
            f"Window label {spec.label!r} must appear in the Step #7 "
            f"window-grid table."
        )


def test_doc_documents_schema_identity(doc_text: str) -> None:
    must_have = (
        "flowwarden_runtime_l1_temporal_basis_v1",
        "flowwarden.runtime.temporal_basis",
        "src_sha256",
        "feat_<base>_<aggregate>_w<width>s",
        "COMET_SIGMA_L1_TEMPORAL",
    )
    for token in must_have:
        assert token in doc_text, (
            f"Step #7 schema doc must mention {token!r} so downstream "
            f"L2..L6 consumers can locate the contract."
        )


def test_doc_advertises_correct_dense_cardinality(doc_text: str) -> None:
    """The doc claims a fixed dense cardinality — verify it matches code."""
    expected = (
        len(BASE_FEATURE_NAMES) * len(DEFAULT_WINDOWS_SECONDS) * len(_AGGREGATES)
    )
    # Rendered as **NNN** in the doc to make miscounts obvious in review.
    assert f"**{expected}**" in doc_text, (
        f"Step #7 doc must state the dense feature cardinality "
        f"({expected}); update the materialised-feature-set section."
    )

    # And the live emitter must agree.
    emitter = RuntimeTemporalBasisEmitter()
    assert len(emitter.feature_vector(now=0.0)) == expected
