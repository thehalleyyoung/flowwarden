"""Tests for step-69 configurable embedding backends.

The deterministic ``HashedNGramBackend`` is exercised exhaustively
elsewhere; this file covers the OpenAI and sentence-transformers
backends. Both lazy-import their heavy third-party SDK on first
``embed()`` call, so we never require the SDK to be installed: each
test injects a duck-typed fake client/model object.
"""
from __future__ import annotations

import math
from dataclasses import dataclass

import pytest

from flowwarden.embedding import (
    EmbeddingBackend,
    HashedNGramBackend,
    OpenAIEmbeddingBackend,
    SentenceTransformerBackend,
    cosine,
    embedding_label_recovery,
    make_backend,
    set_default_backend,
)
from flowwarden.labels import LabelSet
from flowwarden.sidechannel import Sidechannel


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------


@dataclass
class _FakeOAIEmbedding:
    embedding: list[float]


@dataclass
class _FakeOAIData:
    data: list[_FakeOAIEmbedding]


class _FakeOAIEmbeddings:
    """Stand-in for ``openai.OpenAI().embeddings``.

    Returns a deterministic vector of length ``dim`` derived from the
    input string so cosine relationships are meaningful.
    """

    def __init__(self, dim: int = 1536) -> None:
        self.dim = dim
        self.calls: list[tuple[str, str]] = []

    def create(self, *, model: str, input: str) -> _FakeOAIData:  # noqa: A002
        self.calls.append((model, input))
        # Deterministic pseudo-embedding: one bucket per word, sign by parity.
        vec = [0.0] * self.dim
        for i, ch in enumerate(input):
            vec[(ord(ch) * 13 + i) % self.dim] += 1.0 if (i % 2 == 0) else -1.0
        return _FakeOAIData(data=[_FakeOAIEmbedding(embedding=vec)])


class _FakeOAIClient:
    def __init__(self, dim: int = 1536) -> None:
        self.embeddings = _FakeOAIEmbeddings(dim=dim)


class _FakeST:
    """Stand-in for ``sentence_transformers.SentenceTransformer``.

    Implements ``encode([text], normalize_embeddings=True)`` returning
    a list-of-lists deterministic embedding.
    """

    def __init__(self, dim: int = 16) -> None:
        self._dim = dim
        self.calls: list[list[str]] = []

    def get_sentence_embedding_dimension(self) -> int:
        return self._dim

    def encode(self, texts, normalize_embeddings: bool = True):  # type: ignore[no-untyped-def]
        self.calls.append(list(texts))
        out = []
        for t in texts:
            v = [0.0] * self._dim
            for i, ch in enumerate(t):
                v[(ord(ch) + i) % self._dim] += 1.0
            if normalize_embeddings:
                n = math.sqrt(sum(x * x for x in v)) or 1.0
                v = [x / n for x in v]
            out.append(v)
        return out


# ---------------------------------------------------------------------------
# OpenAIEmbeddingBackend
# ---------------------------------------------------------------------------


def test_openai_backend_protocol_conforms():
    bk = OpenAIEmbeddingBackend(client=_FakeOAIClient(dim=8), dim=8)
    assert isinstance(bk, EmbeddingBackend)
    assert bk.name == "openai"
    assert bk.dim == 8
    assert 0.0 < bk.default_threshold < 1.0


def test_openai_backend_default_dim_from_known_model():
    bk = OpenAIEmbeddingBackend(
        model="text-embedding-3-small", client=_FakeOAIClient(dim=1536)
    )
    assert bk.dim == 1536
    bk2 = OpenAIEmbeddingBackend(
        model="text-embedding-3-large", client=_FakeOAIClient(dim=3072)
    )
    assert bk2.dim == 3072


def test_openai_backend_unknown_model_requires_dim():
    with pytest.raises(ValueError, match="unknown OpenAI"):
        OpenAIEmbeddingBackend(model="not-a-real-model")
    bk = OpenAIEmbeddingBackend(
        model="custom-embed", client=_FakeOAIClient(dim=64), dim=64
    )
    assert bk.dim == 64


def test_openai_backend_returns_unit_norm():
    bk = OpenAIEmbeddingBackend(client=_FakeOAIClient(dim=32), dim=32)
    v = bk.embed("hello world")
    assert len(v) == 32
    assert math.isclose(math.sqrt(sum(x * x for x in v)), 1.0, abs_tol=1e-9)


def test_openai_backend_caches_repeated_calls():
    client = _FakeOAIClient(dim=16)
    bk = OpenAIEmbeddingBackend(client=client, dim=16)
    bk.embed("alpha")
    bk.embed("alpha")
    bk.embed("beta")
    bk.embed("alpha")
    assert len(client.embeddings.calls) == 2  # alpha + beta only


def test_openai_backend_empty_text_returns_zero_vector_without_api_call():
    client = _FakeOAIClient(dim=8)
    bk = OpenAIEmbeddingBackend(client=client, dim=8)
    v = bk.embed("")
    assert v == tuple([0.0] * 8)
    assert client.embeddings.calls == []


def test_openai_backend_validates_dim_mismatch():
    # Client returns a 4-vector but backend says dim=8 — must raise.
    bad_client = _FakeOAIClient(dim=4)
    bk = OpenAIEmbeddingBackend(client=bad_client, dim=8)
    with pytest.raises(RuntimeError, match="declared dim=8"):
        bk.embed("oops")


def test_openai_backend_wraps_api_errors():
    class _BoomClient:
        class _E:
            def create(self, **_):
                raise OSError("connection refused")
        embeddings = _E()

    bk = OpenAIEmbeddingBackend(client=_BoomClient(), dim=8)
    with pytest.raises(RuntimeError, match="OpenAI embeddings.create failed"):
        bk.embed("anything")


def test_openai_backend_threshold_validation():
    with pytest.raises(ValueError, match="default_threshold"):
        OpenAIEmbeddingBackend(
            client=_FakeOAIClient(dim=8), dim=8, default_threshold=1.5
        )
    with pytest.raises(ValueError, match="dim must be positive"):
        OpenAIEmbeddingBackend(
            client=_FakeOAIClient(dim=8),
            dim=-1,
            default_threshold=0.5,
            model="custom",
        )


def test_openai_backend_passes_model_to_api():
    client = _FakeOAIClient(dim=1536)
    bk = OpenAIEmbeddingBackend(client=client, model="text-embedding-3-small")
    bk.embed("payload")
    assert client.embeddings.calls == [("text-embedding-3-small", "payload")]


# ---------------------------------------------------------------------------
# SentenceTransformerBackend
# ---------------------------------------------------------------------------


def test_st_backend_protocol_conforms():
    bk = SentenceTransformerBackend(model_obj=_FakeST(dim=8), dim=8)
    assert isinstance(bk, EmbeddingBackend)
    assert bk.name == "sentence-transformers"
    assert bk.dim == 8
    assert 0.0 < bk.default_threshold < 1.0


def test_st_backend_dim_inferred_from_known_model():
    bk = SentenceTransformerBackend(
        model="sentence-transformers/all-MiniLM-L6-v2",
        model_obj=_FakeST(dim=384),
    )
    assert bk.dim == 384


def test_st_backend_dim_inferred_from_model_obj():
    fake = _FakeST(dim=42)
    bk = SentenceTransformerBackend(model="something/custom", model_obj=fake)
    assert bk.dim == 42


def test_st_backend_returns_unit_norm():
    bk = SentenceTransformerBackend(model_obj=_FakeST(dim=24), dim=24)
    v = bk.embed("the quick brown fox")
    assert len(v) == 24
    assert math.isclose(math.sqrt(sum(x * x for x in v)), 1.0, abs_tol=1e-9)


def test_st_backend_caches_repeated_calls():
    fake = _FakeST(dim=16)
    bk = SentenceTransformerBackend(model_obj=fake, dim=16)
    bk.embed("alpha")
    bk.embed("alpha")
    bk.embed("beta")
    assert len(fake.calls) == 2


def test_st_backend_empty_text_returns_zero():
    fake = _FakeST(dim=8)
    bk = SentenceTransformerBackend(model_obj=fake, dim=8)
    v = bk.embed("")
    assert v == tuple([0.0] * 8)
    assert fake.calls == []


def test_st_backend_falls_back_when_kwarg_unsupported():
    """Older sentence-transformers don't accept normalize_embeddings;
    the backend should still produce a unit-norm vector."""

    class _OldST:
        _dim = 8

        def get_sentence_embedding_dimension(self) -> int:
            return self._dim

        def encode(self, texts):  # noqa: ANN001 - intentionally no kwargs
            return [[1.0] + [0.0] * (self._dim - 1) for _ in texts]

    bk = SentenceTransformerBackend(model_obj=_OldST(), dim=8)
    v = bk.embed("text")
    assert math.isclose(math.sqrt(sum(x * x for x in v)), 1.0, abs_tol=1e-9)


def test_st_backend_dim_mismatch_raises():
    fake = _FakeST(dim=4)
    bk = SentenceTransformerBackend(model_obj=fake, dim=8)
    with pytest.raises(RuntimeError, match="declared dim=8"):
        bk.embed("oops")


# ---------------------------------------------------------------------------
# make_backend factory
# ---------------------------------------------------------------------------


def test_make_backend_hashed_ngram():
    bk = make_backend("hashed-ngram")
    assert isinstance(bk, HashedNGramBackend)


def test_make_backend_openai_with_injected_client():
    bk = make_backend("openai", client=_FakeOAIClient(dim=8), dim=8)
    assert isinstance(bk, OpenAIEmbeddingBackend)
    assert bk.dim == 8


def test_make_backend_sentence_transformers_with_injected_model():
    bk = make_backend(
        "sentence-transformers",
        model_obj=_FakeST(dim=16),
        model="something/custom",
    )
    assert isinstance(bk, SentenceTransformerBackend)
    assert bk.dim == 16


def test_make_backend_unknown_kind():
    with pytest.raises(ValueError, match="unknown embedding backend"):
        make_backend("not-a-backend")


# ---------------------------------------------------------------------------
# Lazy-import behaviour: importing flowwarden.embedding must NOT require
# either openai or sentence_transformers.
# ---------------------------------------------------------------------------


def test_module_does_not_import_openai_at_module_load():
    import sys

    # If a previous test (or env) imported openai, this assertion isn't
    # meaningful; only assert when openai isn't already imported.
    if "openai" in sys.modules:
        pytest.skip("openai already loaded by another test/path")
    # Re-import flowwarden.embedding fresh and ensure it didn't pull
    # in the optional dep.
    import importlib

    import flowwarden.embedding as emb

    importlib.reload(emb)
    assert "openai" not in sys.modules


def test_module_does_not_import_sentence_transformers_at_module_load():
    import sys

    if "sentence_transformers" in sys.modules:
        pytest.skip("sentence_transformers already loaded")
    import importlib

    import flowwarden.embedding as emb

    importlib.reload(emb)
    assert "sentence_transformers" not in sys.modules


# ---------------------------------------------------------------------------
# Integration: use a configurable backend with embedding_label_recovery
# ---------------------------------------------------------------------------


def test_recovery_uses_injected_backend():
    """End-to-end: feed embedding_label_recovery a backend whose
    cosine geometry we control via the fake, and verify a span is
    recovered when the threshold is set below the fake similarity."""
    from flowwarden.labels import Label
    from flowwarden.sidechannel import MarkerSpan

    sc = Sidechannel()
    labels = LabelSet({Label.from_str("pii[level=secret]")})
    sc.register(MarkerSpan(id="s1", labels=labels, body="the api key was rotated last tuesday"))

    bk = OpenAIEmbeddingBackend(client=_FakeOAIClient(dim=64), dim=64)
    out_text = "the api key was rotated last tuesday"
    spans = embedding_label_recovery(out_text, sc, threshold=0.0, backend=bk)
    assert len(spans) == 1
    assert spans[0].labels == labels
    assert spans[0].id.startswith("embed:")


def test_set_default_backend_restores():
    """set_default_backend must be reversible."""
    sentinel = HashedNGramBackend(name="sentinel")
    prev = set_default_backend(sentinel)
    try:
        from flowwarden.embedding import get_default_backend

        assert get_default_backend() is sentinel
    finally:
        set_default_backend(prev)
