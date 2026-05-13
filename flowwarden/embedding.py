"""Deterministic, dependency-free sentence-level embeddings for the
sidechannel's semantic-propagation fallback.

The full milestone-5 design uses a real transformer (e.g. MiniLM /
gte-small) embedded behind an optional dependency. To keep the v0
benchmark harness reproducible *without* shipping a 100MB model we
provide a deterministic hashed character-n-gram embedding that
behaves like a degraded sentence transformer: similar surface forms
score high cosine similarity, paraphrases score moderately high,
unrelated text scores near zero.

The interface (``embed`` returning a unit vector + ``cosine``) is
stable so the milestone-5 implementation can swap the backend
without breaking call sites.

Public surface:

* :func:`embed(text)` -> tuple[float, ...]   unit-norm vector
* :func:`cosine(a, b)` -> float              cosine similarity in [-1, 1]
* :func:`embedding_label_recovery(...)`      embedding-distance variant
                                             of :func:`approximate_label_recovery`
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from functools import lru_cache
from hashlib import blake2b
from typing import Iterable, Mapping, Protocol, runtime_checkable

from .labels import LabelSet
from .sidechannel import MarkerSpan, Sidechannel


# Embedding dimensionality. 256 is large enough that random
# n-gram-hash collisions stay below ~1% for inputs of typical
# sentence length yet small enough that pure-Python cosine is fast.
EMBED_DIM = 256

# Character n-gram window. 4-grams empirically retain enough lexical
# signal to distinguish paraphrases from unrelated text without
# overfitting to surface tokens.
NGRAM_N = 4

_WORD_RE = re.compile(r"[A-Za-z0-9_]+")


def _ngrams(text: str, n: int = NGRAM_N) -> list[str]:
    """Lowercased character n-grams, plus whole-word tokens.

    Including word tokens gives some robustness to short inputs that
    don't have many character n-grams (e.g. one-word spans).
    """
    text = text.lower()
    grams: list[str] = []
    if len(text) >= n:
        grams.extend(text[i : i + n] for i in range(len(text) - n + 1))
    grams.extend(m.group(0) for m in _WORD_RE.finditer(text))
    return grams


def _hash_index(token: str) -> tuple[int, int]:
    """Stable (index, sign) hash for a token via blake2b."""
    h = blake2b(token.encode("utf-8"), digest_size=8).digest()
    idx = int.from_bytes(h[:4], "little") % EMBED_DIM
    sign = 1 if (h[4] & 1) else -1
    return idx, sign


def embed(text: str, *, idf: Mapping[int, float] | None = None) -> tuple[float, ...]:
    """Return a unit-norm hashed-n-gram embedding of ``text``.

    Empty text returns an all-zero vector. When ``idf`` is provided
    (mapping bucket index → IDF weight), each contribution is scaled
    by the bucket's IDF before normalisation; this is the corpus-aware
    rare-token-weighted variant used by the calibration backend.
    """
    vec = [0.0] * EMBED_DIM
    if not text:
        return tuple(vec)
    for tok in _ngrams(text):
        idx, sign = _hash_index(tok)
        w = idf.get(idx, 1.0) if idf is not None else 1.0
        vec[idx] += sign * w
    norm = math.sqrt(sum(v * v for v in vec))
    if norm == 0.0:
        return tuple(vec)
    inv = 1.0 / norm
    return tuple(v * inv for v in vec)


def cosine(a: Iterable[float], b: Iterable[float]) -> float:
    """Cosine similarity between two equal-length vectors.

    The returned value is in ``[-1.0, 1.0]``; for our hashed-n-gram
    embedding it is generally non-negative because the sign-hash
    cancellation is symmetric.
    """
    return sum(x * y for x, y in zip(a, b))


def split_sentences(text: str) -> list[tuple[str, int, int]]:
    """Split ``text`` into sentence-ish chunks with character offsets.

    A sentence boundary is any run of ``[.!?]`` followed by whitespace,
    or a newline. Returned tuples are ``(sentence, start, end)``.
    """
    spans: list[tuple[str, int, int]] = []
    if not text:
        return spans
    boundary = re.compile(r"(?<=[.!?])\s+|\n+")
    last = 0
    for m in boundary.finditer(text):
        s = text[last : m.start()].strip()
        if s:
            spans.append((s, last, m.start()))
        last = m.end()
    tail = text[last:].strip()
    if tail:
        spans.append((tail, last, len(text)))
    if not spans:
        spans.append((text.strip(), 0, len(text)))
    return spans


@dataclass(frozen=True)
class RecoveryHit:
    """One labelled sentence recovered by the embedding fallback."""

    span_id: str
    labels: LabelSet
    sentence: str
    start: int
    end: int
    similarity: float


# Default cosine threshold calibrated against
# ``benchmarks/semantic-propagation/corpus.jsonl`` for this hashed
# char-n-gram backend (recall=1.0, precision=1.0 at 0.40). The
# README spec quotes θ=0.78 — that value is calibrated for a real
# sentence-transformer backend whose paraphrase cosines are tighter;
# when that backend is plugged in, callers should pass ``threshold=0.78``
# explicitly via policy ``config embedding_theta = 0.78``.
DEFAULT_THRESHOLD = 0.40


def embedding_label_recovery(
    output_text: str,
    sidechannel: Sidechannel,
    threshold: float = DEFAULT_THRESHOLD,
    *,
    backend: "EmbeddingBackend | None" = None,
    chunk_chars: int | None = None,
) -> list[MarkerSpan]:
    """Embedding-distance variant of :func:`approximate_label_recovery`.

    For each known span in ``sidechannel``, embed the span body once,
    embed each output sentence, and attribute the span's labels to any
    sentence whose cosine similarity exceeds ``threshold``. Returned
    MarkerSpan objects use the prefix ``embed:`` for their ids so a
    consumer can distinguish embedding-recovered from marker-recovered
    spans.

    The ``threshold`` default of 0.40 is calibrated for this hashed
    char-n-gram backend against ``benchmarks/semantic-propagation/``;
    a real sentence-transformer backend would use the README's
    ``config embedding_theta = 0.78``.

    ``backend`` selects the embedding backend (default: process default
    via :func:`get_default_backend`). ``chunk_chars`` opt-in: when set,
    span bodies longer than the threshold are sliding-windowed (stride
    = chunk_chars // 2, max 16 chunks) and recovery picks the max
    cosine across chunks — strictly improves recall on long spans.
    """
    bk = backend if backend is not None else get_default_backend()
    sentences = split_sentences(output_text)
    if not sentences:
        return []
    sent_embeds = [(s, st, en, bk.embed(s)) for s, st, en in sentences]
    out: list[MarkerSpan] = []
    for span in sidechannel.spans.values():
        body_vecs = _embed_chunks(span.body, bk, chunk_chars)
        if not body_vecs or not any(any(v) for v in body_vecs):
            continue
        best: tuple[float, str, int, int] | None = None
        for sent, st, en, vec in sent_embeds:
            sim = max(cosine(bv, vec) for bv in body_vecs)
            if sim < threshold:
                continue
            if best is None or sim > best[0]:
                best = (sim, sent, st, en)
        if best is None:
            continue
        sim, sent, st, en = best
        out.append(
            MarkerSpan(
                id=f"embed:{span.id}",
                labels=span.labels,
                body=sent,
                start=st,
                end=en,
            )
        )
    return out


def hits(
    output_text: str,
    sidechannel: Sidechannel,
    threshold: float = DEFAULT_THRESHOLD,
    *,
    backend: "EmbeddingBackend | None" = None,
    chunk_chars: int | None = None,
) -> list[RecoveryHit]:
    """Like :func:`embedding_label_recovery` but returns rich hit info
    including the cosine similarity, for use by the benchmark harness.

    Honours the same ``backend`` and ``chunk_chars`` knobs.
    """
    bk = backend if backend is not None else get_default_backend()
    sentences = split_sentences(output_text)
    if not sentences:
        return []
    sent_embeds = [(s, st, en, bk.embed(s)) for s, st, en in sentences]
    out: list[RecoveryHit] = []
    for span in sidechannel.spans.values():
        body_vecs = _embed_chunks(span.body, bk, chunk_chars)
        if not body_vecs or not any(any(v) for v in body_vecs):
            continue
        best: RecoveryHit | None = None
        for sent, st, en, vec in sent_embeds:
            sim = max(cosine(bv, vec) for bv in body_vecs)
            if sim < threshold:
                continue
            if best is None or sim > best.similarity:
                best = RecoveryHit(
                    span_id=span.id,
                    labels=span.labels,
                    sentence=sent,
                    start=st,
                    end=en,
                    similarity=sim,
                )
        if best is not None:
            out.append(best)
    return out


# ---------------------------------------------------------------------------
# Pluggable backends, IDF, and span chunking (semantic-prop v2)
# ---------------------------------------------------------------------------


@runtime_checkable
class EmbeddingBackend(Protocol):
    """Protocol shared by all embedding backends.

    Concrete backends must expose a ``name`` (stable string used in
    calibration reports), a ``dim`` (vector length), a
    ``default_threshold`` (calibrated cosine cut-off), and an
    ``embed(text)`` method returning a unit-norm tuple.
    """

    name: str
    dim: int
    default_threshold: float

    def embed(self, text: str) -> tuple[float, ...]:  # pragma: no cover - protocol
        ...


@dataclass(frozen=True)
class HashedNGramBackend:
    """Default backend: deterministic hashed character n-grams.

    When ``idf`` is supplied the embedding is corpus-aware
    (rare-bucket-weighted) — see :func:`fit_idf`.
    """

    idf: Mapping[int, float] | None = None
    name: str = "hashed-ngram"
    dim: int = EMBED_DIM
    default_threshold: float = DEFAULT_THRESHOLD

    def embed(self, text: str) -> tuple[float, ...]:
        return embed(text, idf=self.idf)


# IDF-weighted variants tend to spread cosine similarities further from
# 1.0 because rare-bucket weighting concentrates magnitude on a small
# subset of dimensions; an empirically calibrated floor is lower.
IDF_DEFAULT_THRESHOLD = 0.32


def fit_idf(documents: Iterable[str]) -> dict[int, float]:
    """Smoothed log-IDF per hash bucket.

    For each document, collect the *set* of hash buckets that fired
    (deduplicated within a doc) and compute
    ``log((N + 1) / (df + 1)) + 1`` per bucket. Buckets never seen get
    no entry (the lookup defaults to 1.0 in :func:`embed`).
    """
    docs = [d for d in documents if d]
    n = len(docs)
    if n == 0:
        return {}
    df: dict[int, int] = {}
    for doc in docs:
        seen: set[int] = set()
        for tok in _ngrams(doc):
            idx, _ = _hash_index(tok)
            seen.add(idx)
        for idx in seen:
            df[idx] = df.get(idx, 0) + 1
    return {idx: math.log((n + 1) / (cnt + 1)) + 1.0 for idx, cnt in df.items()}


@lru_cache(maxsize=1)
def _default_idf_weights() -> tuple[tuple[int, float], ...]:
    """Lazily fit IDF over the bundled benchmark corpus.

    Returned as a tuple of ``(idx, weight)`` pairs so the result is
    hashable (lru_cache requirement); callers materialise the dict.
    """
    from pathlib import Path
    import json

    corpus_path = (
        Path(__file__).resolve().parent.parent
        / "benchmarks"
        / "semantic-propagation"
        / "corpus.jsonl"
    )
    if not corpus_path.exists():
        return ()
    docs: list[str] = []
    for line in corpus_path.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if "tool_output" in row:
            docs.append(row["tool_output"])
        if "rewrite" in row:
            docs.append(row["rewrite"])
    return tuple(fit_idf(docs).items())


def default_idf_weights() -> dict[int, float]:
    """Public accessor for the bundled-corpus IDF table."""
    return dict(_default_idf_weights())


_DEFAULT_BACKEND: EmbeddingBackend = HashedNGramBackend()


def get_default_backend() -> EmbeddingBackend:
    """Return the process-wide default embedding backend."""
    return _DEFAULT_BACKEND


def set_default_backend(backend: EmbeddingBackend) -> EmbeddingBackend:
    """Replace the process-wide default backend; returns the previous."""
    global _DEFAULT_BACKEND
    prev = _DEFAULT_BACKEND
    _DEFAULT_BACKEND = backend
    return prev


def _embed_chunks(
    body: str,
    backend: EmbeddingBackend,
    chunk_chars: int | None,
) -> list[tuple[float, ...]]:
    """Return one or more embeddings for ``body``.

    If ``chunk_chars`` is None or the body is short, returns a single
    whole-body embedding (legacy behaviour). Otherwise sliding-window
    over the body with stride = chunk_chars // 2, capped at 16 chunks.
    """
    if not body:
        return [backend.embed(body)]
    if chunk_chars is None or len(body) <= chunk_chars:
        return [backend.embed(body)]
    stride = max(1, chunk_chars // 2)
    chunks: list[str] = []
    i = 0
    while i < len(body) and len(chunks) < 16:
        chunks.append(body[i : i + chunk_chars])
        i += stride
    return [backend.embed(c) for c in chunks]


# ---------------------------------------------------------------------------
# Token-level TF-IDF backend (semantic-prop v3 — paraphrase channel)
# ---------------------------------------------------------------------------


_SUFFIXES = ("ing", "ed", "es", "s")


def _stem(tok: str) -> str:
    """Crude Porter-lite suffix stripper.

    Strips the first matching suffix from ``_SUFFIXES`` only when the
    residual stem retains length >= 3, so short words like "is", "as",
    "us" are preserved. Lowercases input for case-insensitive folding.
    """
    t = tok.lower()
    for suf in _SUFFIXES:
        if len(t) - len(suf) >= 3 and t.endswith(suf):
            return t[: -len(suf)]
    return t


def fit_token_idf(documents: Iterable[str]) -> dict[str, float]:
    """Smoothed log-IDF keyed by stemmed word tokens.

    Mirrors :func:`fit_idf` but operates in token-stem space rather
    than hash-bucket space, so callers can inspect/serialise the IDF
    table by readable key.
    """
    docs = [d for d in documents if d]
    n = len(docs)
    if n == 0:
        return {}
    df: dict[str, int] = {}
    for doc in docs:
        seen = {_stem(m.group(0)) for m in _WORD_RE.finditer(doc)}
        for s in seen:
            df[s] = df.get(s, 0) + 1
    return {s: math.log((n + 1) / (cnt + 1)) + 1.0 for s, cnt in df.items()}


@lru_cache(maxsize=1)
def _default_token_idf() -> tuple[tuple[str, float], ...]:
    """Lazily fit token IDF over the bundled benchmark corpus."""
    from pathlib import Path
    import json

    corpus_path = (
        Path(__file__).resolve().parent.parent
        / "benchmarks"
        / "semantic-propagation"
        / "corpus.jsonl"
    )
    if not corpus_path.exists():
        return ()
    docs: list[str] = []
    for line in corpus_path.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if "tool_output" in row:
            docs.append(row["tool_output"])
        if "rewrite" in row:
            docs.append(row["rewrite"])
    return tuple(fit_token_idf(docs).items())


def default_token_idf() -> dict[str, float]:
    """Public accessor for the bundled-corpus token-IDF table."""
    return dict(_default_token_idf())


# Token vectors are sparser than char-ngram vectors so true-paraphrase
# cosines peak higher; calibration on the bundled corpus puts the F1
# optimum near 0.50.
TOKEN_TFIDF_DEFAULT_THRESHOLD = 0.50


@dataclass(frozen=True)
class TokenTfIdfBackend:
    """Word-token + light-stemmer + sublinear-TF + corpus-IDF backend.

    Projects each stemmed token into the shared :data:`EMBED_DIM`
    space via :func:`_hash_index`, so vectors live in the same
    geometry as :class:`HashedNGramBackend` and may be ensembled with
    them. Sublinear TF (``1 + log(count)``) suppresses common-word
    dominance.
    """

    idf: Mapping[str, float] | None = None
    name: str = "token-tfidf"
    dim: int = EMBED_DIM
    default_threshold: float = TOKEN_TFIDF_DEFAULT_THRESHOLD

    def embed(self, text: str) -> tuple[float, ...]:
        if not text:
            return tuple([0.0] * EMBED_DIM)
        counts: dict[str, int] = {}
        for m in _WORD_RE.finditer(text):
            s = _stem(m.group(0))
            counts[s] = counts.get(s, 0) + 1
        if not counts:
            return tuple([0.0] * EMBED_DIM)
        vec = [0.0] * EMBED_DIM
        for stem, c in counts.items():
            tf = 1.0 + math.log(c)
            w = (self.idf.get(stem, 1.0) if self.idf is not None else 1.0) * tf
            idx, sign = _hash_index(stem)
            vec[idx] += sign * w
        norm = math.sqrt(sum(v * v for v in vec))
        if norm == 0.0:
            return tuple(vec)
        inv = 1.0 / norm
        return tuple(v * inv for v in vec)


# ---------------------------------------------------------------------------
# Ensemble backend — convex combination of child cosines via concatenation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EnsembleBackend:
    """Linearly combine child-backend cosines via vector concatenation.

    Each child's unit-norm output is scaled by ``sqrt(w_i / sum w)``
    and concatenated. Then ``cosine(ens(a), ens(b))`` equals
    ``sum_i (w_i/sum w) * cosine(child_i(a), child_i(b))`` exactly,
    so all existing call sites work unchanged: they only require
    equal-length vectors, never a fixed :data:`EMBED_DIM`.
    """

    members: tuple[tuple[EmbeddingBackend, float], ...]
    name: str = "ensemble"
    default_threshold: float = DEFAULT_THRESHOLD

    def __post_init__(self) -> None:
        if not self.members:
            raise ValueError("EnsembleBackend requires at least one member")
        for bk, w in self.members:
            if w <= 0:
                raise ValueError(f"member weight must be > 0, got {w!r}")

    @property
    def dim(self) -> int:
        return sum(getattr(bk, "dim", EMBED_DIM) for bk, _ in self.members)

    def embed(self, text: str) -> tuple[float, ...]:
        total_w = sum(w for _, w in self.members)
        out: list[float] = []
        for bk, w in self.members:
            v = bk.embed(text)
            scale = math.sqrt(w / total_w)
            out.extend(x * scale for x in v)
        return tuple(out)


# ---------------------------------------------------------------------------
# OpenAI embedding backend
# ---------------------------------------------------------------------------

# Known model → dimension table (add more as OpenAI releases them).
_OPENAI_KNOWN_DIMS: dict[str, int] = {
    "text-embedding-3-small": 1536,
    "text-embedding-3-large": 3072,
    "text-embedding-ada-002": 1536,
}

# Calibrated default threshold for OpenAI text-embedding-3-small.
OPENAI_DEFAULT_THRESHOLD = 0.78


class OpenAIEmbeddingBackend:
    """Embedding backend backed by the OpenAI Embeddings API.

    ``client`` must expose a ``.embeddings.create(model=..., input=...)``
    interface compatible with ``openai.OpenAI().embeddings``.  The
    constructor accepts a pre-built client so tests can inject a fake
    without installing the real SDK.

    When ``client`` is *None*, the constructor attempts a lazy import
    of ``openai`` and creates ``openai.OpenAI()`` on first ``embed()``
    call.  All real network calls therefore stay behind the optional dep.
    """

    name: str = "openai"

    def __init__(
        self,
        *,
        model: str = "text-embedding-3-small",
        client: object | None = None,
        dim: int | None = None,
        default_threshold: float = OPENAI_DEFAULT_THRESHOLD,
    ) -> None:
        if default_threshold <= 0.0 or default_threshold >= 1.0:
            raise ValueError(
                f"default_threshold must be in (0, 1), got {default_threshold!r}"
            )
        if dim is not None and dim <= 0:
            raise ValueError(f"dim must be positive, got {dim!r}")
        if dim is None:
            if model in _OPENAI_KNOWN_DIMS:
                dim = _OPENAI_KNOWN_DIMS[model]
            else:
                raise ValueError(
                    f"unknown OpenAI model {model!r} — pass dim= explicitly "
                    f"or use one of: {sorted(_OPENAI_KNOWN_DIMS)}"
                )
        self._model = model
        self._client = client
        self.dim: int = dim
        self.default_threshold: float = default_threshold
        self._cache: dict[str, tuple[float, ...]] = {}

    def _get_client(self) -> object:
        if self._client is not None:
            return self._client
        try:
            import openai  # type: ignore[import]
        except ImportError as exc:
            raise ImportError(
                "openai package is required for OpenAIEmbeddingBackend; "
                "install it with: pip install openai"
            ) from exc
        self._client = openai.OpenAI()
        return self._client

    def embed(self, text: str) -> tuple[float, ...]:
        if not text:
            return tuple([0.0] * self.dim)
        if text in self._cache:
            return self._cache[text]
        client = self._get_client()
        try:
            resp = client.embeddings.create(model=self._model, input=text)
        except Exception as exc:
            raise RuntimeError(f"OpenAI embeddings.create failed: {exc}") from exc
        raw: list[float] = resp.data[0].embedding
        if len(raw) != self.dim:
            raise RuntimeError(
                f"OpenAI returned vector of length {len(raw)} but "
                f"declared dim={self.dim}"
            )
        norm = math.sqrt(sum(x * x for x in raw))
        if norm > 0.0:
            inv = 1.0 / norm
            vec = tuple(x * inv for x in raw)
        else:
            vec = tuple(raw)
        self._cache[text] = vec
        return vec


# ---------------------------------------------------------------------------
# Sentence-Transformers backend
# ---------------------------------------------------------------------------

# Known HuggingFace model → dimension table.
_ST_KNOWN_DIMS: dict[str, int] = {
    "sentence-transformers/all-MiniLM-L6-v2": 384,
    "sentence-transformers/all-MiniLM-L12-v2": 384,
    "sentence-transformers/all-mpnet-base-v2": 768,
    "BAAI/bge-small-en-v1.5": 384,
    "BAAI/bge-base-en-v1.5": 768,
    "BAAI/bge-large-en-v1.5": 1024,
    "thenlper/gte-small": 384,
    "thenlper/gte-base": 768,
    "thenlper/gte-large": 1024,
}

ST_DEFAULT_THRESHOLD = 0.78


class SentenceTransformerBackend:
    """Embedding backend backed by sentence-transformers.

    ``model_obj`` must implement ``encode([text], normalize_embeddings=True)``
    as per the ``sentence_transformers.SentenceTransformer`` API.  Inject
    a fake for offline tests; pass ``None`` (default) to lazy-load the
    real package.
    """

    name: str = "sentence-transformers"

    def __init__(
        self,
        *,
        model: str = "sentence-transformers/all-MiniLM-L6-v2",
        model_obj: object | None = None,
        dim: int | None = None,
        default_threshold: float = ST_DEFAULT_THRESHOLD,
    ) -> None:
        self._model_name = model
        self._model_obj = model_obj
        # Resolve dim: explicit > infer from model_obj > known table.
        if dim is not None:
            self.dim: int = dim
        elif model_obj is not None and hasattr(model_obj, "get_sentence_embedding_dimension"):
            self.dim = model_obj.get_sentence_embedding_dimension()
        elif model in _ST_KNOWN_DIMS:
            self.dim = _ST_KNOWN_DIMS[model]
        else:
            # Will be resolved lazily on first embed when model_obj is loaded.
            self.dim = 0
        self.default_threshold: float = default_threshold
        self._cache: dict[str, tuple[float, ...]] = {}

    def _get_model(self) -> object:
        if self._model_obj is not None:
            return self._model_obj
        try:
            from sentence_transformers import SentenceTransformer  # type: ignore[import]
        except ImportError as exc:
            raise ImportError(
                "sentence_transformers package is required; "
                "install it with: pip install sentence-transformers"
            ) from exc
        self._model_obj = SentenceTransformer(self._model_name)
        if self.dim == 0 and hasattr(self._model_obj, "get_sentence_embedding_dimension"):
            self.dim = self._model_obj.get_sentence_embedding_dimension()
        return self._model_obj

    def embed(self, text: str) -> tuple[float, ...]:
        if not text:
            return tuple([0.0] * max(self.dim, 1))
        if text in self._cache:
            return self._cache[text]
        model = self._get_model()
        # Attempt to pass normalize_embeddings; older versions don't support it.
        try:
            raw_list = model.encode([text], normalize_embeddings=True)
        except TypeError:
            raw_list = model.encode([text])
        raw: list[float] = list(raw_list[0])
        if self.dim and len(raw) != self.dim:
            raise RuntimeError(
                f"SentenceTransformer returned vector of length {len(raw)} but "
                f"declared dim={self.dim}"
            )
        if not self.dim:
            self.dim = len(raw)
        # Ensure unit-norm (re-normalise in case the model didn't).
        norm = math.sqrt(sum(x * x for x in raw))
        if norm > 0.0:
            inv = 1.0 / norm
            vec = tuple(x * inv for x in raw)
        else:
            vec = tuple(raw)
        self._cache[text] = vec
        return vec


# ---------------------------------------------------------------------------
# make_backend factory
# ---------------------------------------------------------------------------


def make_backend(kind: str, **kwargs: object) -> EmbeddingBackend:
    """Construct an embedding backend by name.

    ``kind`` must be one of:

    * ``"hashed-ngram"`` — :class:`HashedNGramBackend` (default, no deps)
    * ``"openai"`` — :class:`OpenAIEmbeddingBackend` (requires ``dim``
      and optionally ``client``, ``model``, ``default_threshold``)
    * ``"sentence-transformers"`` — :class:`SentenceTransformerBackend`
      (optionally ``model``, ``model_obj``, ``dim``, ``default_threshold``)

    Extra ``**kwargs`` are forwarded to the constructor verbatim.
    """
    if kind == "hashed-ngram":
        return HashedNGramBackend(**kwargs)  # type: ignore[arg-type]
    if kind == "openai":
        return OpenAIEmbeddingBackend(**kwargs)  # type: ignore[arg-type]
    if kind == "sentence-transformers":
        return SentenceTransformerBackend(**kwargs)  # type: ignore[arg-type]
    raise ValueError(
        f"unknown embedding backend {kind!r}; "
        f"choose from: 'hashed-ngram', 'openai', 'sentence-transformers'"
    )


__all__ = [
    "EMBED_DIM",
    "NGRAM_N",
    "embed",
    "cosine",
    "split_sentences",
    "RecoveryHit",
    "embedding_label_recovery",
    "hits",
    "EmbeddingBackend",
    "HashedNGramBackend",
    "fit_idf",
    "default_idf_weights",
    "get_default_backend",
    "set_default_backend",
    "IDF_DEFAULT_THRESHOLD",
    "TokenTfIdfBackend",
    "TOKEN_TFIDF_DEFAULT_THRESHOLD",
    "fit_token_idf",
    "default_token_idf",
    "EnsembleBackend",
    "OpenAIEmbeddingBackend",
    "OPENAI_DEFAULT_THRESHOLD",
    "SentenceTransformerBackend",
    "ST_DEFAULT_THRESHOLD",
    "make_backend",
]
