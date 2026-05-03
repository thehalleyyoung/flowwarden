# Layer-3 refiner — final, executable plan

I keep L2's structure and resolve the open risks L2 deferred to me.
Lineage from prior layers cited inline.

## File-by-file change set

### `flowwarden/embedding.py` (additions only, no breaking changes)

**A. Token-level TF-IDF backend (from P1, refined by L2)**

```python
_SUFFIXES = ("ing", "ed", "es", "s")  # try in order; strip first match

def _stem(tok: str) -> str:
    """Crude Porter-lite suffix stripper.

    Only strips if the residual has length >= 3, to keep "is"/"as"
    intact and avoid degenerate empty stems.
    """
    t = tok.lower()
    for suf in _SUFFIXES:
        if len(t) - len(suf) >= 3 and t.endswith(suf):
            return t[: -len(suf)]
    return t


def fit_token_idf(documents: Iterable[str]) -> dict[str, float]:
    """Smoothed log-IDF over stemmed word tokens."""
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
    # Same loader shape as _default_idf_weights but over tokens.
    ...

def default_token_idf() -> dict[str, float]:
    return dict(_default_token_idf())


@dataclass(frozen=True)
class TokenTfIdfBackend:
    idf: Mapping[str, float] | None = None
    name: str = "token-tfidf"
    dim: int = EMBED_DIM
    default_threshold: float = 0.50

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
            tf = 1.0 + math.log(c)        # sublinear TF
            w = (self.idf.get(stem, 1.0) if self.idf is not None else 1.0) * tf
            idx, sign = _hash_index(stem)
            vec[idx] += sign * w
        norm = math.sqrt(sum(v * v for v in vec))
        if norm == 0.0:
            return tuple(vec)
        inv = 1.0 / norm
        return tuple(v * inv for v in vec)
```

**B. Ensemble backend (from P2, refined by L2)**

```python
@dataclass(frozen=True)
class EnsembleBackend:
    members: tuple[tuple[EmbeddingBackend, float], ...]
    name: str = "ensemble"
    default_threshold: float = 0.40

    def __post_init__(self) -> None:
        if not self.members:
            raise ValueError("EnsembleBackend requires >=1 member")
        for bk, w in self.members:
            if w <= 0:
                raise ValueError(f"member weight must be > 0, got {w}")

    @property
    def dim(self) -> int:
        return sum(getattr(bk, "dim", EMBED_DIM) for bk, _ in self.members)

    def embed(self, text: str) -> tuple[float, ...]:
        total_w = sum(w for _, w in self.members)
        out: list[float] = []
        for bk, w in self.members:
            v = bk.embed(text)
            scale = math.sqrt(w / total_w)   # so cosine = weighted-mean cosine
            out.extend(x * scale for x in v)
        return tuple(out)
```

Note on the `dim` property vs frozen dataclass: I use `@property`,
not a default field, so `dataclass(frozen=True)` still works
(properties can coexist with frozen dataclasses).

**C. Update `__all__`** to export `TokenTfIdfBackend`,
`EnsembleBackend`, `fit_token_idf`, `default_token_idf`, `_stem` is
private.

### `flowwarden/calibration.py` (additions only)

**D. Backend registry + selector (from P3, refined by L2)**

```python
def _default_registry() -> dict[str, EmbeddingBackend]:
    from .embedding import (
        HashedNGramBackend, TokenTfIdfBackend, EnsembleBackend,
        default_idf_weights, default_token_idf,
    )
    h = HashedNGramBackend()
    h_idf = HashedNGramBackend(idf=default_idf_weights(), name="hashed-ngram-idf",
                               default_threshold=IDF_DEFAULT_THRESHOLD)
    tok = TokenTfIdfBackend(idf=default_token_idf())
    return {
        "hashed-ngram": h,
        "hashed-ngram-idf": h_idf,
        "token-tfidf": tok,
        "ensemble": EnsembleBackend(((h, 1.0), (h_idf, 1.0), (tok, 1.0))),
    }


@dataclass(frozen=True)
class BackendSelection:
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
            "tp": self.point.tp, "fp": self.point.fp,
            "fn": self.point.fn, "tn": self.point.tn,
            "n_rows": self.report.n_rows,
            "runners_up": [
                {"backend": name, "precision": round(p.precision, 4),
                 "recall": round(p.recall, 4), "f1": round(p.f1, 4),
                 "threshold": round(p.threshold, 6)}
                for name, p in self.runners_up
            ],
        }


def select_backend(
    candidates: Iterable[EmbeddingBackend],
    corpus: Iterable[dict] | None = None,
    target_recall: float = 0.92,
) -> BackendSelection:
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
        raise ValueError(f"no candidate meets target_recall={target_recall}")
    # tie-break: precision desc, f1 desc, fp asc, threshold desc
    scored.sort(key=lambda t: (-t[1].precision, -t[1].f1, t[1].fp, -t[1].threshold))
    bk, pt, rep = scored[0]
    runners = tuple(
        (getattr(b, "name", b.__class__.__name__), p) for b, p, _ in scored[1:]
    )
    return BackendSelection(backend=bk, threshold=pt.threshold, point=pt,
                            report=rep, runners_up=runners)
```

### `flowwarden/cli.py` (extend `calibrate-semantic`)

**E. `--select` flag**: accepts a comma-separated list of backend
names from the registry. When given, calls `select_backend` and
prints `BackendSelection.to_dict()` as a single JSON line. Existing
`calibrate-semantic` behaviour unchanged when `--select` is omitted.

### Tests (consolidated from P1+P2+P3)

`tests/test_embedding_extensions.py` (one file, since the additions
are all one coherent feature):

1. **stem**: `_stem("rotating") == _stem("rotated") == "rotat"`;
   `_stem("is") == "is"` (length guard).
2. **token backend unit norm**: `TokenTfIdfBackend().embed("hello
   world world")` is a 256-tuple with norm 1.0 ± 1e-6.
3. **token backend beats char-ngram on a paraphrase row** for at
   least one of the bundled paraphrase rows (case-002 chosen for
   strong shared-stem signal): cosine under
   `TokenTfIdfBackend(idf=default_token_idf())` > cosine under
   `HashedNGramBackend()`.
4. **ensemble identity**: `EnsembleBackend(((HashedNGramBackend(),
   1.0),))` produces vectors whose cosines equal the child's within
   1e-6.
5. **ensemble weighted-mean**: with two identical members at equal
   weight, cosine equals the child's cosine within 1e-6 (same
   identity, sanity).
6. **ensemble validates input**: empty members raises ValueError;
   non-positive weight raises ValueError.
7. **selector single candidate**: matches `recommend_threshold` for
   that backend.
8. **selector picks best precision** across all four registry
   entries; chosen `point.precision >= max(child precisions)` at the
   same recall floor.
9. **selector infeasible** raises ValueError on `target_recall=1.001`.
10. **selector calibration F1 floor**: best selection's
    `point.f1 >= 0.85` on the bundled corpus.
11. **CLI smoke**: `python -m flowwarden calibrate-semantic --select
    hashed-ngram,token-tfidf` exits 0 and stdout's last non-empty
    line parses as JSON with keys
    `{backend, threshold, precision, recall, f1}`.

## Lineage trailers

* L3.A, L3 token-test items 1–3 → P1 (token backend, `_stem`,
  `fit_token_idf`).
* L3.B, L3 ensemble items 4–6 → P2 (ensemble), with the
  `__post_init__` validation L2 added.
* L3.D, L3.E, L3 selector items 7–11 → P3 (`BackendSelection`,
  `select_backend`, CLI flag, tie-break order).
* Composition + registry entries → L2.

## Apply order (for the implementation step)

1. Append the four new symbols to `flowwarden/embedding.py`; update
   `__all__`.
2. Append `BackendSelection`, `_default_registry`, `select_backend`
   to `flowwarden/calibration.py`; update `__all__`.
3. Add `--select` to `flowwarden/cli.py` calibrate-semantic
   subcommand.
4. Write `tests/test_embedding_extensions.py`.
5. `pytest -x -q`.
