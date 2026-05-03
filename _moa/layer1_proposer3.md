# Proposer 3 — Pluggable Backend + Sentence-Transformer Hook (architecture framing)

## Target module
`flowwarden/embedding.py`

## One-line thesis
The current module hard-codes the hashed-n-gram backend and bakes the
threshold (`0.40`) into module-level state. The README explicitly
says a real sentence-transformer would use θ=0.78. **Refactor the
module into a pluggable backend protocol** with the hashed-ngram
backend as the default, and add a `SentenceTransformerBackend` (lazy
import, no hard dep) selectable via env var or policy DSL setting.

## What changes

1. **Backend protocol** in `flowwarden/embedding.py`:
   ```python
   class EmbeddingBackend(Protocol):
       name: str
       dim: int
       default_threshold: float
       def embed(self, text: str) -> tuple[float, ...]: ...
   ```

2. **Backends shipped:**
   - `HashedNGramBackend` — current behaviour (default, no deps).
   - `SentenceTransformerBackend` — wraps `sentence-transformers`
     `gte-small` lazily; raises `BackendUnavailable` if package
     missing. `default_threshold = 0.78` per README.
   - `CompositeBackend` — average of N backends (for ensembling).

3. **Backend registry & selection:**
   - `register_backend(name, factory)` / `get_backend(name)`.
   - `select_backend()` reads `FLOWWARDEN_EMBEDDING_BACKEND` env var,
     falls back to `"hashed-ngram"`.
   - All free functions (`embed`, `cosine`, `embedding_label_recovery`,
     `hits`) accept `backend: EmbeddingBackend | None = None`.
   - When `backend=None`, use the active default; this preserves
     every existing test (they don't pass a backend).

4. **Policy DSL hook:**
   - Recognise a top-level `config embedding_backend = "<name>"`
     directive in `flowwarden/policy.py` (parser already accepts
     `config` lines per starter.fw); store on `Policy` as
     `policy.embedding_backend`.

5. **Tests** — `tests/test_embedding_backends.py`:
   - default backend is `hashed-ngram`;
   - `select_backend()` picks env-var override;
   - `SentenceTransformerBackend.embed` raises `BackendUnavailable`
     when `sentence_transformers` is not installed (XPASS-protected);
   - composite embedding equals normalised mean of its constituents;
   - policy `config embedding_backend = "hashed-ngram"` parses and
     binds.

## Why this framing

flowwarden's value prop is **portability**: the same labels and the
same policy must produce the same provenance graph regardless of
which embedder is plugged in. A protocol/registry surface makes that
contract explicit and lets the milestone-5 transformer drop in
without touching any call site.

## Risks
- Adds indirection for callers — acceptable cost; the legacy
  free-function API still works.
- Lazy import path needs a stub for the test environment so
  `BackendUnavailable` is exercised.

## Files touched
- `flowwarden/embedding.py` (~150 LOC restructure)
- `flowwarden/policy.py` (+~15 LOC `embedding_backend` config field)
- `flowwarden/__init__.py` (+~10 LOC exports)
- `tests/test_embedding_backends.py` (new, ~140 LOC)
