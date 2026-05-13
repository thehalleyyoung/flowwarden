# Configurable embedding backends

Step 73 of `docs/100_STEPS.md` requires the semantic-propagation
fallback to work with three backends (extended in later steps to five):

| Backend | Class | Optional install | Stable name |
|---------|-------|------------------|-------------|
| Deterministic hash (default; for tests) | `HashedNGramBackend` | (none — pure Python) | `hashed-ngram` |
| Token-level TF-IDF | `TokenTfIdfBackend` | (none) | `token-tfidf` |
| OpenAI Embeddings API | `OpenAIEmbeddingBackend` | `pip install openai` (flowwarden has no extras configured) | `openai` |
| sentence-transformers | `SentenceTransformerBackend` | `pip install sentence-transformers` (flowwarden has no extras configured) | `sentence-transformers` |
| Concatenation ensemble | `EnsembleBackend` | (none) | `ensemble` |

All five conform to the `flowwarden.embedding.EmbeddingBackend`
`Protocol`: they expose `name`, `dim`, `default_threshold`, and
`embed(text) -> tuple[float, ...]` that returns a unit-norm vector.
This means any of them can be passed to:

```python
from flowwarden.embedding import embedding_label_recovery, hits

embedding_label_recovery(output_text, sidechannel, backend=my_backend)
```

or selected via the calibration registry:

```bash
flowwarden calibrate-semantic --select hashed-ngram,token-tfidf,openai
```

## Lazy imports

Both optional backends import their heavy SDK *on first `embed()`
call* — so adding `from flowwarden.embedding import
OpenAIEmbeddingBackend` to your code costs nothing at import time
even if `openai` is not installed. The exception (`RuntimeError`
with installation hint) is raised only when you actually try to
embed.

This means tests can construct an instance and inject a duck-typed
fake client/model object without ever touching the real SDK:

```python
class FakeEmbeddings:
    def create(self, *, model, input):
        ...

class FakeOAI:
    embeddings = FakeEmbeddings()

bk = OpenAIEmbeddingBackend(client=FakeOAI(), dim=1536)
```

## Choosing a backend

* **CI / unit tests / hermetic builds** — use `HashedNGramBackend`
  (the default). It is deterministic, dependency-free, and
  fast enough for the bundled corpus.
* **Production agents that handle non-English / heavy paraphrase
  load** — use `OpenAIEmbeddingBackend` with `text-embedding-3-small`
  (1536-dim) for best precision/recall on the README's calibration
  corpus, and call `flowwarden calibrate-semantic` to pick an
  appropriate `embedding_theta`.
* **Self-hosted / air-gapped** — use `SentenceTransformerBackend`
  with `sentence-transformers/all-MiniLM-L6-v2` (384-dim) or
  `all-mpnet-base-v2` (768-dim).
* **Mix-and-match** — wrap any combination in
  `EnsembleBackend(((bk1, w1), (bk2, w2), ...))`.

## Threshold selection

Each backend ships with a calibrated `default_threshold` that is
used when no `config embedding_theta` is supplied in the policy
file. The values are deliberately conservative; the canonical
calibration command is

```bash
flowwarden calibrate-semantic --backend openai --target-recall 0.9
```

which writes a versioned calibration entry under
`flowwarden/calibration/`.

## Caching

All non-trivial backends cache embeddings in-process keyed by the
exact input string, so repeated lookup of the same span body or
sentence during a single calibration sweep is free. Caches are not
shared across processes.

## Public surface

```python
from flowwarden import (
    EmbeddingBackend,
    HashedNGramBackend,
    OpenAIEmbeddingBackend,
    SentenceTransformerBackend,
    make_embedding_backend,
)

bk1 = make_embedding_backend("hashed-ngram")
bk2 = make_embedding_backend("openai", model="text-embedding-3-small")
bk3 = make_embedding_backend(
    "sentence-transformers",
    model="sentence-transformers/all-MiniLM-L6-v2",
)
```

---

## Calibration math

This section documents the mathematical foundations of the
`flowwarden.calibration` module so you can understand, reproduce, and
audit the numbers that appear in `last.csv` benchmarks and per-task
calibration files.

### Cosine similarity

All backends return a unit-norm vector `v` for an input string.
Similarity between a span body `s` and an output sentence `t` is:

```
sim(s, t) = v_s · v_t = Σ_i v_s[i] * v_t[i]
```

Because both vectors are unit-norm, this is exactly the cosine of the
angle between them, constrained to `[-1, 1]`. In practice, for
non-adversarial LLM rewrites, all similarities are non-negative.

**Recovery decision:** a sentence `t` is attributed the labels of span
`s` if and only if `sim(s, t) ≥ θ`, where `θ` is the threshold.
Lowering `θ` increases recall (fewer missed recoveries) at the cost of
precision (more false attributions).

### Hashed character n-gram embedding

The default backend (`HashedNGramBackend`) converts text to a
`EMBED_DIM = 256`-dimensional real vector using the following steps:

1. **N-gram extraction.** Lowercased character 4-grams are extracted
   from the text, plus whole-word tokens. This makes similar surface
   forms overlap in vector space.

2. **Hash projection.** Each token `tok` is hashed via
   `blake2b(tok.encode(), digest_size=8)`. The low 32 bits map to a
   bucket index in `[0, EMBED_DIM)` and bit 4 of byte 4 provides a
   `±1` sign. This is a signed random projection (a one-bit sketch)
   into a fixed-dimension space.

3. **IDF weighting (optional).** When a corpus-fit `idf` table is
   supplied, each bucket's contribution is scaled by its IDF weight
   before accumulation. See [IDF weighting](#idf-weighting).

4. **L2 normalisation.** The accumulated vector is divided by its
   Euclidean norm. The zero vector is returned as-is (all-zero).

### IDF weighting

Inverse document frequency down-weights tokens that appear in most
documents (function words, punctuation n-grams) so that cosine
similarity is driven by rare, content-bearing tokens.

Given a corpus of `N` non-empty documents, the smoothed log-IDF for
bucket index `i` is:

```
idf(i) = log((N + 1) / (df(i) + 1)) + 1
```

where `df(i)` is the number of documents in which at least one token
hashes to bucket `i` (per-document deduplication prevents term
repetition from inflating df). The `+1` smoothing ensures no bucket
reaches `idf = 0`, and the `+1` floor keeps IDF ≥ 1 even for
universal tokens.

Because IDF is applied *before* normalisation, the resulting unit
vector concentrates its magnitude on rare-bucket dimensions. Cosines
between span and sentence are then higher for rare-token overlap and
lower for common-word overlap, shifting the precision–recall frontier
rightward and enabling the same target recall at a higher threshold.

### Token-level TF-IDF backend

`TokenTfIdfBackend` operates on stemmed whole-word tokens rather than
character n-grams. For each input string:

1. Word tokens are extracted via `[A-Za-z0-9_]+` regex.
2. Each token is Porter-lite stemmed (longest suffix from
   `{"ing", "ed", "es", "s"}` stripped when the residual stem ≥ 3
   characters).
3. Within-string term frequency is computed; sublinear TF
   `tf'(w) = 1 + log(count(w))` suppresses common-word dominance.
4. If a corpus IDF table is available, the weight for stem `w` is
   `tf'(w) * idf(w)`.
5. Each stem is projected to the same `EMBED_DIM` space via
   `_hash_index` and the vector is L2-normalised.

### Threshold sweep

The calibration sweep in `flowwarden.calibration.sweep()` produces an
exact precision–recall frontier — no grid quantisation error — by using
the observed cosine similarities as candidate thresholds:

```
candidates = {sim(s, t) | every (span s, sentence t) pair in corpus}
            ∪ {min(candidates) - ε}   # ensures recall = 1.0 is reachable
```

At each candidate threshold `θ`:

| Prediction \ Gold | should_recover = True | should_recover = False |
|---|---|---|
| recovered (sim ≥ θ) | TP | FP |
| not recovered | FN | TN |

From this confusion matrix:

```
precision(θ) = TP / (TP + FP)    [undefined at 0 → 0]
recall(θ)    = TP / (TP + FN)    [undefined at 0 → 0]
F1(θ)        = 2 · precision · recall / (precision + recall)
```

`recommend_threshold()` selects the highest-precision point whose
recall meets a caller-supplied floor (default 0.92). Ties are broken
by highest threshold (most conservative operating point).

### Wilson confidence intervals

Precision and recall are proportions estimated from finite corpora.
The Wilson score interval provides a more accurate confidence interval
than the naïve `p̂ ± z·σ` Normal approximation — especially for
extreme proportions near 0 or 1.

For `k` successes in `n` trials at confidence level `1 - α`:

```
p̂ = k / n
z = Φ⁻¹(1 - α/2)           # two-sided z-score
                              # 95% → z ≈ 1.9600
                              # 99% → z ≈ 2.5758

center = (p̂ + z²/(2n)) / (1 + z²/n)
half   = z · √((p̂(1-p̂) + z²/(4n)) / n) / (1 + z²/n)

lower  = max(0, center - half)
upper  = min(1, center + half)
```

`flowwarden.calibration.wilson_interval(successes, n, level=0.95)`
implements this formula directly. The z-scores for 90%, 95%, and 99%
are hard-coded to avoid a numerical dependency; other levels fall back
to the nearest tabled value.

`point_with_ci(point)` augments a `CalibrationPoint.to_dict()` with
`recall_ci` and `precision_ci` sub-dicts carrying `lower`, `point`,
`upper`, and `level`.

### Precision–recall AUC

`pr_auc(report)` integrates the precision–recall curve using the
trapezoidal rule over the unique recall values in the sweep:

```
PR-AUC = Σ_{j} (recall[j+1] - recall[j]) · (precision[j] + precision[j+1]) / 2
```

Per-recall deduplication (keep max precision per recall value) converts
the staircase-shaped raw curve into a monotone hull before integration.
A random classifier has PR-AUC ≈ baseline prevalence; the bundled
`hashed-ngram` backend achieves PR-AUC ≥ 0.95 on the default corpus.

### Cost-weighted selection

When false negatives carry higher regulatory cost than false positives
(missed label recovery → tainted data flows undetected), use
`CostModel(fp_cost=1.0, fn_cost=C)` with `C >> 1`. The cost of an
operating point is:

```
cost(θ) = FP(θ) · fp_cost + FN(θ) · fn_cost
```

`min_cost_threshold(corpus, cost)` finds the `θ` that minimises this
linear combination. Ties go to the lower threshold (higher recall).

### Stratified calibration

Real corpora contain multiple *kinds* of LLM operation (summarise,
paraphrase, translate, format_convert). Each kind has a different
base cosine distribution; a single global threshold may be tight for
paraphrase (high base cosine) but loose for format conversion (low
base cosine).

`stratified_sweep()` computes a global sweep and a per-kind sweep,
sharing the same candidate threshold grid (the union of observed
similarities across the full corpus) so the global and per-kind
confusion matrices are consistent.

`fit_kind_thresholds()` produces a `KindThresholdMap` with one
threshold per kind and a global fallback. The runtime looks up
`kind` from the span metadata; unknown kinds use the fallback.

---

## Assumptions

The calibration and recovery framework makes the following explicit
assumptions. Violating an assumption degrades recall or precision but
does **not** produce a silent error — the system fails open (more
false positives) rather than failing closed (missed recoveries).

1. **Unit-norm vectors.** All backends must return an L2-normalised
   vector. A zero-norm vector (all-zero, e.g. for empty input) is
   exempted and treated as *unrecoverable*: no sentence is attributed
   to a span whose body embeds to all zeros.

2. **IID corpus rows.** The calibration corpus is assumed to be
   drawn i.i.d. from the same distribution as the deployment task.
   A corpus collected from task A and applied to task B may yield a
   calibrated θ that is far from optimal for B. See
   [How to recalibrate θ for a new task](#how-to-recalibrate-θ-for-a-new-task-in-30-minutes).

3. **Sentence-level granularity.** The embedding fallback splits output
   text into sentences (on `[.!?]` or newlines) and attributes labels
   at sentence granularity. Spans whose labelled content is distributed
   across multiple output sentences may not be fully recovered.

4. **Single-best match.** For each span, only the highest-cosine
   output sentence is attributed. If the span body is paraphrased
   across multiple output sentences, only the closest sentence is
   recovered. The `chunk_chars` parameter mitigates this for long
   inputs by sliding a window over the span body.

5. **Cosine as a proxy for semantic similarity.** The hashed n-gram
   and token TF-IDF backends use lexical overlap as a proxy for
   semantic similarity. They work well on rewrites that preserve
   surface vocabulary (paraphrase, summarise, format-convert) but
   poorly on full-translation or heavy abstractive summarisation where
   no vocabulary is shared.

6. **English-dominant corpus.** The bundled calibration corpus
   (`benchmarks/semantic-propagation/corpus.jsonl`) consists of
   English-language tool outputs and rewrites. The lexical backends
   degrade gracefully on non-English text but the calibrated θ values
   were not tuned for non-English tasks. Use a real sentence-transformer
   backend for multilingual deployments.

7. **Stable span IDs.** The embedding fallback looks up spans by ID
   in the `Sidechannel`. Spans whose IDs change between tool return
   and LLM output parsing are invisible to the fallback.

---

## Failure modes

| Failure | Root cause | Observable symptom | Mitigation |
|---------|-----------|-------------------|------------|
| High false-negative rate | θ too high for this task | `bytes_via_fallback` low, `bytes_unknown` high in attestation | Re-run `recommend_threshold` on a task-specific corpus |
| High false-positive rate | θ too low; lexical overlap with unrelated content | Spurious `bytes_via_fallback` attributions | Raise θ or switch to a denser backend (sentence-transformer) |
| All sims ≈ 0 | Span body or output text is empty / non-ASCII only | All spans remain unrecovered after fallback | Check that spans have non-empty `body`; add charset handling |
| IDF table miss | Corpus used to fit IDF differs from deployment vocabulary | Common tokens dominate cosine; sim dist shifts | Refit IDF on a representative in-domain corpus |
| Calibration overfits to kind | Too few examples of one kind | Per-kind threshold is unreliable (wide Wilson CI) | Collect ≥ 50 positive examples per kind before using `fit_kind_thresholds` |
| Empty corpus error | Corpus file missing or all rows are malformed | `FileNotFoundError` / `ValueError` at startup | Verify `benchmarks/semantic-propagation/corpus.jsonl` is present |
| Process-global backend race | `set_default_backend` called from multiple threads | Non-deterministic recall between concurrent requests | Each thread should carry its backend explicitly via the `backend=` argument rather than relying on the global |
| Long-span recall collapse | Span body >> sentence length; single-embedding match misses tail | Sim < θ for paraphrases of long spans | Pass `chunk_chars=256` (or 512) to sliding-window the span body |

---

## How to recalibrate θ for a new task in 30 minutes

This recipe produces a corpus-calibrated cosine threshold that
maximises precision subject to a recall floor for your specific task
and backend. It runs entirely offline (no network calls after the
initial embedding step if you use the hashed-ngram or token-tfidf
backend).

### Step 1 — Collect 50–200 (span, rewrite) pairs (≈ 10 min)

Pick 50–200 representative inputs for your task. For each input,
record:

- `tool_output` — the raw text the tool returned.
- `rewrite` — the LLM output (paraphrase, summary, translation, etc.)
  that you want the fallback to recover from.
- `should_recover` — `true` if the rewrite preserves the labelled
  content, `false` if it does not.
- `label` — any valid flowwarden label name (e.g. `"pii"`).
- `kind` — one of `"summarise"`, `"paraphrase"`, `"translate"`,
  `"format_convert"`.
- `id` — a unique string identifier.

Save the rows as a JSONL file (one JSON object per line):

```jsonl
{"id": "ex-001", "kind": "paraphrase", "tool_output": "Jane Doe, DOB 1985-03-12", "label": "pii", "rewrite": "A person born in March 1985", "should_recover": true}
{"id": "ex-002", "kind": "summarise",  "tool_output": "Account 4001-5523 is active", "label": "pci", "rewrite": "The account was created last year", "should_recover": false}
```

### Step 2 — Run the calibration sweep (≈ 5 min)

```python
from flowwarden.calibration import sweep, recommend_threshold, stratified_sweep

corpus = open("my_task_corpus.jsonl").readlines()  # list of JSON strings
import json
rows = [json.loads(r) for r in corpus if r.strip()]

# Global recommendation at recall ≥ 0.92
theta, point = recommend_threshold(rows, target_recall=0.92)
print(f"θ = {theta:.4f}  precision={point.precision:.3f}  recall={point.recall:.3f}")
```

For per-kind thresholds:

```python
from flowwarden.calibration import fit_kind_thresholds

kind_map = fit_kind_thresholds(rows, target_recall=0.92)
print(kind_map.to_dict())
```

### Step 3 — Inspect the Wilson confidence intervals (≈ 5 min)

A threshold is trustworthy only if its Wilson CI is narrow. Check:

```python
from flowwarden.calibration import sweep, point_with_ci

report = sweep(rows)
best = report.best_f1
ci_dict = point_with_ci(best)
print(
    f"recall  {ci_dict['recall']:.3f}  "
    f"[{ci_dict['recall_ci']['lower']:.3f}, {ci_dict['recall_ci']['upper']:.3f}]"
)
print(
    f"precision  {ci_dict['precision']:.3f}  "
    f"[{ci_dict['precision_ci']['lower']:.3f}, {ci_dict['precision_ci']['upper']:.3f}]"
)
```

If the 95% CI width exceeds 0.10, you need more examples (target
≥ 200 positive rows for a ±0.05 interval at 95% confidence).

### Step 4 — Wire the threshold into your policy (≈ 5 min)

Add a `config` block to your policy file:

```
config embedding_theta = 0.6234 for task("my-task")
```

Or, for per-kind thresholds, set a per-kind config:

```
config embedding_theta = 0.5100 for task("my-task") kind("paraphrase")
config embedding_theta = 0.7200 for task("my-task") kind("format_convert")
```

The runtime reads `kind` from the span metadata (set by the tool shim
when emitting the span). Unknown kinds fall through to the global θ.

### Step 5 — Validate in CI (≈ 5 min)

Add your corpus file to `benchmarks/semantic-propagation/` (or a
project-local path) and add a CI test that pins the threshold:

```python
from flowwarden.calibration import recommend_threshold, load_corpus

def test_theta_stable():
    rows = load_corpus("path/to/my_task_corpus.jsonl")
    theta, pt = recommend_threshold(rows, target_recall=0.92)
    assert theta == pytest.approx(0.6234, abs=0.01), (
        f"θ drifted to {theta:.4f} — re-run calibration and update "
        f"the policy config block"
    )
    assert pt.recall >= 0.92
```

This prevents silent regressions if the corpus or backend changes.

### Quick-reference θ values

| Backend | Task | θ | Recall | Precision | CI width (95%) |
|---------|------|---|--------|-----------|----------------|
| `hashed-ngram` | paraphrase | 0.40 | 1.00 | 1.00 | narrow (built-in corpus) |
| `hashed-ngram` | summarise | 0.40 | 1.00 | 1.00 | narrow (built-in corpus) |
| `hashed-ngram-idf` | paraphrase | 0.32 | ≥ 0.99 | ≥ 0.99 | narrow (built-in corpus) |
| `token-tfidf` | paraphrase | 0.50 | ≥ 0.96 | ≥ 0.98 | narrow (built-in corpus) |
| `openai` `text-embedding-3-small` | paraphrase | 0.78 | ≥ 0.99 | ≥ 0.99 | depends on corpus size |
| `sentence-transformers` `all-MiniLM-L6-v2` | paraphrase | 0.78 | ≥ 0.99 | ≥ 0.98 | depends on corpus size |

The `openai` and `sentence-transformers` values come from the README
spec. Run `flowwarden calibrate-semantic --backend openai
--target-recall 0.9` to produce a corpus-specific value for your
deployment.

### Doctest

The following example runs under `pytest --doctest-modules` and pins
the key calibration API calls:

```python
>>> from flowwarden.calibration import (
...     CalibrationPoint, wilson_interval, point_with_ci, pr_auc, CalibrationReport
... )
>>> pt = CalibrationPoint(threshold=0.4, tp=9, fp=1, fn=1, tn=9)
>>> round(pt.recall, 2)
0.9
>>> round(pt.precision, 2)
0.9
>>> ci = wilson_interval(9, 10, level=0.95)
>>> ci.lower < ci.point < ci.upper
True
>>> 0.0 < ci.lower and ci.upper < 1.0
True
>>> report = CalibrationReport(backend_name="test", points=(pt,), n_rows=20)
>>> 0.0 < pr_auc(report) <= 1.0
True
```
