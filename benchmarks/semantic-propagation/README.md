# benchmarks/semantic-propagation

A small, hand-curated corpus of *labelled tool outputs* paired with
LLM rewrites of them. Each rewrite simulates one of the standard
post-tool-call LLM operations that strips away the marker
sidechannel:

* `paraphrase`     — same content, different surface form
* `summarize`      — shorter, retains key entities
* `translate`      — translated to another language (still recoverable
                     by lexical n-gram overlap on proper nouns and
                     digits, which is the typical leakage path)
* `format_convert` — rendered as a JSON / table / markdown block
* `unrelated`      — *negative* example: an unrelated answer that
                     shouldn't inherit the label

The corpus is consumed by `flowwarden bench-semantic` (see
`flowwarden/cli.py`) and by `tests/test_semantic_corpus.py`.

## Schema

`corpus.jsonl` — one JSON object per line:

```json
{
  "id": "case-001",
  "kind": "paraphrase",
  "tool_output": "<original labelled tool output>",
  "label": "<label name attached to the whole tool output>",
  "rewrite": "<the LLM-produced rewrite, with markers stripped>",
  "should_recover": true
}
```

`should_recover` is the ground-truth: a `true` case is a positive
example where the embedding fallback ought to recover the label
(recall); a `false` case is a negative example where it ought NOT
to attribute the label (precision).

## Targets

The README §"Performance / accuracy targets" line:

> Embedding-fallback label-recall ≥ 92% at θ=0.78

is computed over the `should_recover=true` rows of this corpus by the
harness. Precision (1 − false-positive rate) is computed over the
`should_recover=false` rows.

The grounded numbers as of the last run are written into
`results.json` by the harness.
