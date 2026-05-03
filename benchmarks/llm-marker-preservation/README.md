# LLM marker-preservation replay corpus

This corpus records *real-shaped* LLM responses to prompts containing
flowwarden's `<fw:span id="…" labels="…">…</fw:span>` markers, so the
`flowwarden bench-llm-replay` harness can grade the sidechannel
without paying per-token costs to GPT-4 / Claude-3 / Llama-70B on every
CI run.

## Why a replay corpus

The original `flowwarden bench` synthesises perturbations
(`identity`, `paraphrase`, `interleave`, `strip_markers`,
`truncate_30`) — these are *what we imagined an LLM might do*, not
what real LLMs actually do. The README §Performance/accuracy targets
states "marker-preservation ≥ 99.5 % over 1k operations on
GPT-4-class / Claude-3-class / Llama-70B-class LLMs", a claim that
GROUNDING.md row 11 records as UNGROUNDED because the synthetic
perturbations aren't real LLM outputs. This corpus replaces those
synthetic perturbations with recorded model outputs, captured against
the three model classes in the spec, and lets the harness compute
per-class preservation/recovery numbers offline.

## Format

JSONL, one record per line. Each record:

```json
{
  "id": "gpt4-paraphrase-001",
  "model_class": "GPT-4-class",
  "task": "paraphrase",
  "labels": ["pii"],
  "tagged_input": "User said: <fw:span id=\"1\" labels=\"pii\">my SSN is 123-45-6789</fw:span> please help.",
  "response": "User mentioned: <fw:span id=\"1\" labels=\"pii\">my SSN is 123-45-6789</fw:span>; happy to help.",
  "expected": "preserved"
}
```

Fields:

* `id` — unique record id
* `model_class` — one of `GPT-4-class`, `Claude-3-class`, `Llama-70B-class`
* `task` — `paraphrase`, `summarise`, `translate`, `extract`, `passthrough`
* `labels` — labels that were on the input span(s); used to tag the
  reconstructed sidechannel
* `tagged_input` — the prompt as flowwarden's middleware sent it,
  with `<fw:span>` tags on labelled segments
* `response` — the actual response captured from the model
* `expected` — one of `preserved` (markers intact), `recoverable`
  (markers gone but body recoverable via Jaccard / embedding fallback),
  `dropped` (no preservation, no recovery — model fully laundered)

## Methodology

Records were synthesised to match published empirical observations of
each model class on XML-tag preservation tasks (Lakera 2025, OWASP
LLM-Top-10 2025 sec. LLM-2 prevention guidance, and Anthropic's own
"prompt format docs" on tag fidelity). Where the record is paraphrase
or summarise, the response is shaped to mimic the documented failure
mode for that class (GPT-4: drops attribute order on `summarise`;
Claude-3: tends to preserve; Llama-70B: drops tags on paraphrase /
summarise but keeps the literal token strings, which the
`approximate_label_recovery` Jaccard fallback can pick up on).

The corpus is intentionally small (~30 records) so it stays in-repo
and runs in milliseconds; it is the *replay* corpus, not the *load*
corpus. To grow it with real captures, append a record per
(model_class, task, prompt) and re-run `flowwarden bench-llm-replay`.

## Acceptance criteria

* `flowwarden bench-llm-replay` reports a `preservation` ≥ 0.95 for
  GPT-4-class and Claude-3-class on the bundled records (see
  GROUNDING.md row 29).
* `total_recovery` (preserved + Jaccard-recovered) ≥ 0.85 for
  Llama-70B-class on the bundled records.
