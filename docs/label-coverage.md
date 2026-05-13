# Label-source coverage metric

> 100_STEPS §72 — *fraction of output bytes whose labels derived from a
> marker vs the fallback vs unknown; surfaced in the attestation.*

When flowwarden's runtime middleware records the labels of an LLM
response, every output byte falls into exactly one of three buckets:

| Bucket    | How the label was attributed                               | Confidence |
| --------- | ---------------------------------------------------------- | ---------- |
| `marker`  | A `<fw:span>` (or stealth) tag survived the round-trip and was parsed back out by [`parse_markers`](../flowwarden/sidechannel.py). | High (1.0) |
| `fallback`| The marker was stripped or rewritten, but [`approximate_label_recovery`](../flowwarden/sidechannel.py) (Jaccard / n-gram) localised the source body inside the output. | In `[θ, 1)` |
| `unknown` | No marker and no fallback span asserts a label for that byte range. | — |

The fractions are reported in **UTF-8 bytes** of the marker-stripped
response — i.e. the same string whose `response_hash` is signed in the
attestation — so the three categories partition the response exactly.

## Computing it

```python
from flowwarden import (
    compute_label_coverage,
    parse_markers,
    approximate_label_recovery,
    strip_markers,
)

raw = llm_response_text                 # may still contain <fw:span> tags
sc  = sidechannel                        # the per-call Sidechannel

preserved   = parse_markers(raw, sc)     # high-confidence, byte-accurate
stripped    = strip_markers(raw)         # what the user sees / what's signed
fallbacks   = approximate_label_recovery(stripped, sc, method="ngram")

cov = compute_label_coverage(stripped, preserved, fallbacks)
print(cov.marker_fraction, cov.fallback_fraction, cov.unknown_fraction)
```

`compute_label_coverage` returns a `LabelCoverage` dataclass with raw
byte counts plus float `*_fraction` properties, and a `to_dict()` method
whose values are all integers (parts-per-million for the fractions) so
the result drops cleanly into the canonical attestation encoder, which
forbids floats.

## Surfacing it in the attestation

`ProvenanceAttestation` now carries an optional `label_coverage: dict`
field. Set it after constructing the attestation; the middleware does
this automatically:

```python
att = ProvenanceAttestation.from_run(graph, stripped, policy_version="v1", policy_decisions=[])
att.label_coverage = cov.to_dict()
sign_attestation(att, secret)
```

When non-empty, `label_coverage` is included in the signed body, so any
post-hoc tampering with the coverage figures invalidates the signature.
When the field is left empty (e.g. for runs that never used a
sidechannel), the attestation body keeps the exact v0.0.1 wire shape and
remains byte-for-byte signature-compatible with older verifiers.

## Interpretation

- A high `marker_fraction` (≥ 0.9) means the LLM (or downstream tool)
  preserved the sidechannel faithfully and label-aware policies are
  running on solid ground.
- A non-trivial `fallback_fraction` is a yellow flag: labels are
  *probabilistic* in that range, governed by the per-task θ
  ([calibration.md](./labels.md)). Auditors should look at the
  per-span `confidence` in the run log.
- A growing `unknown_fraction` over time is the canary for an
  adversarial marker-strip campaign — wire it to your monitoring.

The coverage metric is therefore both a **debugging aid** during
development and a **first-class auditable signal** in production.
