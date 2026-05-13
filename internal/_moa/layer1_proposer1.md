# Proposer 1 — "Parallel registries" framing

**Module:** `flowwarden/presets.py`

**Improvement theme:** Add side-by-side regulatory-framework preset
bundles next to the existing `OWASP_LLM_TOP10` registry, modelled as
*independent* frozen dicts keyed by framework id (HIPAA, GDPR,
PCI_DSS, EU_AI_ACT, NIST_AI_RMF). Each framework declares one or
more `PresetInfo` entries pointing at `.fw` files under
`flowwarden/policies/<framework_dir>/`.

## Surface

```python
HIPAA: dict[str, PresetInfo]
GDPR:  dict[str, PresetInfo]
PCI_DSS: dict[str, PresetInfo]
EU_AI_ACT: dict[str, PresetInfo]
NIST_AI_RMF: dict[str, PresetInfo]

list_frameworks() -> list[str]            # ["OWASP", "HIPAA", "GDPR", ...]
list_framework_presets(fw: str) -> list[str]
load_framework_bundle(fw: str) -> Policy  # union of one framework
```

`load_preset(name)` keeps backward compat — falls through to OWASP
when an id is unprefixed; supports `"HIPAA:tech_safeguards"` syntax.

## .fw files (proposed concrete content)

* `policies/hipaa/HIPAA_technical_safeguards.fw`     — PHI to any
  external sink forbidden; PHI to LLM context only allowed if
  `tool(deid_*)` appears earlier in the run.
* `policies/hipaa/HIPAA_minimum_necessary.fw`        — bulk PHI
  reads (>N records) cannot flow to retrieval-augmentation sinks.
* `policies/gdpr/GDPR_article6_lawful_basis.fw`     — personal_data
  with no consent_recorded label may not flow to processing tools.
* `policies/gdpr/GDPR_article17_erasure.fw`         — labels carrying
  `subject_erasure_requested` must short-circuit storage sinks.
* `policies/pci_dss/PCI_DSS_3_2_1_requirement_3.fw` — pan/cvv
  to any non-PCI-scoped sink forbidden.
* `policies/eu_ai_act/EU_AI_ACT_high_risk.fw`       — biometric,
  emotion-inference outputs cannot flow to public sinks.
* `policies/nist_ai_rmf/NIST_AI_RMF_govern_map.fw`  — labelled
  unverified-claim outputs cannot reach decision-support sinks.

## Why this framing

Mirrors the existing OWASP module exactly so reviewers immediately
understand the pattern. Each framework's `.fw` file stays
hand-curated (no auto-generation).

## Drawbacks

Code duplication: five near-identical `load_<framework>_bundle()`
functions. If we ever add a sixth framework we touch the public API
again. The composition story across frameworks (load OWASP + HIPAA
in one Policy) requires a separate ad-hoc helper.
