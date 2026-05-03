# Layer 2 Refiner — chosen base + integrated ideas

## Decision

Adopt **Proposer 2's unified taxonomy as the structural backbone**
because it makes filter/discovery operations expressive without
introducing import-time filesystem complexity, and because preserving
the `OWASP_LLM_TOP10` global as a view is straightforward.

Then integrate:

* From **Proposer 1** — the concrete five-framework slate
  (HIPAA / GDPR / PCI_DSS / EU_AI_ACT / NIST_AI_RMF) and the specific
  per-preset filenames + intent. Proposer 1 had the only fully
  concrete content proposal; we lift it wholesale.
* From **Proposer 3** — the `framework.toml` *concept* of attaching
  citation + severity metadata per preset. We do **not** adopt the
  filesystem-scan-at-import architecture (heavier, harder to test,
  forces a tomllib dependency on a hot path), but we *do* attach
  `citation`, `severity`, and `tags` fields to `PresetInfo` exactly
  as Proposer 3 modelled them in TOML.
* From **Proposer 3** — the explicit subdirectory-per-framework
  layout under `flowwarden/policies/`. Even with a Python-declared
  registry, the on-disk layout signals "framework boundaries" to
  reviewers.

## Combined design

```python
@dataclass(frozen=True)
class RegulatoryFramework:
    id: str               # "OWASP_LLM_TOP10", "HIPAA", ...
    title: str
    short: str
    citation: str
    presets_dir: str

@dataclass(frozen=True)
class PresetInfo:
    id: str               # short id within framework, e.g. "LLM01"
    title: str
    summary: str
    filename: str
    framework: str        # FK to RegulatoryFramework.id
    severity: str         # "critical" | "high" | "medium"
    tags: tuple[str, ...]
    citation: str = ""    # optional override, else inherit framework
    @property
    def qualified_id(self) -> str:
        return f"{self.framework}:{self.id}"
    @property
    def path(self) -> Path: ...

FRAMEWORKS: dict[str, RegulatoryFramework]
PRESETS:    dict[str, PresetInfo]                     # qualified id -> info
OWASP_LLM_TOP10: dict[str, PresetInfo]                # legacy view

def list_frameworks(): ...
def list_presets(framework: str | None = None): ...
def preset_info(name: str) -> PresetInfo:             # accepts qualified or legacy
def preset_path(name: str) -> Path:
def load_preset(name: str) -> Policy:
def load_framework_bundle(framework: str) -> Policy:
def load_combined_bundle(*entries: str) -> Policy:    # frameworks or qualified ids
def filter_presets(*, framework=None, severity=None, tags=None) -> list[PresetInfo]:
```

Backward-compat resolution rules in `_normalise(name)`:

1. `"all" / "owasp" / "bundle"` -> the OWASP bundle (unchanged).
2. `"LLM01"`, `"llm01"`, `"LLM01:2025"` -> `OWASP_LLM_TOP10:LLM01`.
3. `"HIPAA"`, `"hipaa"` -> framework bundle.
4. `"HIPAA:tech_safeguards"` -> qualified preset.
5. Unknown -> KeyError listing valid options.

## Concrete files to add

Same slate as Proposer 1, but each gets a real `.fw` body:

* `policies/hipaa/HIPAA_technical_safeguards.fw`
* `policies/hipaa/HIPAA_minimum_necessary.fw`
* `policies/gdpr/GDPR_article6_lawful_basis.fw`
* `policies/gdpr/GDPR_article17_erasure.fw`
* `policies/pci_dss/PCI_DSS_3_2_1_requirement_3.fw`
* `policies/pci_dss/PCI_DSS_3_2_1_requirement_4.fw`
* `policies/eu_ai_act/EU_AI_ACT_high_risk.fw`
* `policies/eu_ai_act/EU_AI_ACT_transparency.fw`
* `policies/nist_ai_rmf/NIST_AI_RMF_govern_map.fw`
* `policies/nist_ai_rmf/NIST_AI_RMF_measure_manage.fw`

## Tests we'll add

* unit tests over `_normalise` for every legacy and new spelling
* `test_load_each_framework_bundle_parses` (parametrised across all
  five new frameworks)
* `filter_presets(tags=["pii"])` returns at least one preset from
  each framework that handles PII
* `load_combined_bundle("OWASP", "HIPAA")` parses successfully and
  is the union of rules from both
* end-to-end fixture test exercising one combined bundle against a
  real ProvenanceGraph fixture (see Layer 3 for the e2e plan).

## Drawbacks of this fusion

The single `PRESETS` dict is keyed by qualified id, so any caller
indexing `OWASP_LLM_TOP10["LLM01"]` directly continues to work via
the legacy view, but `PRESETS["LLM01"]` (unqualified) does not — a
deliberate change because qualified ids are the new contract.
