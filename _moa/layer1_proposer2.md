# Proposer 2 — "Unified taxonomy" framing

**Module:** `flowwarden/presets.py`

**Improvement theme:** Replace the implicit OWASP-only registry
with a unified `RegulatoryFramework` taxonomy. Every preset (OWASP
or otherwise) belongs to exactly one framework; preset lookup,
loading, and bundling go through the framework abstraction.

## New types

```python
@dataclass(frozen=True)
class RegulatoryFramework:
    id: str                 # "OWASP_LLM_TOP10", "HIPAA", "GDPR", ...
    title: str              # human-readable
    short: str              # "owasp", "hipaa", ...
    citation: str           # canonical URL or doc id
    presets_dir: str        # subdir under flowwarden/policies/

@dataclass(frozen=True)
class PresetInfo:
    id: str
    title: str
    summary: str
    filename: str
    framework: str          # FK to RegulatoryFramework.id
    severity: str           # "critical" | "high" | "medium"
    tags: tuple[str, ...]   # ("pii", "exfiltration", "external_sink")
```

## Single registry

```python
FRAMEWORKS: dict[str, RegulatoryFramework] = { ... }
PRESETS:    dict[str, PresetInfo] = { ... }   # global, fully-qualified ids
                                              # like "HIPAA:tech_safeguards"
```

## Public API (replaces ad-hoc OWASP-only API)

```python
list_frameworks()                                  -> list[str]
list_presets(framework: str | None = None)         -> list[str]
preset_info(qualified_id: str)                     -> PresetInfo
load_preset(qualified_id: str)                     -> Policy
load_framework_bundle(framework: str)              -> Policy
load_combined_bundle(*frameworks_or_presets)       -> Policy
filter_presets(*, framework=None, severity=None,
               tags=None)                          -> list[PresetInfo]
```

Backward compatibility: keep `OWASP_LLM_TOP10` symbol and existing
`load_owasp_top10_bundle()`; rebuild them as views over the unified
registry.

## Why this framing

The taxonomy makes filtering / discovery trivial: "give me every
preset tagged `pii` across all frameworks" is one call. CLI `--list`
output groups by framework. The `severity` field lets `flowwarden ci`
escalate non-critical findings to warnings.

## Drawbacks

More code up front. `load_combined_bundle("OWASP", "HIPAA:tech_safeguards")`
mixed argument shape needs care. Migration risk: every existing test
using `OWASP_LLM_TOP10[...]` must keep working unchanged.
