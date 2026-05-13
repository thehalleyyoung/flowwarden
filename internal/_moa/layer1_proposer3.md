# Proposer 3 — "Filesystem-as-source-of-truth" framing

**Module:** `flowwarden/presets.py`

**Improvement theme:** Stop hardcoding the OWASP entries in Python.
Make `flowwarden/policies/` the source of truth — every subdirectory
is a framework, every `.fw` file is a preset, and a sibling
`framework.toml` (or YAML) provides title/summary/severity metadata.
`presets.py` becomes a thin loader that scans the directory tree at
import time and exposes the same public API.

## Layout

```
flowwarden/policies/
  owasp_llm_top10/
    framework.toml                 # framework metadata + per-preset blurbs
    LLM01_prompt_injection.fw
    ...
  hipaa/
    framework.toml
    HIPAA_technical_safeguards.fw
  gdpr/
    framework.toml
    GDPR_article6_lawful_basis.fw
  pci_dss/
    framework.toml
    PCI_DSS_3_2_1_requirement_3.fw
```

Each `framework.toml`:

```toml
[framework]
id = "HIPAA"
title = "HIPAA Security Rule"
short = "hipaa"
citation = "45 CFR §164.302–318"

[[preset]]
id = "tech_safeguards"
title = "Technical Safeguards (§164.312)"
summary = "PHI to any external sink forbidden ..."
file = "HIPAA_technical_safeguards.fw"
severity = "critical"
tags = ["phi", "external_sink"]
```

## Discovery

`_load_registry()` walks `flowwarden/policies/`, parses every
`framework.toml`, and produces a dict of `RegulatoryFramework` and
`PresetInfo` objects. Discovery happens once, results memoised.
`tomllib` (stdlib) parses; no new deps.

## Public API

Same surface as Proposer 2 (`load_preset`, `list_presets`,
`load_framework_bundle`, `filter_presets`, ...) but every entry is
discovered, not declared.

## Why this framing

* Adding a new framework = drop a directory + toml. No Python edit.
* Third parties can ship presets via plugin-style directory mount.
* `framework.toml` is the natural home for citation / severity
  metadata that doesn't belong inside `.fw` syntax.

## Drawbacks

Import-time filesystem scan must be fast and deterministic. Tests
need a temp-dir fixture to verify the discovery path independently
of the bundled OWASP set. Backward-compat (`OWASP_LLM_TOP10` global)
needs lazy construction from the discovered registry.
