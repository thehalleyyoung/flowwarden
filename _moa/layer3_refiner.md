# Layer 3 Refiner — final, applied design

## Lineage

This refinement takes Layer 2's structural backbone (Proposer 2's
unified taxonomy + Proposer 1's framework slate + Proposer 3's
metadata fields) and adds the **execution-level depth** required
to actually ship the change:

* Concrete `.fw` policy bodies grounded in the existing flowwarden
  policy DSL (verified against `flowwarden/policies/owasp_llm_top10/`
  and `flowwarden/policies/starter.fw`).
* CLI integration plan: `flowwarden ci` and `flowwarden policy list`
  must surface frameworks alongside OWASP without breaking existing
  flag handling.
* End-to-end fixture test that exercises a **combined OWASP + HIPAA**
  bundle against a real provenance graph in `tests/fixtures/`.

## Final implementation plan

### 1. `flowwarden/presets.py` rewrite

Adopt Layer 2's full surface verbatim. Key implementation notes:

- `RegulatoryFramework` and `PresetInfo` become `@dataclass(frozen=True)`.
- `PresetInfo.path` resolves to `_POLICIES_ROOT / framework.presets_dir / filename`.
- `_normalise()` follows the five-rule resolution table from Layer 2.
  Add a sixth rule: a bare framework id like `"HIPAA"` may match
  case-insensitively (`"hipaa"`, `"hiPaa"`).
- `_BUNDLE_NAMES` set centralises bundle aliases (`all`, `owasp`,
  `owasp_top10`, `bundle`).
- `OWASP_LLM_TOP10` is built as a *view* derived from `PRESETS`:
  `{p.id: p for p in PRESETS.values() if p.framework == "OWASP_LLM_TOP10"}`.
- `load_combined_bundle(*entries)` accepts a mix of framework ids and
  qualified preset ids. It de-duplicates by qualified id while
  preserving first-seen order.
- `filter_presets(framework=None, severity=None, tags=None)` ANDs
  filters; tags filter matches if **any** requested tag intersects
  `PresetInfo.tags`.

### 2. New `.fw` files

Hand-author ten new `.fw` files using DSL constructs already proven
in `LLM02_sensitive_information_disclosure.fw` (`forbid label(...)
flow_to tool(...)`, `unless via tool(...)`). Sample for HIPAA tech
safeguards:

```
# HIPAA Security Rule §164.312 — technical safeguards
forbid label(phi)        flow_to tool(send_email).
forbid label(phi)        flow_to tool(http_*).
forbid label(phi)        flow_to tool(slack_*).
forbid label(phi)        flow_to llm_call(*) unless via tool(deid_*).
forbid label(phi)        flow_to tool(log_*) unless via tool(deid_*).
```

(Each new `.fw` file mirrors that grammar; no new DSL features needed.)

### 3. CLI surface

`flowwarden/cli.py` exposes preset listing through
`flowwarden policy list`. Update only the listing command path:
group output by framework. *No* breaking flag changes. Skip if
the listing command isn't there — the test will tell us.

### 4. Tests

Add `tests/test_regulatory_presets.py` with:

* `test_list_frameworks` — at least 6 frameworks, OWASP first.
* `test_load_each_framework_bundle_parses` — parametric over every
  framework id from `list_frameworks()`.
* `test_normalise_legacy_owasp_spellings` — every alias shape from
  the original module still resolves.
* `test_qualified_id_resolution` — `"HIPAA:tech_safeguards"` etc.
* `test_filter_by_tag_pii_spans_frameworks`.
* `test_load_combined_bundle_owasp_plus_hipaa` — combined parses.
* `test_owasp_llm_top10_view_is_legacy_compatible` — every existing
  key still present, same `path` resolution.

Add `tests/test_e2e_combined_preset_against_fixture.py` (the
mandatory fixture test):

* Build a ProvenanceGraph in-memory representing an agent run that
  reads `phi`-labelled patient data, asks the LLM to summarise it,
  and tries to `slack_post` the result.
* Load `load_combined_bundle("OWASP_LLM_TOP10", "HIPAA")`.
* Assert: HIPAA tech_safeguards rule produces a violation; OWASP
  LLM02 also fires; both appear in the violations list.
* Assert numeric thresholds: `len(violations) >= 2`,
  `any(v.rule_source == "HIPAA:tech_safeguards" for v in violations)`.

If the violation surface API isn't shaped exactly that way (verify
against `flowwarden.policy.evaluate(...)`), adapt the assertions to
the actual return type but keep the numeric-threshold guarantee.

### 5. Public re-exports

Update `flowwarden/__init__.py` only if it currently re-exports
`OWASP_LLM_TOP10`/`load_owasp_top10_bundle`. Add the new names
(`load_framework_bundle`, `load_combined_bundle`, `list_frameworks`,
`filter_presets`, `RegulatoryFramework`) only if a sibling symbol is
already exported, to avoid widening the public surface accidentally.

## Risks & mitigations

* **Risk:** Existing CLI tests might exercise preset names by string
  match. *Mitigation:* the legacy `OWASP_LLM_TOP10` view + unchanged
  `_normalise()` aliases + unchanged `load_owasp_top10_bundle()`
  signature all guarantee no-op for existing callers.

* **Risk:** New `.fw` files contain DSL constructs the parser does
  not support (`unless via tool(...)` may not exist). *Mitigation:*
  Layer-3 implementation will probe `parse_policy` on a tiny sample
  before authoring all ten files; fall back to plain
  `forbid label(x) flow_to tool(y).` form if `unless` isn't supported.

* **Risk:** Combined bundle source order matters for the parser.
  *Mitigation:* `_bundle_source` already concatenates with `\n` and
  comment headers — extend the same helper for combined bundles.

## Lineage tag for evaluators

Structure: **Proposer 2**.
Concrete framework + filename slate: **Proposer 1**.
`citation` / `severity` / `tags` metadata fields: **Proposer 3**.
Per-framework subdirectory layout: **Proposer 3**.
End-to-end fixture testing requirement: **Constitution rule 3a**.
