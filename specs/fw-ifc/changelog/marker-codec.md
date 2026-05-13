# `marker-codec` wire-format changelog

This file records every wire-observable change to the
`fw-ifc/marker-codec` spec descriptor (see
`flowwarden.spec.MarkerCodecSpec`). It pins the byte-level grammar of
both the **visible XML** and the **zero-width stealth** marker
dialects, plus the HMAC tamper-evidence rules. See `../CHANGELOG.md`
for the entry skeleton and versioning rules.

## fw-ifc-v0.1-draft — 2025-01-15

Status: draft

### Added
- Initial publication of the descriptor.
- Visible XML dialect:
  - `visible_open_template`: `<fw:span id="{id}" labels="{labels}">`
  - `visible_close`: `</fw:span>`
  - `visible_label_separator`: `","`
  - `visible_mac_attribute`: `mac="{mac}"` (optional, appended before
    the closing `>` when HMAC is enabled)
- Zero-width stealth dialect:
  - `stealth_open`: `U+2063 U+2063` (two INVISIBLE SEPARATORs)
  - `stealth_close`: `U+2063 U+2064`
    (INVISIBLE SEPARATOR + INVISIBLE PLUS)
  - `stealth_terminator`: `U+2063`
  - `stealth_digit_alphabet`: 8 zero-width / format characters
    `U+200B U+200C U+200D U+2060 U+2061 U+2062 U+206A U+206B`
  - `stealth_radix`: `8` (must equal the length of
    `stealth_digit_alphabet`; enforced in `__post_init__`)
- HMAC tamper-evidence:
  - `hmac_algorithm`: `"HMAC-SHA-256"`
  - `hmac_truncation_bytes`: `8` (constrained to `(0, 32]`)
  - `hmac_message_template`: `"{id}|{sorted_label_names}|{body}"`
  - `hmac_compare`: `"constant-time"` — bindings MUST use a
    constant-time comparator (`hmac.compare_digest` in Python).
- Parsing rules:
  - `nesting`: `"balanced"` — opens and closes form a stack.
  - `unicode_normalization`: `"NFC"` — applied before parsing /
    HMAC computation to defeat homoglyph stripping.
  - `approximate_recovery`: `true` — opt-in n-gram + Jaccard recovery
    is part of the spec, not an implementation detail.

### Security
- `hmac_compare = "constant-time"` is **normative**: a binding that
  uses a non-constant-time comparator is non-conforming even if its
  digests match.
- `hmac_truncation_bytes = 8` is the MINIMUM truncation; bindings MAY
  reject narrower truncations. Widening (e.g. to 16) at a future
  version is a breaking change for verifiers that hard-code 8.

### Conformance
- digest_sha256: `8b7618f595c46d8aeaf9635b20fbea1c223be8e18d0edc8497f34061f4b1962c`
- vectors: `specs/fw-ifc/v0.1/vectors/marker-codec/`
- descriptor vector: `specs/fw-ifc/v0.1/vectors/spec-descriptors/marker-codec.json`

<!-- Future entries go ABOVE this comment, newest first. -->
