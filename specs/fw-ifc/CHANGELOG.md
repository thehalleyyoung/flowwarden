# FW-IFC wire-format changelog

This file is the **top-level** changelog for the FW-IFC standards-track
wire format. It exists so a downstream binding (Rust, TypeScript, Go,
JVM, Cedar / Rego lowerings, …) or a regulator can answer the question
*"what changed between fw-ifc-v0.1 and fw-ifc-v0.2 on the wire?"*
without having to read flowwarden's source code.

> **Scope.** Only fields that appear on the wire belong here: spec
> descriptors emitted by `flowwarden.spec`, marker bytes emitted by
> `flowwarden.embed_markers`, the canonical Policy IR JSON returned by
> `Policy.to_dict()`, and the bytes signed inside a
> `ProvenanceAttestation`. Internal Python refactors do **not** belong
> here — they live in the project-wide `CHANGELOG.md`.

## Layout

The wire format is split across **four spec objects**, each with its
own per-object changelog so a binding maintainer can subscribe to just
the surface they care about:

| Spec object         | Changelog                                                |
| ------------------- | -------------------------------------------------------- |
| `label-lattice`     | [`changelog/label-lattice.md`](changelog/label-lattice.md)         |
| `marker-codec`      | [`changelog/marker-codec.md`](changelog/marker-codec.md)           |
| `policy-ir`         | [`changelog/policy-ir.md`](changelog/policy-ir.md)                 |
| `attestation-bundle`| [`changelog/attestation-bundle.md`](changelog/attestation-bundle.md) |

The machine-readable index is [`changelog/INDEX.json`](changelog/INDEX.json):
it lists every spec object, every spec version released for it, and the
SHA-256 digest of each canonical descriptor at that version. Bindings
should fingerprint the suite from `INDEX.json` rather than parsing the
markdown.

## Entry format

Each per-object changelog follows the same skeleton:

```
## fw-ifc-v0.1-draft — YYYY-MM-DD

Status: draft | candidate | stable | superseded

### Added
- ... wire field, codec parameter, decision token, …

### Changed
- ... renamed field / tightened validation / new default …
  *(BREAKING)* if the change is not backwards compatible

### Deprecated
- ... still emitted, will be removed in a future spec version

### Removed
- *(BREAKING)* ... no longer emitted or accepted

### Security
- ... only flag-affecting changes; e.g. HMAC truncation widening

### Conformance
- digest_sha256: <hex>   # canonical descriptor digest at this version
- vectors: specs/fw-ifc/<version>/vectors/<kind>/
```

Sections are omitted when empty. The `Conformance` block at the end of
every entry is the **machine-checkable contract**: its `digest_sha256`
must match `flowwarden.spec.<KIND>_SPEC.digest()` at the corresponding
build, and the same value must appear in
[`changelog/INDEX.json`](changelog/INDEX.json).

## Versioning rules

* Adding a wire field with a safe default is a **minor** change
  (`v0.1` → `v0.2`).
* Removing a wire field, renaming a field, changing a default that is
  observable on the wire, or tightening validation in a way that
  rejects previously-valid input is **breaking** and bumps the major
  spec version (`v0.x` → `v1.x`).
* The `-draft` suffix means the version is still mutable; once it
  ships in a stable flowwarden release, the suffix is dropped and the
  digests are frozen.

## How a binding consumes this

1. Read `changelog/INDEX.json`.
2. For every `(kind, version)` it claims to support, regenerate the
   canonical descriptor and assert the digest matches.
3. Diff `changelog/<kind>.md` between the two versions you want to
   compare to learn what wire fields you must add / migrate / drop.
4. For executable assertions, consume the golden vectors in
   `specs/fw-ifc/<version>/vectors/<kind>/` byte-for-byte.

The Python helpers in `flowwarden.spec_changelog` (`load_changelog`,
`diff_versions`, `latest_entry`) parse the same files and back the
`flowwarden spec changelog ...` CLI subcommand.
