# `label-lattice` wire-format changelog

This file records every wire-observable change to the
`fw-ifc/label-lattice` spec descriptor (see
`flowwarden.spec.LabelLatticeSpec`). See `../CHANGELOG.md` for the
entry skeleton and versioning rules.

## fw-ifc-v0.1-draft — 2025-01-15

Status: draft

### Added
- Initial publication of the descriptor.
- `levels`: ordered confidentiality level vocabulary
  `["public", "internal", "confidential", "restricted", "secret"]`.
  Position in the list **is** the level value; renumbering is a
  major-version change.
- `default_level`: `"internal"`. Assigned to a `Label` whose `level`
  field is omitted on the wire.
- `label_attr_separator`: `","` separates `key=value` attribute pairs
  in the compact `Label.__str__()` rendering.
- `label_wildcard`: `"*"` token matches any label name in
  `Label.matches`.
- `join_kind`: `"union"` — `LabelSet` join is frozenset union.
- `meet_kind`: `"intersection"` — `LabelSet` meet is frozenset
  intersection.
- `bottom`: `[]` — the empty `LabelSet` is the lattice bottom.
- Implicit derived fields `kind`, `schema`, `schema_url` injected by
  `_SpecBase.to_dict()`. These are part of the wire format even though
  they are not declared dataclass fields.

### Conformance
- digest_sha256: `f31df52f390fefc1d9aed47c56dc388a62fb5ea427494e5ec2ba75f1d17da83d`
- vectors: `specs/fw-ifc/v0.1/vectors/label-lattice/`
- descriptor vector: `specs/fw-ifc/v0.1/vectors/spec-descriptors/label-lattice.json`

<!-- Future entries go ABOVE this comment, newest first. -->
