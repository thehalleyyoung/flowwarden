# flowwarden RFC Process

RFCs (Request for Comments) are the mechanism for proposing and ratifying **breaking
spec changes** to flowwarden's wire formats, label algebra, and policy DSL.

> **Rule:** every breaking change to a spec surface listed below MUST land as an
> Accepted RFC before the change is merged.  Non-breaking additions (new optional
> fields, new error codes) only require a PR; an RFC is encouraged but not required.

---

## Spec surfaces governed by this process

| Surface | Initial RFC | Wire-format bundle(s) |
|---|---|---|
| Label Taxonomy | [RFC 0001](0001-label-taxonomy.md) | — |
| Label Lattice | [RFC 0002](0002-label-lattice.md) | — |
| Policy DSL / IR | [RFC 0003](0003-policy-dsl.md) | — |
| Provenance Graph | [RFC 0004](0004-provenance-graph.md) | `provenance_graph` |
| Attestation Bundle | [RFC 0005](0005-attestation.md) | `attestation` |
| Trace Formats | [RFC 0006](0006-trace-formats.md) | `runlog`, `replay_trace`, `static_report` |
| Marker Sidechannel | [RFC 0007](0007-marker-sidechannel.md) | — |

---

## RFC lifecycle

```
                 ┌─────────┐
  author opens   │  Draft  │
  PR with new    └────┬────┘
  rfcs/NNNN-…md       │  maintainer opens review period
                 ┌────▼────┐
                 │ Review  │
                 └────┬────┘
                      │
          ┌───────────┼───────────┐
     ┌────▼────┐ ┌────▼────┐ ┌───▼──────┐
     │Accepted │ │Rejected │ │Withdrawn │
     └─────────┘ └─────────┘ └──────────┘
```

| Status | Meaning |
|---|---|
| `Draft` | RFC is open for community comment; spec unchanged. |
| `Review` | Maintainers have opened a formal review period (≥ 7 calendar days). |
| `Accepted` | RFC is approved; the spec change may land. |
| `Rejected` | RFC was not approved; spec unchanged. |
| `Withdrawn` | Author withdrew the proposal; spec unchanged. |

---

## Numbering

RFCs are numbered sequentially starting at `0001`.  `0000` is the template — it is
not a real RFC.  Numbers are never reused.

File names follow the pattern `NNNN-slug.md` where `NNNN` is the zero-padded
four-digit number and `slug` is a short lowercase-hyphenated title.

---

## Front matter

Every RFC file (except `0000-template.md`) MUST begin with a TOML-like front matter
block delimited by `---`:

```
---
number: 0001
title: Label Taxonomy v1
status: Accepted
spec_version: fw-ifc-v0.1-draft
breaking_change: false
---
```

| Field | Type | Description |
|---|---|---|
| `number` | integer | Four-digit RFC number matching the filename. |
| `title` | string | Short human-readable title. |
| `status` | string | One of `Draft`, `Review`, `Accepted`, `Rejected`, `Withdrawn`. |
| `spec_version` | string | The FW-IFC spec version this RFC targets (from `flowwarden.spec.FW_IFC_SPEC_VERSION`). |
| `breaking_change` | bool | `true` if this RFC introduces a breaking change; `false` otherwise. |

---

## How to propose an RFC

1. Fork the repo and create a branch `rfc/NNNN-short-title`.
2. Copy `rfcs/0000-template.md` to `rfcs/NNNN-short-title.md`, filling in the front
   matter with `status: Draft` and your chosen number.
3. Fill in the template sections (Summary, Motivation, Detailed Design, Drawbacks,
   Alternatives, Prior Art, Unresolved Questions).
4. Open a PR.  The PR title should begin with `RFC NNNN:`.
5. A maintainer will move the status to `Review` once the RFC is considered ready for
   formal comment, then to `Accepted` or `Rejected` after the review period.

Breaking changes require an Accepted RFC number in the PR description before merge.
