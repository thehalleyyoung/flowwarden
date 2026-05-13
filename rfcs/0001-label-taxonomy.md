---
number: 0001
title: Label Taxonomy v1
status: Accepted
spec_version: fw-ifc-v0.1-draft
breaking_change: false
---

# RFC 0001 — Label Taxonomy v1

## Summary

Establishes the initial FW-IFC label taxonomy: the set of built-in label names,
their semantics, and the rules for user-defined extensions.

## Motivation

A shared taxonomy lets policy authors, adapter authors, and compliance teams use a
common vocabulary.  Without a canonical taxonomy, each deployment invents its own
label names, making policies non-portable and attestations non-comparable.

## Detailed design

The taxonomy is stored in `flowwarden.spec.LABEL_TAXONOMY_SPEC` (an immutable
`MappingProxyType`) and defines the following top-level namespaces:

| Namespace | Description |
|---|---|
| `pii` | Personally-identifiable information (GDPR, CCPA). |
| `phi` | Protected health information (HIPAA). |
| `pci` | Payment-card data (PCI-DSS). |
| `secret` | Secrets, credentials, API keys. |
| `internal` | Internal-only data (not for external disclosure). |
| `external` | Data that originated outside the trust boundary. |
| `public` | Explicitly cleared for public disclosure. |

Labels MAY carry attributes (key-value pairs) for refinement, e.g.
`pii[subject=user_id]`.  Attribute keys and values are arbitrary strings;
the taxonomy makes no normative claims about attribute vocabularies.

User-defined label names MUST NOT begin with a reserved namespace prefix
(the seven namespaces above).  Reserved namespaces are case-insensitive.

## Drawbacks

A small fixed taxonomy creates friction for domains with very different
classification schemes.  The attribute system mitigates this by allowing
refinement without namespace collisions.

## Alternatives

A fully open taxonomy (no reserved names) was considered.  It was rejected
because portable policies require a shared vocabulary for at least the most
common categories.

## Prior art

- NIST SP 800-53 information classification levels.
- AWS Macie classification categories.
- Microsoft Purview sensitivity labels.

## Unresolved questions

- Should sub-namespaces (e.g. `pii.financial`) be reserved in v1?
