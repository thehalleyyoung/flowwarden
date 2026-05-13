# flowwarden Governance

This document describes how the flowwarden project is governed,
who can make decisions, how contributions are reviewed and merged,
how maintainers are added or removed, and what the trademark policy
is for the project name and logo.

flowwarden is a **community-governed open-source project** released
under the Apache-2.0 license.  The project aspires to join a neutral
foundation (Linux Foundation or CNCF sandbox) once it reaches v0.1
stability; this document will be superseded at that point by the
foundation's standard governance template.

---

## Table of contents

1. [Charter](#1-charter)
2. [Roles](#2-roles)
3. [Maintainer list](#3-maintainer-list)
4. [Decision-making](#4-decision-making)
5. [Contribution process](#5-contribution-process)
6. [RFC process](#6-rfc-process)
7. [Releases](#7-releases)
8. [Maintainer lifecycle](#8-maintainer-lifecycle)
9. [Trademark policy](#9-trademark-policy)
10. [Code of Conduct](#10-code-of-conduct)
11. [Amendments](#11-amendments)

---

## 1. Charter

### 1.1 Mission

flowwarden is a cross-tool dataflow taint analyzer for LLM-agent
toolchains.  Its mission is to give developers and operators of
LLM-based agents the ability to:

* **track** where every byte of every tool output came from (source
  labelling and label propagation through LLM rewrite steps);
* **enforce** declarative information-flow-control policies at runtime
  and statically before deployment; and
* **attest** each run with a machine-verifiable, signed provenance
  graph that an auditor or regulator can verify offline.

### 1.2 Scope

In scope:

* Python SDK (`flowwarden/`), Rust core library (`flowwarden-core/`),
  proxy sidecar (`flowwarden-proxy/`), and future SDKs (`ts/`, etc.).
* The policy DSL, label taxonomy, wire formats, and CLI.
* Adapter integrations with LLM frameworks (OpenAI, Anthropic, Bedrock,
  vLLM, LangChain, MCP, CrewAI, AutoGen).
* Benchmarks, conformance suites, attestation formats.

Out of scope:

* Per-call policy engines, prompt classifiers, or generic SAST tooling
  — refer to the "Why nothing else fills this gap" section of the README.
* Legal advice on regulatory compliance (the policy templates are
  reference implementations, not legal opinions).

### 1.3 Neutral-foundation roadmap

The project will apply to the **Linux Foundation** (or **CNCF sandbox**
track) once the following milestones are met:

| Milestone | Target |
|-----------|--------|
| v0.1 stable release with signed attestations | before application |
| ≥ 3 maintainers from ≥ 2 organisations | before application |
| Security policy with a tracked CVE response | already present (`SECURITY.md`) |
| Completed governance documentation (this file) | ✓ |
| CODE_OF_CONDUCT.md adopted | see §10 |

Until foundation affiliation is complete, this document and the
maintainer quorum described below constitute the project's governance.

---

## 2. Roles

| Role | Description |
|------|-------------|
| **Contributor** | Anyone who opens an issue, submits a PR, improves documentation, or participates in discussions. No formal process — just open a PR. |
| **Reviewer** | A contributor granted `triage` or `write` GitHub access; reviews PRs and triages issues but cannot merge to `main`. |
| **Maintainer** | Has `maintain` or `admin` GitHub access; merges PRs, cuts releases, and has a named key in `docs/maintainer-keys/`. |
| **Lead Maintainer** | One Maintainer designated as the tie-breaker and primary point of contact for the foundation, security reporters, and legal matters. |

The Lead Maintainer is listed in §3.  Any Maintainer may call a vote
(§4) to change the Lead Maintainer designation.

---

## 3. Maintainer list

| Name | GitHub handle | Org affiliation | GPG / SSH key | Status |
|------|--------------|-----------------|---------------|--------|
| flowwarden contributors | _(bootstrap)_ | — | see `docs/maintainer-keys/` | Active |

> **Bootstrap note.** The project is pre-v0.1.  Before the first
> signed release, at least one maintainer must commit their public key
> to `docs/maintainer-keys/` (see `docs/maintainer-keys/README.md`).
> This table will be expanded to name individual maintainers at that
> point.  Until then, pull-request merge rights are held by the
> repository owner(s) listed in the GitHub organisation.

### 3.1 Emeritus maintainers

Maintainers who have stepped back from active review but wish to
remain credited:

_(none yet)_

---

## 4. Decision-making

flowwarden uses **lazy consensus with a fallback vote**.

### 4.1 Lazy consensus

Most day-to-day decisions (PR merges, dependency bumps, minor
documentation changes) are made by lazy consensus: a Maintainer
approves the change and merges after a 48-hour waiting period (24
hours for security fixes) with no blocking objection from another
Maintainer.

### 4.2 Formal vote

The following changes require a formal vote:

* Adding or removing a Maintainer (§8).
* Changing this governance document.
* Changing the project name or logo.
* Applying for or accepting foundation affiliation.
* Deprecating or removing a semver-stable public API symbol.
* Issuing a v1.0 release.

A formal vote is conducted in a public GitHub Discussion (or, before
that feature is available, a GitHub Issue tagged `governance`).
Voting period is **7 calendar days**.  The result is decided by a
**simple majority of active Maintainers**.  Quorum is 2 Maintainers
(or all Maintainers if fewer than 2 exist).

### 4.3 Tie-breaking

If a formal vote ends in an exact tie, the Lead Maintainer casts the
deciding vote.

### 4.4 Security-sensitive decisions

Decisions that involve an undisclosed vulnerability follow the
responsible disclosure process in `SECURITY.md` rather than the
public vote process.

---

## 5. Contribution process

1. **Open an issue** (bug, feature request, or design question) before
   writing significant code — it avoids duplicate work.
2. **Fork and branch** — name your branch `<type>/<short-description>`
   (e.g., `fix/openai-shim-streaming`, `feat/sqlite-backend`).
3. **Write tests** — all PRs must maintain or improve coverage; the
   CI gate in `.github/workflows/ci.yml` must stay green.
4. **Open a PR** against `main`; fill in the template.
5. **Review** — at least one Maintainer approves; large or
   API-surface-touching PRs require two approvals.
6. **Merge** — the approving Maintainer squash-merges or merge-commits
   after the 48-hour lazy-consensus window.

Significant new features that touch a wire format, the policy DSL, or
the public API surface require an RFC (§6) before a PR is opened.

---

## 6. RFC process

The `rfcs/` directory holds design documents for breaking or
significant changes.  The RFC process is described in the README of
that directory.  In brief:

1. Copy `rfcs/0000-template.md` to `rfcs/NNNN-short-title.md`.
2. Fill in the motivation, design, drawbacks, alternatives, and
   unresolved questions.
3. Open a PR; the RFC enters **Active Review** for at least 14 days.
4. The Maintainer team votes (§4.2) to Accept, Reject, or Postpone.
5. An Accepted RFC becomes the specification for the implementing PR.

---

## 7. Releases

Releases are governed by `docs/RELEASING.md`.  In summary:

* Every release is tagged `vX.Y.Z` and signed by a Maintainer whose
  key is present in `docs/maintainer-keys/`.
* flowwarden follows [Semantic Versioning 2.0](https://semver.org/).
  The semver-covered public API surface is defined by `flowwarden/stable.py`
  and pinned by `tests/fixtures/public_api/snapshot.json`.
* Pre-v1.0: minor version bumps may include breaking changes with a
  `BREAKING:` prefix in the CHANGELOG entry.
* Post-v1.0: breaking changes require a major version bump and a
  deprecation cycle of at least one minor release.

---

## 8. Maintainer lifecycle

### 8.1 Becoming a Maintainer

Any active Contributor (≥ 3 merged PRs, or equivalent contribution in
reviews/documentation) may be nominated by an existing Maintainer.
Nomination is a GitHub Discussion tagged `governance:nomination`.
Approval requires a formal vote (§4.2) with a 7-day window.  On
approval, the new Maintainer:

1. Is added to the table in §3 of this file.
2. Commits their GPG / SSH public key to `docs/maintainer-keys/`.
3. Is granted `maintain` access on the GitHub repository.

### 8.2 Stepping down

A Maintainer may step down at any time by opening a PR that:

1. Moves their entry from the active table (§3) to the Emeritus table.
2. Removes their key from `docs/maintainer-keys/` (or archives it as
   `<id>.asc.retired`).
3. Revokes their GitHub access.

### 8.3 Involuntary removal

A Maintainer may be removed by formal vote (§4.2) for:

* Violation of the Code of Conduct (§10).
* Sustained inactivity (no review, merge, or public communication for
  12 months) after a 30-day notice period.
* Serious breach of the security or trademark policies.

---

## 9. Trademark policy

**"flowwarden"** is the project name.  Until the project is donated to
a neutral foundation, the trademark is held by the repository owner(s).

### 9.1 Permitted uses

* **Referring to the project** — "flowwarden", "the flowwarden SDK",
  "a flowwarden adapter" — is always permitted in documentation, blog
  posts, academic papers, and presentations.
* **Certified adapters** — a framework integration that passes the
  conformance suite (`tests/conformance/`) may be described as
  **"flowwarden-certified"** in its README and package metadata.
* **Forks** — you may fork flowwarden under the Apache-2.0 terms but
  must choose a different name for your distribution.

### 9.2 Prohibited uses

* Publishing a PyPI / npm / crates.io package named exactly
  `flowwarden` that is not the official project.
* Using "flowwarden" in a product name in a way that implies official
  endorsement without written permission from the Lead Maintainer.
* Claiming a commercial product is "powered by flowwarden" if the
  adapter has not passed the conformance suite.

### 9.3 Foundation transfer

On foundation acceptance, this trademark policy is superseded by the
foundation's standard trademark policy, and the trademark is
transferred to the foundation.

---

## 10. Code of Conduct

flowwarden adopts the **Contributor Covenant v2.1** as its Code of
Conduct.  The full text lives at `CODE_OF_CONDUCT.md` (to be added
alongside this file).  Reports are directed to the Lead Maintainer
via the address listed in `SECURITY.md`.

> **TODO (§10):** Create `CODE_OF_CONDUCT.md` from the Contributor
> Covenant v2.1 template and add the enforcement contact address.

---

## 11. Amendments

Amendments to this document follow the formal vote process (§4.2).
The PR diff, vote record, and merge timestamp are the source of truth
for the governance history.

---

*Last updated: 2026-05-12.  This document supersedes any earlier
governance notes scattered across issue threads.*
