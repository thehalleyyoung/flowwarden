# Security policy

flowwarden is a security tool — its purpose is to help operators of
LLM-agent toolchains prove that data with one label cannot reach a
sink that should never see it. A vulnerability in flowwarden may
therefore translate directly into a vulnerability in a downstream
agent system. We treat security reports with corresponding urgency.

## Supported versions

flowwarden is **pre-v0**. Until the v0.1 release, security fixes are
provided on the `main` branch only. After v0.1 is tagged, the table
below will list the supported minor lines.

| Version  | Supported          |
|----------|--------------------|
| `main`   | :white_check_mark: |
| < 0.1    | Pre-release; please upgrade to `main` |

## Reporting a vulnerability

**Do not open a public GitHub issue or pull request for a suspected
vulnerability.** Public reports give an attacker time to exploit the
issue before a fix is available.

Use one of these channels instead, in order of preference:

1. **GitHub Security Advisories** — go to the repository's
   [Security → Advisories → "Report a vulnerability"][gh-sa] page.
   This opens a private channel scoped to the maintainers.
2. **Email** — send a PGP-encrypted message to
   `security@flowwarden.dev`. Maintainer keys live in
   `docs/maintainer-keys/`.

Please include:

- a short description of the issue and the impact you believe it
  has,
- the affected version / commit SHA,
- a minimal reproducer (a failing test, a `policy.fw`, or a script),
  ideally runnable against `tests/fixtures/`,
- any logs, attestations, or `flowwarden trace --explain` output
  that illustrates the bug,
- whether you have a suggested fix.

## Our commitments

When you report privately we will:

1. **Acknowledge** receipt within **2 business days**.
2. **Triage** to confirm the issue and assign a severity within
   **5 business days**, using the rough scale below.
3. **Fix** on a timeline proportionate to severity (see below).
4. **Credit** you in the release notes (`CHANGELOG.md`) and in the
   advisory unless you ask us not to.
5. **Publish a CVE** for any issue we deem `medium` or higher.

### Severity scale & target fix windows

| Severity | Examples                                                                                          | Target |
|----------|---------------------------------------------------------------------------------------------------|--------|
| Critical | Forbidden flow silently allowed; signed attestation accepted with forged signature; remote code execution in any shipped CLI. | 7 days |
| High     | Marker preservation broken on a default-supported model in a way that produces false negatives in the runtime guard. | 14 days |
| Medium   | Static-analyser misses a documented flow pattern; non-deterministic attestation output; policy DSL parses an invalid program without error. | 30 days |
| Low      | Information disclosure in CLI errors; non-security correctness bugs that *increase* false positives only. | Next release |

If you need an exception (e.g. coordinated disclosure with a vendor
whose model you are testing against), tell us up front and we will
align our timeline to yours.

## Scope

The following are **in scope** and we want to hear about them:

- Bypasses of any rule expressible in the shipped policy DSL.
- Marker-sidechannel evasions that defeat the embedding fallback as
  well (i.e. the runtime fails closed nowhere).
- Forged or replayable `ProvenanceAttestation` files.
- Cache-poisoning of the static analyser's incremental cache
  (Step 41).
- Path traversal / sandbox escape in any flowwarden CLI subcommand.
- Vulnerabilities in `flowwarden-core/` (Rust) or
  `flowwarden-proxy/` (Rust) that affect the Python package's
  guarantees.
- Vulnerabilities in the bundled GitHub Action / GitLab CI templates
  under `flowwarden/ci/templates/`.

The following are **out of scope** (please use a regular issue):

- Reports against test fixtures (`tests/fixtures/`,
  `tests/_corpora/…`).
- Reports against pre-stable APIs in `flowwarden.experimental.*` —
  these are explicitly unstable.
- Denial of service achievable only by feeding flowwarden a policy
  file the operator authored themselves.
- LLM model behaviour. flowwarden treats the model as untrusted by
  design; "the model paraphrased the data" is not a flowwarden bug
  unless the marker sidechannel + embedding fallback together missed
  it.

## Hardening guidance for operators

If you operate a flowwarden deployment, please:

- Pin the policy file by `policy.fw@sha256:` content address
  (Step 52) and verify the hash in your deployment pipeline.
- Run `flowwarden verify` over every emitted attestation; do not
  rely on the runtime guard's in-process checks alone.
- Rotate Ed25519 signing keys per `docs/RELEASING.md`.
- Subscribe to GitHub Security Advisories for this repository.

[gh-sa]: https://github.com/halleyyoung/flowwarden/security/advisories/new
