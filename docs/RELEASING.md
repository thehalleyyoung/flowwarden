# Releasing flowwarden

This document describes how flowwarden releases are produced, signed,
and verified. It is the user-facing companion to
[`.github/workflows/release.yml`](../.github/workflows/release.yml) and
covers steps #18 and #96 of [`100_STEPS.md`](../100_STEPS.md).

The release pipeline produces five classes of signed material:

| Class | What it covers | Signing mechanism | Stored at |
| --- | --- | --- | --- |
| Git tag | Source commit | OpenPGP **or** SSH (Git's signed-tag protocol) | The repository |
| Python distributions | `flowwarden-X.Y.Z-py3-none-any.whl`, `flowwarden-X.Y.Z.tar.gz`, SBOMs | [Sigstore](https://www.sigstore.dev/) keyless via GitHub Actions OIDC | GitHub Release assets |
| Python SLSA provenance | `multiple.intoto.jsonl` — SLSA Level 3 build provenance for wheel + sdist | [`slsa-github-generator`](https://github.com/slsa-framework/slsa-github-generator) (isolated runner, separate OIDC token) | GitHub Release assets |
| `SHA256SUMS` | The hash of every release artifact | Sigstore keyless, transitively covering everything in `SHA256SUMS` | GitHub Release assets |
| Container images | `flowwarden-proxy`, `flowwarden-bench`, `fw-ifc-conformance` | [`cosign`](https://docs.sigstore.dev/cosign/) keyless OIDC + SLSA build-provenance attestation | GHCR (`ghcr.io/<org>/<image>:<tag>`) |
| Scorecards | Quarterly marker-preservation scorecard JSON files | Ed25519 signature chain + cosign in-toto attestation bundle | `benchmarks/llm-marker-preservation/scorecards/` |

Everything is verifiable using upstream tooling only (`git`,
`sigstore-python`, `cosign`, `slsa-verifier`). flowwarden ships a
convenience script
([`scripts/release/verify_artifacts.sh`](../scripts/release/verify_artifacts.sh))
but the script is unprivileged: copy-pasting the commands from the
release notes works identically.

---

## Release flow

A release is cut by pushing a signed tag of the form `vX.Y.Z`:

```bash
git switch main
git pull --ff-only
# Bump pyproject.toml + CHANGELOG.md in a normal PR first.

# Update the canonical sidechannel overhead benchmark record (Step 65).
python benchmarks/sidechannel-overhead/bench.py --iters 5000
git add benchmarks/sidechannel-overhead/last.csv
git commit -m "chore: update sidechannel overhead last.csv for vX.Y.Z"
git push

git tag --sign --message "flowwarden vX.Y.Z" vX.Y.Z
git push origin vX.Y.Z
```

The push triggers `.github/workflows/release.yml`, which runs six
sequenced jobs:

1. **`verify-tag`** — refuses to release unless `git tag --verify` on the
   pushed tag succeeds against the maintainer keyring committed under
   `docs/maintainer-keys/`. This guarantees the tag itself is signed
   before any binary artifacts are produced.

2. **`bench-overhead-gate`** — runs `flowwarden bench-overhead --iters 5000
   --fail-over-budget` and **blocks the release** if p99 overhead exceeds
   8 ms (the README target). The measured numbers are uploaded as a release
   artifact alongside `benchmarks/sidechannel-overhead/last.csv`.

3. **`build-python`** — runs `python -m build`, smokes the wheel into a
   clean venv, generates the Python SBOM
   ([`scripts/sbom/python_sbom.sh`](../scripts/sbom/python_sbom.sh)),
   then signs the wheel, sdist, and SBOM with sigstore-python using
   the workflow's OIDC token. Also exposes SHA-256 hashes of the wheel
   and sdist as a job output for the SLSA provenance job. Outputs:

   ```text
   dist/flowwarden-X.Y.Z-py3-none-any.whl
   dist/flowwarden-X.Y.Z-py3-none-any.whl.sigstore
   dist/flowwarden-X.Y.Z.tar.gz
   dist/flowwarden-X.Y.Z.tar.gz.sigstore
   dist/sbom/flowwarden-python.cdx.json
   dist/sbom/flowwarden-python.cdx.json.sigstore
   ```

3b. **`slsa-python`** *(SLSA Level 3)* — calls
    `.github/workflows/slsa-provenance.yml`, which delegates to the
    `slsa-framework/slsa-github-generator` reusable workflow running in an
    **isolated runner** with a **separate OIDC token** from the build step.
    This separation is the key SLSA Level 3 property: even if the build
    runner is compromised, the provenance is signed by an independent
    system. The output is:

    ```text
    dist/slsa/multiple.intoto.jsonl
    ```

    This file is also uploaded directly to the GitHub Release.

4. **`build-images`** — builds the three release container images,
   pushes them to GHCR with both `:vX.Y.Z` and `:latest` tags, signs
   each by digest with `cosign sign --yes`, and attaches a SLSA build
   provenance attestation via `actions/attest-build-provenance@v2`.
   Image digests are written into `dist/IMAGE_DIGESTS` for inclusion in
   the release notes.

5. **`publish-release`** — generates `dist/SHA256SUMS` covering every
   artifact, signs it with sigstore (the *transitive* signature that
   end-users verify most often), runs
   [`scripts/release/release_notes.py`](../scripts/release/release_notes.py)
   to render the body of the GitHub Release, and publishes everything
   with `softprops/action-gh-release@v2`.

If any step fails, the release is not published. The job uploads
intermediate artifacts so a maintainer can inspect what was produced
before deciding whether to re-tag.

---

## Verifying a release

The fastest path is the provided helper:

```bash
gh release download vX.Y.Z --repo flowwarden/flowwarden --dir ./flowwarden-X.Y.Z
scripts/release/verify_artifacts.sh ./flowwarden-X.Y.Z vX.Y.Z
```

The same checks expanded to manual commands:

### Git tag

```bash
git fetch --tags
git tag --verify vX.Y.Z
```

The expected output mentions one of the maintainer keys listed below.

### Wheel / sdist / SBOM

```bash
python -m pip install sigstore
python -m sigstore verify github \
    --cert-identity-regexp 'https://github.com/flowwarden/flowwarden/.github/workflows/release.yml@refs/tags/v.*' \
    --cert-oidc-issuer 'https://token.actions.githubusercontent.com' \
    --bundle flowwarden-X.Y.Z-py3-none-any.whl.sigstore \
    flowwarden-X.Y.Z-py3-none-any.whl
```

### Python wheel / sdist — SLSA Level 3 provenance

```bash
# Install the slsa-verifier CLI:
#   https://github.com/slsa-framework/slsa-verifier/releases
slsa-verifier verify-artifact \
    --provenance-path multiple.intoto.jsonl \
    --source-uri github.com/flowwarden/flowwarden \
    --source-tag vX.Y.Z \
    flowwarden-X.Y.Z-py3-none-any.whl

slsa-verifier verify-artifact \
    --provenance-path multiple.intoto.jsonl \
    --source-uri github.com/flowwarden/flowwarden \
    --source-tag vX.Y.Z \
    flowwarden-X.Y.Z.tar.gz
```

The `multiple.intoto.jsonl` file is an [in-toto](https://in-toto.io/)
DSSE bundle whose payload is a SLSA v1.0 provenance predicate. The
provenance was generated by the
[`slsa-github-generator`](https://github.com/slsa-framework/slsa-github-generator)
reusable workflow running in an **isolated runner** (separate from the
build runner, separate OIDC token). This isolation satisfies the SLSA
Level 3 requirement that the build system and the provenance signer are
separated.

> **Note on Rust binaries and npm package:** Rust crate publishing is
> gated on conformance vectors; when it lands, SLSA provenance for Rust
> binaries will be added to this workflow. The TypeScript SDK (`ts/`) is
> not yet published; SLSA provenance for the npm package will be added
> when it ships.

### `SHA256SUMS` (single signature, transitive)

```bash
sha256sum --check SHA256SUMS
python -m sigstore verify github \
    --cert-identity-regexp 'https://github.com/flowwarden/flowwarden/.github/workflows/release.yml@refs/tags/v.*' \
    --cert-oidc-issuer 'https://token.actions.githubusercontent.com' \
    --bundle SHA256SUMS.sigstore SHA256SUMS
```

A single verified `SHA256SUMS.sigstore` plus a passing `sha256sum -c`
is sufficient to trust every other artifact in the release.

### Container images

```bash
cosign verify ghcr.io/flowwarden/flowwarden-proxy:vX.Y.Z \
    --certificate-identity-regexp 'https://github.com/flowwarden/flowwarden/.github/workflows/release.yml@refs/tags/v.*' \
    --certificate-oidc-issuer 'https://token.actions.githubusercontent.com'

cosign verify-attestation --type slsaprovenance \
    --certificate-identity-regexp 'https://github.com/flowwarden/flowwarden/.github/workflows/release.yml@refs/tags/v.*' \
    --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
    ghcr.io/flowwarden/flowwarden-proxy:vX.Y.Z
```

The SLSA provenance attestation lets you confirm the workflow file,
runner, and source commit that produced the image, not merely that
*some* workflow signed it.

### Quarterly marker-preservation scorecards

Each scorecard (`benchmarks/llm-marker-preservation/scorecards/*.scorecard.json`)
carries two layers of trust:

1. **Ed25519 signature chain** — embedded in the scorecard JSON itself
   (`signature_chain` field), produced by `scripts/publish_scorecard.py`.

2. **in-toto attestation bundle** — a Sigstore DSSE envelope
   (`*.scorecard.bundle`) generated by
   `.github/workflows/attest-scorecards.yml` when the scorecard is merged
   to `main`.

Verify the in-toto attestation:

```bash
# Install cosign: https://docs.sigstore.dev/cosign/system_config/installation/
cosign verify-attestation \
    --type https://flowwarden.dev/provenance/scorecard/v1 \
    --certificate-identity-regexp \
      'https://github.com/flowwarden/flowwarden/.github/workflows/attest-scorecards.yml@.*' \
    --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
    --bundle 2026-Q2.scorecard.bundle \
    benchmarks/llm-marker-preservation/scorecards/2026-Q2.scorecard.json
```

---

## Maintainer keys

The maintainer signing keys recognized by `verify-tag` are committed
under `docs/maintainer-keys/`:

* OpenPGP public keys: `docs/maintainer-keys/*.asc`
* Allowed-signers file for SSH-signed tags: `docs/maintainer-keys/allowed_signers`

Adding or removing a maintainer key is a normal PR. The PR diff is the
audit trail; rotating a key requires a new tag signed by an existing
key (or by the root maintainer key, which is offline-only).

---

## What is *not* signed (yet)

* PyPI uploads. flowwarden does not currently auto-publish to PyPI
  from CI; see `STABILITY.md` for the policy. When that lands, the
  upload will be a separate workflow that consumes the already-signed
  wheel from the release and re-publishes it with `pypa/gh-action-pypi-publish`
  using PyPI Trusted Publishers (also OIDC, no long-lived secrets).
* Rust crates (`flowwarden-core`). Crate publishing is gated on
  conformance vectors landing — see step #24 of `100_STEPS.md`. When
  it does land, `cargo publish` will be wrapped in the same
  signed-release pipeline, the crate `.crate` files will be
  sigstore-signed alongside the wheel, and SLSA Level 3 provenance
  will be generated via `slsa-provenance.yml`.
* npm package (`ts/`). The TypeScript SDK is not yet published.  When
  it ships, SLSA Level 3 provenance will be added via a separate
  `generator_generic_slsa3` call in `slsa-provenance.yml`.

These gaps are documented so that `git tag --verify` + sigstore +
cosign + `slsa-verifier` remain the *complete* set of checks for a
release today; nothing escapes the signing pipeline by accident.
