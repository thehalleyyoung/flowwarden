# `releases/` — quarterly release-attestation packs

Each subdirectory corresponds to one quarter (``YYYY-QN``) and contains
the signed release-attestation pack for every flowwarden release that
landed in that quarter.

## Directory layout

```
releases/
  README.md                        ← this file
  YYYY-QN/
    release-attestation-pack-X.Y.Z.tar.gz   ← the full bundle
    SHA256SUMS                               ← sha256 of the tarball itself
```

### Inside `release-attestation-pack-X.Y.Z.tar.gz`

```
manifest.json       # signed manifest (body + Ed25519 signature_chain)
SHA256SUMS          # sha256 of every file inside the pack
wheels/             # Python wheels (*.whl) and sdist (*.tar.gz)
binaries/           # Rust binary tarballs
sboms/              # CycloneDX-AI BOM files (*.bom.json)
signatures/         # Ed25519 .sig.json for every wheel / binary / SBOM
rekor/              # Sigstore Rekor inclusion proofs (*.rekor.json)
                    #   (empty when --anchor sigstore was not used)
```

## Verification

### Python API (offline)

```python
from flowwarden.release_pack import load_and_verify_pack
from pathlib import Path

ok, report = load_and_verify_pack(
    Path("releases/2026-Q2/release-attestation-pack-0.1.0.tar.gz")
)
assert ok, report   # "OK" on success; human-readable reason on failure
```

`load_and_verify_pack` checks:

1. The tarball is readable and contains `manifest.json`.
2. The manifest `signature_chain` is a valid Ed25519 chain.
3. Every file listed in `contents` is present and its SHA-256 matches.

It does **not** require a network connection.

### Command-line (offline)

```bash
# Verify the outer SHA256SUMS first:
sha256sum --check releases/2026-Q2/SHA256SUMS

# Then inspect / verify the pack:
python3 - <<'EOF'
from flowwarden.release_pack import load_and_verify_pack
from pathlib import Path
ok, report = load_and_verify_pack(
    Path("releases/2026-Q2/release-attestation-pack-0.1.0.tar.gz")
)
print("OK" if ok else f"FAIL: {report}")
EOF
```

### Rekor / Sigstore (online)

When `rekor/` inside the pack is non-empty, each `*.rekor.json` file is a
Sigstore Rekor log entry with an inclusion proof.  You can verify the
structural Merkle math offline via:

```python
from flowwarden.rekor import RekorLogEntry, verify_rekor_inclusion_math
import json

entry = RekorLogEntry.from_json(
    json.loads(open("releases/2026-Q2/.../rekor/flowwarden-0.1.0-py3-none-any.whl.rekor.json").read())
)
assert verify_rekor_inclusion_math(entry)
```

Full Rekor transparency verification (confirming the root hash is
authentic Rekor output) requires either the Rekor signed tree head or a
live call to `https://rekor.sigstore.dev`.

## Creating a new pack

```bash
# Generate a release key (first time only):
python3 scripts/release/create_release_attestation_pack.py \
    --generate-key releases/maintainer.key.json \
    --version 0.1.0 \
    --quarter 2026-Q2

# Subsequent releases (use the existing key):
python3 scripts/release/create_release_attestation_pack.py \
    --key releases/maintainer.key.json \
    --version 0.2.0 \
    --quarter 2026-Q3 \
    --wheels dist/ \
    --binaries target/release-artifacts/ \
    --sboms dist/sboms/
```

> **Security note** — the `releases/maintainer.key.json` file contains
> the Ed25519 **private seed**.  Do not commit it to the repository.
> In CI, store it as an encrypted secret and pass the path via the
> `--key` flag.

## Schema

The manifest body has `"schema": "flowwarden.release_pack.v1"` and is
defined by the constant `flowwarden.release_pack.MANIFEST_SCHEMA`.
Additions to the body are backward-compatible as long as the
`signature_chain` is recomputed over the new body.  Breaking changes
must increment the schema version.
