#!/usr/bin/env python3
"""scripts/release/release_notes.py

Render the GitHub release body for a flowwarden tag.

The release notes are deterministic and include:

* the tag name and the git commit it points at,
* the section of CHANGELOG.md that matches this tag,
* a copy-pasteable SHA256SUMS table,
* container image references with their sha256 digests (when supplied),
* verification instructions (sigstore for sdist/wheel/SBOMs, cosign for
  containers, GPG/SSH for the git tag).

This script is invoked by .github/workflows/release.yml during a tag
build. It reads ``dist/SHA256SUMS`` (produced by checksums.sh) and an
optional ``dist/IMAGE_DIGESTS`` file with one ``image@sha256:...`` per
line, written by the container build step.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import os
import pathlib
import re
import subprocess
import sys
import textwrap


REPO_SLUG_DEFAULT = "flowwarden/flowwarden"


def _git(*args: str) -> str:
    return subprocess.check_output(["git", *args], text=True).strip()


def _changelog_section(changelog: pathlib.Path, tag: str) -> str:
    """Return the CHANGELOG.md section for ``tag``.

    Falls back to ``[Unreleased]`` so the first signed pre-release is
    still descriptive. Returns ``""`` if the changelog is missing or
    contains no recognizable section.
    """
    if not changelog.exists():
        return ""
    text = changelog.read_text(encoding="utf-8")
    # Strip the leading "v" so the header lookup matches both `## [0.1.0]`
    # and `## [0.1.0] - 2025-01-01` style entries.
    version = tag.lstrip("v")
    candidates = [
        rf"^##\s*\[{re.escape(version)}\].*?(?=^##\s|\Z)",
        rf"^##\s*\[Unreleased\].*?(?=^##\s|\Z)",
    ]
    for pat in candidates:
        m = re.search(pat, text, flags=re.MULTILINE | re.DOTALL)
        if m:
            return m.group(0).strip()
    return ""


def _sha256sums_table(sums_file: pathlib.Path) -> str:
    if not sums_file.exists():
        return "_SHA256SUMS not produced — release artifacts unavailable._"
    rows = ["| File | SHA-256 |", "| --- | --- |"]
    for line in sums_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        # `sha256sum` format: "<digest>  <name>" (two spaces).
        digest, _, name = line.partition("  ")
        if not digest or not name:
            continue
        rows.append(f"| `{name}` | `{digest}` |")
    return "\n".join(rows)


def _image_digests(digests_file: pathlib.Path) -> str:
    if not digests_file.exists():
        return ""
    rows = ["| Image | Digest |", "| --- | --- |"]
    for line in digests_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # Accept either "image@sha256:..." or "image<tab>sha256:..." form.
        if "@" in line:
            name, _, digest = line.partition("@")
        else:
            name, _, digest = line.partition("\t")
        if not name or not digest:
            continue
        rows.append(f"| `{name.strip()}` | `{digest.strip()}` |")
    return "\n".join(rows) if len(rows) > 2 else ""


def _verification_block(tag: str, slug: str) -> str:
    return textwrap.dedent(
        f"""
        ## Verifying this release

        Every artifact below is signed. Verification requires no flowwarden-specific
        tooling — only the upstream sigstore and cosign CLIs.

        ### 1. Verify the git tag signature

        ```bash
        git fetch --tags
        git tag --verify {tag}
        ```

        Maintainer keys live in [`docs/RELEASING.md`](https://github.com/{slug}/blob/{tag}/docs/RELEASING.md#maintainer-keys).

        ### 2. Verify checksums

        ```bash
        # download SHA256SUMS, the *.sigstore bundle, and every artifact you care about
        sha256sum --check SHA256SUMS
        ```

        ### 3. Verify the sigstore signature on `SHA256SUMS`

        ```bash
        python -m pip install sigstore
        python -m sigstore verify github \\
            --cert-identity-regexp 'https://github.com/{slug}/.github/workflows/release.yml@refs/tags/v.*' \\
            --cert-oidc-issuer 'https://token.actions.githubusercontent.com' \\
            --bundle SHA256SUMS.sigstore SHA256SUMS
        ```

        Because the bundle covers `SHA256SUMS`, and `SHA256SUMS` covers every
        wheel / sdist / SBOM in the release, one signature transitively
        attests to all of them.

        ### 4. Verify container images

        ```bash
        cosign verify ghcr.io/{slug.split('/')[0]}/flowwarden-proxy:{tag} \\
            --certificate-identity-regexp 'https://github.com/{slug}/.github/workflows/release.yml@refs/tags/v.*' \\
            --certificate-oidc-issuer 'https://token.actions.githubusercontent.com'
        ```

        Each container image also has an attached SLSA build provenance
        attestation, viewable with:

        ```bash
        cosign verify-attestation --type slsaprovenance \\
            --certificate-identity-regexp 'https://github.com/{slug}/.github/workflows/release.yml@refs/tags/v.*' \\
            --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \\
            ghcr.io/{slug.split('/')[0]}/flowwarden-proxy:{tag}
        ```
        """
    ).strip()


def render(
    *,
    tag: str,
    commit: str,
    changelog_section: str,
    sums_table: str,
    images_table: str,
    slug: str,
    build_time: str,
) -> str:
    parts: list[str] = []
    parts.append(f"# flowwarden {tag}")
    parts.append("")
    parts.append(f"Tag commit: `{commit}`  ·  Built at: `{build_time}`")
    parts.append("")
    if changelog_section:
        parts.append("## Changelog")
        parts.append("")
        parts.append(changelog_section)
        parts.append("")
    parts.append("## Artifact checksums")
    parts.append("")
    parts.append(sums_table)
    parts.append("")
    if images_table:
        parts.append("## Container images")
        parts.append("")
        parts.append(images_table)
        parts.append("")
    parts.append(_verification_block(tag, slug))
    parts.append("")
    return "\n".join(parts)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--tag", required=True, help="release tag, e.g. v0.1.0")
    p.add_argument("--dist-dir", default="dist")
    p.add_argument("--changelog", default="CHANGELOG.md")
    p.add_argument(
        "--repo-slug",
        default=os.environ.get("GITHUB_REPOSITORY", REPO_SLUG_DEFAULT),
    )
    p.add_argument("--out", default="-", help="output path or '-' for stdout")
    args = p.parse_args(argv)

    dist = pathlib.Path(args.dist_dir)
    sums = _sha256sums_table(dist / "SHA256SUMS")
    images = _image_digests(dist / "IMAGE_DIGESTS")
    changelog = _changelog_section(pathlib.Path(args.changelog), args.tag)

    try:
        commit = _git("rev-parse", args.tag)
    except subprocess.CalledProcessError:
        commit = _git("rev-parse", "HEAD")

    body = render(
        tag=args.tag,
        commit=commit,
        changelog_section=changelog,
        sums_table=sums,
        images_table=images,
        slug=args.repo_slug,
        build_time=_dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
    )

    if args.out == "-":
        sys.stdout.write(body)
    else:
        pathlib.Path(args.out).write_text(body, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
