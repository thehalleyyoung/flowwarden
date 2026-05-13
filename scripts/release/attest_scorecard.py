#!/usr/bin/env python3
"""scripts/release/attest_scorecard.py

Generate an in-toto Statement (predicate) for a flowwarden
marker-preservation scorecard JSON file.

The Statement follows the `in-toto.io/Statement/v1` envelope and uses
a custom predicate type
`https://flowwarden.dev/provenance/scorecard/v1`.

This script is the offline half of the two-step attestation process:

  1. **This script** produces a ``<quarter>.scorecard.intoto.json``
     predicate referencing the scorecard file by SHA-256 digest.

  2. **cosign attest-blob** (run in CI, see
     ``.github/workflows/attest-scorecards.yml``) wraps the predicate
     in a DSSE envelope, signs it with GitHub's OIDC token (keyless
     Sigstore), and uploads the bundle alongside the scorecard.

End users verify the attestation with::

    cosign verify-attestation \\
        --type https://flowwarden.dev/provenance/scorecard/v1 \\
        --certificate-identity-regexp '…/attest-scorecards.yml@…' \\
        --certificate-oidc-issuer https://token.actions.githubusercontent.com \\
        <scorecard-path>

Usage::

    python3 scripts/release/attest_scorecard.py \\
        --scorecard benchmarks/llm-marker-preservation/scorecards/2026-Q2.scorecard.json \\
        --out benchmarks/llm-marker-preservation/scorecards/2026-Q2.scorecard.intoto.json

    # override the recorded flowwarden version:
    python3 scripts/release/attest_scorecard.py \\
        --scorecard ... --out ... --version 0.1.0

The ``--out`` file is the **predicate** JSON.  Pass it to
``cosign attest-blob --predicate <out>`` to produce the signed bundle.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

STATEMENT_TYPE: str = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE: str = "https://flowwarden.dev/provenance/scorecard/v1"


def sha256_file(path: Path) -> str:
    """Return ``sha256:<hex>`` digest of *path*."""
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def build_statement(
    scorecard_path: Path,
    flowwarden_version: str | None = None,
) -> dict:
    """Build an in-toto Statement referencing *scorecard_path*.

    Parameters
    ----------
    scorecard_path:
        Path to the scored ``.scorecard.json`` file.  The file is read
        to extract quarter / corpus metadata for the predicate.
    flowwarden_version:
        When supplied, overrides ``flowwarden_version`` from the scorecard
        JSON (useful when the scorecard was produced by a dev build).

    Returns
    -------
    dict
        A fully-formed in-toto Statement ready to be serialised to JSON
        and passed to ``cosign attest-blob --predicate``.
    """
    raw = json.loads(scorecard_path.read_text(encoding="utf-8"))
    quarter: str = raw.get("quarter", "unknown")
    fw_version: str = flowwarden_version or raw.get("flowwarden_version", "0.0.0")

    digest_str = sha256_file(scorecard_path)
    hex_digest = digest_str.split(":", 1)[1]

    return {
        "_type": STATEMENT_TYPE,
        "subject": [
            {
                "name": scorecard_path.name,
                "digest": {"sha256": hex_digest},
            }
        ],
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "quarter": quarter,
            "flowwardenVersion": fw_version,
            "generatedAt": raw.get("generated_at", ""),
            "attestedAt": datetime.now(tz=timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
            "corpusSha256": raw.get("corpus_sha256", ""),
            "schemaVersion": raw.get("schema_version", "1"),
        },
    }


def main(argv: list[str] | None = None) -> int:
    """CLI entry point; returns exit code."""
    parser = argparse.ArgumentParser(
        description=(
            "Generate an in-toto Statement predicate for a flowwarden "
            "marker-preservation scorecard."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "--scorecard",
        required=True,
        type=Path,
        metavar="PATH",
        help="Path to the .scorecard.json file.",
    )
    parser.add_argument(
        "--out",
        required=True,
        type=Path,
        metavar="PATH",
        help="Output path for the in-toto Statement JSON (predicate).",
    )
    parser.add_argument(
        "--version",
        default=None,
        metavar="VER",
        help="Override the flowwarden version recorded in the predicate.",
    )
    args = parser.parse_args(argv)

    if not args.scorecard.is_file():
        print(
            f"attest_scorecard: scorecard not found: {args.scorecard}",
            file=sys.stderr,
        )
        return 1

    statement = build_statement(args.scorecard, flowwarden_version=args.version)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(statement, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(f"attest_scorecard: wrote in-toto statement → {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
