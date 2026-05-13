# Flowwarden Attestation Conformance Suite

This directory contains an **independent, self-contained** conformance suite
for the flowwarden v1 attestation wire format.  It can be run by any third
party — regulators, customers, auditors — **without installing the
`flowwarden` package**.

## What is verified

| Check | Description |
|---|---|
| Required fields | `schema`, `run_id`, `response_hash`, `provenance_graph_hash`, `signer` must be present and non-empty. |
| Hash formats | `response_hash` and `provenance_graph_hash` must match `sha256:<64 lowercase hex>`. |
| Label inheritance | Each entry must have `output_bytes: [int≥0, int≥0]` and `labels: [string, ...]`. |
| Policy decisions | Each entry's `decision` field must be one of `ALLOW`, `FORBID`, `WARN`. |
| Ed25519 chain | Every `signature_chain` entry is verified cryptographically (RFC 8032). The chain is tamper-evident: each link signs the attestation body plus all prior links. |
| HMAC-SHA256 | `verify_hmac_sig(bundle, secret)` checks the legacy `sig` field. |
| Unsigned advisory | If neither `sig` nor `signature_chain` is present, a warning is emitted (not an error). |

## Files

```
tests/conformance/attestation/
├── README.md                    ← this file
├── verifier.py                  ← standalone stdlib-only verifier (copy this!)
├── test_conformance.py          ← pytest test suite + standalone runner
└── fixtures/
    ├── valid_minimal.json                  ← minimal required fields
    ├── valid_with_ed25519.json             ← single Ed25519 chain entry
    ├── valid_two_signers.json              ← two-entry Ed25519 chain
    ├── invalid_missing_fields.json         ← required fields absent
    ├── invalid_hash_format.json            ← hashes in wrong format
    ├── invalid_ed25519_tampered.json       ← chain sig with one flipped byte
    ├── invalid_bad_label_inheritance.json  ← label_inheritance entry missing output_bytes
    └── invalid_bad_chain_prev.json         ← chain entry wrong prev pointer
```

## Quickstart — pytest (recommended)

```bash
# From the repo root:
pytest tests/conformance/attestation/ -v

# Or from this directory:
cd tests/conformance/attestation
pytest -v
```

## Quickstart — standalone (no pytest, no flowwarden)

Copy `verifier.py` and `fixtures/` to any Python 3.10+ environment, then:

```bash
# Verify a single file:
python verifier.py fixtures/valid_minimal.json

# Verify your own attestation:
python verifier.py /path/to/my-run-attestation.json

# Run all conformance tests without pytest:
python test_conformance.py
```

## Using the verifier as a library

```python
from verifier import verify_attestation, verify_attestation_file

# From a dict (already parsed from JSON):
import json
with open("my-attestation.json") as f:
    bundle = json.load(f)
result = verify_attestation(bundle)
if result.ok:
    print("Attestation is valid")
else:
    for error in result.errors:
        print("ERROR:", error)

# From a file path:
result = verify_attestation_file("my-attestation.json")
assert result.ok, result.errors
```

## Ed25519 chain format

Each `signature_chain` entry has the following structure:

```json
{
  "alg": "ed25519",
  "signer": "did:key:z6Mk…",
  "sig": "ed25519:<128 lowercase hex>",
  "prev": null
}
```

- `signer` is a W3C DID-key encoding of the Ed25519 public key
  (multicodec `0xed01` + multibase `z` base58btc).
- `sig` is the 64-byte Ed25519 signature over
  `canonical_json({"body": <attestation_body>, "chain": <prior_chain_entries>})`.
- `prev` is the `sig` field of the immediately preceding chain entry,
  or `null` for the first entry.  This makes the chain tamper-evident.

See `verifier.py` for the complete pure-Python implementation.

## Attestation body fields

The "body" covered by every signature is:

```json
{
  "schema":                "cyclonedx-ai/1.0-flowwarden",
  "run_id":                "<stable per-run id>",
  "response_hash":         "sha256:<64 hex>",
  "provenance_graph_hash": "sha256:<64 hex>",
  "label_inheritance":     [...],
  "policy_version":        "<policy file hash or version string>",
  "policy_decisions":      [...],
  "signer":                "<did:key:… or custom identifier>"
}
```

The canonical JSON is produced with `sort_keys=True, separators=(",", ":")`.
