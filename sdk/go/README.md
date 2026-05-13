# flowwarden Go SDK — Attestation Verifier

Go module: `github.com/halleyyoung/flowwarden/sdk/go`

Provides **offline Ed25519 signature-chain verification** for
[flowwarden](https://github.com/halleyyoung/flowwarden) provenance
attestations — no Python runtime required. Designed for use in
cloud-native sidecars (Envoy / Istio external-authz filters, admission
webhooks) that need to verify attestations at request time.

## Features

- Parse flowwarden attestation JSON.
- Verify the full Ed25519 signature chain (including multi-signer
  counter-sign chains).
- Python-compatible canonical JSON (sorted keys, `ensure_ascii=True`,
  no HTML escaping) so Go and Python verifiers agree on every byte.
- `did:key` decode (W3C multicodec `0xed01`, base58btc).
- Zero dependencies beyond the Go standard library.

## Quick start

```go
import flowwarden "github.com/halleyyoung/flowwarden/sdk/go"

// Parse + verify in one step:
if err := flowwarden.Verify(attestationJSONBytes); err != nil {
    log.Fatalf("attestation invalid: %v", err)
}

// Or parse first, then inspect fields:
att, err := flowwarden.ParseAttestation(attestationJSONBytes)
if err != nil { … }
fmt.Println("run_id:", att.RunID)
if err := flowwarden.VerifySignatureChain(att); err != nil { … }
```

## Wire format

A flowwarden attestation is a JSON object whose `signature_chain` field
holds an ordered list of Ed25519 signatures:

```json
{
  "run_id": "…",
  "schema": "cyclonedx-ai/1.0-flowwarden",
  "signer": "did:key:z6Mk…",
  …
  "signature_chain": [
    {
      "alg":    "ed25519",
      "signer": "did:key:z6Mk…",
      "sig":    "ed25519:<128 hex chars>",
      "prev":   null
    }
  ]
}
```

Each chain entry signs `canonical_json({"body": <attestation body>, "chain":
[prior_entries…]})`. The body is the subset of the attestation fields that
were signed (see `buildBody` in `verify.go`).

## Canonical JSON

Canonical JSON follows Python's
`json.dumps(v, sort_keys=True, separators=(',',':'), ensure_ascii=True)`:

- Object keys sorted lexicographically.
- No whitespace outside strings.
- Non-ASCII characters escaped as `\uXXXX` (or surrogate pairs for U+10000+).
- `<`, `>`, `&` are **not** escaped (unlike Go's default `encoding/json`).

## Requirements

Go 1.21 or later.

## Running tests

```sh
go test ./...
```
