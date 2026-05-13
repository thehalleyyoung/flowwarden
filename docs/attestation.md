# Attestation — End-to-End Reference

This document is the canonical reference for flowwarden's attestation
surface: what an attestation *is*, how it is produced, how it is
verified, what the trust roots are, and what error codes you will see
when something goes wrong.  It corresponds to step **98** of the
[100 Steps plan](../100_STEPS.md).

Every code block marked `>>>` is an executable doctest; run them with
`pytest --doctest-glob="docs/*.md"` or `python -m doctest docs/attestation.md`.

---

## 1. What is an attestation?

A **provenance attestation** is a signed, tamper-evident record of a
single AI-agent run.  It bundles:

| Field | Purpose |
|---|---|
| `run_id` | UUID identifying the run. |
| `response_hash` | `sha256:<hex>` of the agent's final text output. |
| `provenance_graph_hash` | `sha256:<hex>` of the canonical-JSON provenance DAG. |
| `label_inheritance` | Ordered list of per-byte label-propagation entries from the provenance graph. |
| `policy_version` | Content-addressed policy (`policy.fw@sha256:<hex>`) in effect during the run. |
| `policy_decisions` | Ordered list of `{rule, decision, node_id}` records — one per policy evaluation. |
| `signer` | `did:key:z…` of the first (or only) signer. |
| `sig` | HMAC-SHA256 or Ed25519 signature over the canonical-JSON body. |
| `signature_chain` | List of Ed25519 chain entries (multi-signer; see §4). |
| `schema` | Wire-format schema tag (currently `"cyclonedx-ai/1.0-flowwarden"`). |

The attestation is designed to be verifiable **offline**: a regulator,
auditor, or customer who holds the verifier public key can check the
signature and provenance hash without ever contacting the agent host.

---

## 2. Producing an attestation

### 2.1 From a completed run

```python
>>> from flowwarden.provenance.graph import ProvenanceGraph, ProvenanceNode
>>> from flowwarden.provenance.attestation import ProvenanceAttestation
>>> g = ProvenanceGraph(run_id="run-doctest-001")
>>> g.add_node(ProvenanceNode(id="n1", kind="input", name="user_query"))
ProvenanceNode(id='n1', kind='input', name='user_query', ...)
>>> att = ProvenanceAttestation.from_run(
...     graph=g,
...     response_text="No PII found.",
...     policy_version="policy.fw@sha256:abc123",
...     policy_decisions=[],
... )
>>> att.run_id
'run-doctest-001'
>>> att.response_hash.startswith("sha256:")
True
>>> att.provenance_graph_hash.startswith("sha256:")
True

```

### 2.2 HMAC-SHA256 signing (symmetric, zero-dependency)

The simplest signing path uses HMAC-SHA256 with a shared secret.
This is the default for CI and testing; it requires no external library.

```python
>>> from flowwarden.provenance.attestation import sign_attestation, verify_attestation
>>> secret = b"s3cr3t-deployment-key"
>>> signed = sign_attestation(att, secret)
>>> signed.sig.startswith("hmac-sha256:")
True
>>> verify_attestation(signed, secret)
True
>>> verify_attestation(signed, b"wrong-key")
False

```

### 2.3 Ed25519 signing (asymmetric, recommended for production)

For production use, generate an Ed25519 key pair and sign the attestation.
The public key is encoded as a `did:key:z…` string (W3C DID Key spec,
multicodec `0xed01` + multibase base58btc) so verifiers need only the DID
to verify — no out-of-band key distribution is required.

```python
>>> from flowwarden.provenance.signing import SignerKey
>>> from flowwarden.provenance.attestation import (
...     sign_attestation_ed25519, verify_attestation_ed25519,
...     attestation_from_json, ProvenanceAttestation,
... )
>>> key = SignerKey.generate(seed=bytes(range(32)))
>>> key.did.startswith("did:key:z")
True
>>> att2 = ProvenanceAttestation.from_run(
...     graph=g,
...     response_text="No PII found.",
...     policy_version="policy.fw@sha256:abc123",
...     policy_decisions=[],
... )
>>> signed_ed = sign_attestation_ed25519(att2, key)
>>> verify_attestation_ed25519(signed_ed)
True

```

Round-tripping through JSON:

```python
>>> import json
>>> raw = json.dumps(signed_ed.to_json())
>>> recovered = attestation_from_json(json.loads(raw))
>>> verify_attestation_ed25519(recovered)
True

```

---

## 3. Verifier algorithm

### 3.1 HMAC-SHA256 path

1. **Reconstruct the body**: call `attestation.body()` — a deterministic
   dict with the fields listed in §1 *except* `sig` and `signature_chain`.
2. **Canonical JSON**: serialise the body with `json.dumps(body, sort_keys=True,
   separators=(",", ":"))`, encode as UTF-8.
3. **Compute HMAC**: `hmac.new(secret, canonical_bytes, hashlib.sha256).hexdigest()`.
4. **Compare**: constant-time comparison of the computed digest against
   `attestation.sig.split(":", 1)[1]`.
5. **Return**: `True` on match, `False` on any mismatch or if `sig` does
   not start with `"hmac-sha256:"`.

Implementation: `flowwarden.provenance.attestation.verify_attestation`.

### 3.2 Ed25519 chain path

Each chain entry has the shape:

```json
{
  "alg": "ed25519",
  "signer": "did:key:z6Mk…",
  "sig":    "ed25519:<128 hex chars>",
  "prev":   null | "ed25519:<previous sig hex>"
}
```

Verification proceeds entry by entry, accumulating the *prior* list:

1. For entry `i`, the **signed payload** is the canonical JSON of:
   ```json
   {"body": <attestation body>, "chain": [entry_0, …, entry_{i-1}]}
   ```
2. Decode the signer's public key from `entry.signer` (a `did:key:z…`
   string) using `pubkey_from_did_key`.
3. Decode the 64-byte signature from `entry.sig` (hex after the `"ed25519:"` prefix).
4. Verify with RFC 8032 Ed25519: `ed25519.verify(payload, sig_bytes, pub_bytes)`.
5. Verify the `prev` back-pointer: `entry.prev` must equal the `sig` of
   `entry_{i-1}`, or `null` for `i=0`.
6. If any step fails, return `False`.  Return `True` only if every entry
   passes.

This tamper-evidence property means:
- Dropping a chain link breaks every subsequent link's `prev` check.
- Reordering links breaks the signature (the payload includes the prior chain).
- Modifying the body breaks every link's signature.

Implementation: `flowwarden.provenance.signing.verify_chain`.

### 3.3 Multi-signer counter-signing

Multiple parties (e.g. an agent host, a compliance officer, a regulator)
can each append their own chain entry.  The `signature_chain` is an
append-only list; each new signer calls
`ProvenanceAttestation.add_ed25519_signature(their_key)`.

```python
>>> key_a = SignerKey.generate(seed=bytes(range(32)))
>>> key_b = SignerKey.generate(seed=bytes(range(1, 33)))
>>> att3 = ProvenanceAttestation.from_run(
...     graph=g, response_text="ok", policy_version="v1", policy_decisions=[],
... )
>>> att3.add_ed25519_signature(key_a)  # doctest: +ELLIPSIS
{'alg': 'ed25519', 'signer': 'did:key:z...', 'sig': 'ed25519:...', 'prev': None}
>>> att3.add_ed25519_signature(key_b)  # doctest: +ELLIPSIS
{'alg': 'ed25519', 'signer': 'did:key:z...', 'sig': 'ed25519:...', 'prev': 'ed25519:...'}
>>> verify_attestation_ed25519(att3)
True
>>> len(att3.chain_signers())
2

```

---

## 4. Trust roots

### 4.1 Key registry

Production signer public keys live in
`docs/maintainer-keys/allowed_signers` (SSH/Ed25519 format) and as
individual JSON keyfiles (`docs/maintainer-keys/<id>.key.json`).  The
bootstrap key used during development and testing is
`docs/maintainer-keys/scorecard-bootstrap.key.json`.

To derive the expected `did:key` from a JSON keyfile:

```python
>>> import json
>>> from pathlib import Path
>>> from flowwarden.provenance.signing import SignerKey
>>> kf = Path("docs/maintainer-keys/scorecard-bootstrap.key.json")
>>> if kf.exists():
...     k = SignerKey.from_keyfile(kf)
...     k.did.startswith("did:key:z")
... else:
...     True  # CI may not have the file
True

```

### 4.2 Adding or rotating a key

Key rotation is a normal pull request that:
1. Adds the new `<id>.key.json` (public-only: no `seed_hex`) to
   `docs/maintainer-keys/`.
2. Appends the SSH public key to `allowed_signers` in the format:
   `<email>,<role> ssh-ed25519 <pubkey> <name>`.
3. Tags the commit and has the previous key holder sign it, providing
   a chain-of-trust link between the old and new key.

Remove a key by deleting its entry and opening a PR.  The PR diff and
merge audit trail is the authoritative revocation record.

### 4.3 Offline verification without flowwarden installed

Any verifier that implements:
- RFC 8032 Ed25519 (`ed25519.verify`)
- W3C DID Key decoding (`did:key:z…` → 32-byte public key)
- Canonical JSON (Python's `json.dumps(sort_keys=True, separators=(",",":"))`)

can verify a flowwarden Ed25519 attestation chain without importing the
`flowwarden` package.  The conformance suite at
`tests/conformance/attestation/` documents the exact wire format and
provides self-contained test vectors.

---

## 5. Failure-mode taxonomy

Every attestation failure raises a subclass of
`flowwarden.errors.FlowwardenError`.  The table below lists every
failure mode, its stable Python class, its machine-readable `reason`
attribute (where applicable), and a remediation hint.

### 5.1 `AttestationVerificationError`

**Import path**: `from flowwarden.errors import AttestationVerificationError`

Raised when signature verification fails for any reason.

| `reason` | Meaning | Remediation |
|---|---|---|
| `"hmac_mismatch"` | HMAC-SHA256 digest does not match. | Ensure the verifier uses the same `signer_secret` as the producer. |
| `"ed25519_chain_invalid"` | At least one Ed25519 chain entry failed signature verification. | The attestation may have been tampered with.  Obtain a fresh copy from the producer. |
| `"ed25519_chain_empty"` | `signature_chain` is empty; `verify_chain` cannot return `True`. | Re-sign the attestation before verification. |
| `"prev_mismatch"` | A chain entry's `prev` back-pointer does not match the prior entry's `sig`. | Chain was reordered or a link was dropped.  Attestation is invalid. |
| `"bad_sig_format"` | Signature string is not in the expected `"ed25519:<128 hex>"` format. | Check the producer's serialisation path; the sig field may be truncated. |
| `"unknown_alg"` | A chain entry has an `alg` field other than `"ed25519"`. | Upgrade flowwarden to a version that supports this algorithm. |
| `"bad_did_key"` | The `did:key:z…` signer field cannot be decoded to a 32-byte Ed25519 public key. | Ensure the signing key was encoded with `did_key_from_pubkey`. |
| `"body_hash_mismatch"` | `provenance_graph_hash` does not match the hash of the supplied `ProvenanceGraph`. | The graph was modified after signing. |
| `"response_hash_mismatch"` | `response_hash` does not match the SHA-256 of the supplied response text. | The response text was modified after signing. |

```python
>>> from flowwarden.errors import AttestationVerificationError
>>> e = AttestationVerificationError("chain invalid", reason="ed25519_chain_invalid")
>>> e.reason
'ed25519_chain_invalid'
>>> isinstance(e, Exception)
True

```

### 5.2 `IncompatibleSpecVersionError`

**Import path**: `from flowwarden.errors import IncompatibleSpecVersionError`

Raised when a bundle's wire-format `version` field is outside the range
this build can handle.

| Attribute | Type | Description |
|---|---|---|
| `bundle` | `str` | Bundle kind, e.g. `"attestation"`. |
| `found` | `str` | Version string in the incoming bundle. |
| `supported` | `str` | Version string this build supports. |
| `rule` | `str` | Compatibility rule that was violated, e.g. `"major-equal"`. |

```python
>>> from flowwarden.errors import IncompatibleSpecVersionError
>>> e = IncompatibleSpecVersionError(
...     bundle="attestation", found="2.0.0", supported="1.0.0", rule="major-equal"
... )
>>> e.bundle
'attestation'
>>> "upgrade flowwarden" in str(e).lower() or "downgrade" in str(e).lower()
True

```

### 5.3 `MarkerVerificationError`

**Import path**: `from flowwarden.errors import MarkerVerificationError`

Raised when an `<fw:span>` marker's MAC cannot be verified.

| `reason` | Meaning |
|---|---|
| `"missing_key"` | No HMAC key is configured for this deployment. |
| `"bad_mac"` | The marker's MAC field does not match the computed value. |
| `"malformed"` | The marker tag is syntactically invalid. |
| `"unknown_key_id"` | The marker references a key ID not in the local key registry. |

### 5.4 `ConformanceMismatchError`

**Import path**: `from flowwarden.errors import ConformanceMismatchError`

Raised when a cross-binding conformance test vector fails (e.g. Python
emitter vs Rust verifier byte-mismatch).

| Attribute | Type | Description |
|---|---|---|
| `vector_id` | `str` | Identifier of the failing test vector. |
| `expected` | `Any` | Expected wire form. |
| `actual` | `Any` | Actual wire form produced. |

---

## 6. CLI: `flowwarden attest` and `flowwarden verify`

### 6.1 Producing an attestation from the CLI

```
flowwarden attest \
  --run-id <uuid> \
  --graph <provenance.json> \
  --response <response.txt> \
  --policy <policy.fw> \
  --key <signer.key.json> \
  --out <attestation.json>
```

The output is a JSON file with the schema `"cyclonedx-ai/1.0-flowwarden"`.

### 6.2 Verifying an attestation from the CLI

```
flowwarden verify <attestation.json> \
  --key <verifier.key.json>    # for Ed25519; or
  --secret <hex>               # for HMAC-SHA256
```

Exit code `0` = valid; `1` = invalid; `2` = usage error.

The `--explain` flag prints the failure mode and remediation text for
any non-zero exit:

```
$ flowwarden verify tampered.json --key key.json
Error: AttestationVerificationError (reason=ed25519_chain_invalid)
  The Ed25519 signature chain is invalid.
  The attestation may have been tampered with.
  Obtain a fresh copy from the producer or re-run the agent.
```

### 6.3 Countersigning

```
flowwarden attest countersign \
  --in <attestation.json> \
  --key <compliance-officer.key.json> \
  --out <countersigned.json>
```

Appends a new Ed25519 chain entry to an existing attestation.

---

## 7. Wire format: `cyclonedx-ai/1.0-flowwarden`

A complete, signed attestation JSON looks like:

```json
{
  "schema":                  "cyclonedx-ai/1.0-flowwarden",
  "run_id":                  "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
  "response_hash":           "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "provenance_graph_hash":   "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
  "label_inheritance":       [],
  "policy_version":          "policy.fw@sha256:abc123",
  "policy_decisions":        [],
  "signer":                  "did:key:z6MkuTvnkV5x8JK5YwRNbxtihfhW2xvgvsDGUo2gKWT59c7P",
  "sig":                     "hmac-sha256:deadbeef…",
  "signature_chain": [
    {
      "alg":    "ed25519",
      "signer": "did:key:z6MkuTvnkV5x8JK5YwRNbxtihfhW2xvgvsDGUo2gKWT59c7P",
      "sig":    "ed25519:<128 hex chars>",
      "prev":   null
    }
  ]
}
```

The `sig` field carries the HMAC-SHA256 signature over the body dict
(fields in the table in §1, excluding `sig` and `signature_chain`).
The `signature_chain` carries the ordered list of Ed25519 signatures.
Both may coexist in the same bundle.

JSON Schema: `flowwarden/spec/schemas/v1/attestation.schema.json`.

---

## 8. Integration with Sigstore Rekor (optional)

Pass `--anchor sigstore` to `flowwarden attest` to upload the
attestation's SHA-256 digest to the Rekor transparency log and embed
the inclusion proof in the bundle.  The `--verify` path checks the
inclusion proof offline using the embedded signed tree head.

This feature requires network access at signing time but is fully
offline at verification time (the inclusion proof is self-contained).

---

## 9. See also

- `docs/provenance.md` — provenance graph data model and wire format.
- `docs/policy-content-addressing.md` — `policy.fw@sha256:` canonicalisation.
- `docs/maintainer-keys/README.md` — key registry and rotation policy.
- `tests/test_ed25519_signature_chain.py` — signature chain unit tests.
- `tests/test_release_signing.py` — release signing integration tests.
- `tests/conformance/attestation/` — public conformance suite for third-party verifiers.
- `flowwarden/provenance/attestation.py` — attestation dataclass and HMAC path.
- `flowwarden/provenance/signing.py` — Ed25519 chain primitives.
- `flowwarden/provenance/ed25519.py` — pure-Python RFC 8032 implementation.
- `flowwarden/errors.py` — full error hierarchy with stable codes.
