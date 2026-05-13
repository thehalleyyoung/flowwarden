# Policy content addressing

Every attestation flowwarden emits records the policy that decided it
under a `policy_version` field of the form

    <basename>@sha256:<hex>

This is a *content address*: any change to what the policy means
changes the hex; cosmetic edits do not.

## Why "stable"?

Two reasonable producers of the same logical policy can produce
different source files:

* one author runs `flowwarden policy fmt`, the other doesn't;
* one repository pins `LF` line endings, another `CRLF`;
* a comment is reworded; a blank line is added; rules are re-indented;
* the printer round-trips a parse and re-emits a canonical layout.

In every one of these cases the `Policy` object that
[`parse_policy`][flowwarden.parse_policy] produces is bit-for-bit
identical. A regulator who recompiles the policy from a slightly
reformatted source must obtain the same fingerprint, or attestations
stop verifying for trivial reasons. Equally, an attacker who renames a
single rule, flips a `forbid` to `allow`, or changes a threshold from
`0.5` to `0.99` must produce a *different* fingerprint, or substitution
goes undetected.

The implementation is in
[`flowwarden/policy_uri.py`](../flowwarden/policy_uri.py):

```python
from flowwarden import policy_content_uri

policy_content_uri(open("policy.fw").read())
# 'policy.fw@sha256:bd0ca7e508b96de6...'
policy_content_uri(open("policy.fw").read(), short=True)
# 'policy.fw@sha256:bd0ca7e508b9'
```

## How the digest is built

The primary path:

1. Parse the source with [`parse_policy`][flowwarden.parse_policy].
2. Take the parsed `Policy.to_dict()` IR.
3. Strip the source-trivia keys `raw` and `line` (these encode the
   *position* of a rule, not what it asserts).
4. Encode with `json.dumps(sort_keys=True, separators=(',', ':'),
   ensure_ascii=False)` — sorted mapping keys, no insignificant
   whitespace, NFC strings already enforced by the parser.
5. SHA-256 the resulting bytes.

If the source fails to parse (a malformed `.fw` file passed via
`flowwarden attest --policy ...`), we fall back to a *normalised*
text digest:

* leading UTF-8 BOM stripped;
* `\r\n` and `\r` line endings normalised to `\n`;
* `# ...` line comments removed;
* trailing whitespace stripped from every line;
* leading and trailing blank lines dropped;
* runs of blank lines collapsed.

This is the best we can do without an AST, and it is still
strictly more stable than hashing the raw bytes.

## CLI usage

```bash
# Emit an attestation; the policy_version field is the stable URI.
flowwarden attest run.log --policy policy.fw --output att.json

# Verify the attestation, asserting it was decided against this exact
# policy. Cosmetic-only reformats of policy.fw still pass; semantic
# changes are rejected with "policy content digest mismatch".
flowwarden verify att.json --policy policy.fw
```

## Backwards compatibility

The v0.0.1 wire form hashed the raw source bytes. Frozen attestations
under `tests/compat/artifacts/v0.0.1/` therefore record digests that
the new IR-based hasher would not reproduce. The legacy behaviour is
preserved by the deprecated [`policy_version_string`][flowwarden.policy_version_string]
helper, which exists solely to keep those compat fixtures verifiable.
*New code should use [`policy_content_uri`][flowwarden.policy_content_uri].*
