// Package flowwarden implements the Go verifier for flowwarden provenance
// attestations. It is the minimal offline verifier needed by cloud-native
// sidecars (Envoy / Istio external authz) that need to check attestation
// Ed25519 signature chains without a Python runtime.
//
// Only verification is provided; signing is done by the Python package.
//
// # Quick start
//
//	err := flowwarden.Verify(attestationJSONBytes)
//	if err != nil {
//	    log.Fatal(err)
//	}
//
// # Wire format
//
// A flowwarden attestation is a JSON object containing a "signature_chain"
// field. Each chain entry is:
//
//	{
//	    "alg":    "ed25519",
//	    "signer": "did:key:z6Mk…",   // W3C did:key (base58btc, multicodec 0xed01)
//	    "sig":    "ed25519:<128-hex>",
//	    "prev":   null | "<previous sig string>"
//	}
//
// The signed payload for chain entry i is the canonical JSON of:
//
//	{ "body": <attestation body>, "chain": [entry_0, …, entry_{i-1}] }
//
// "Canonical JSON" means: sorted object keys, compact (no spaces), all
// non-ASCII characters escaped as \uXXXX (Python ensure_ascii=True semantics),
// no HTML escaping of < > &.
package flowwarden

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// Attestation holds a parsed flowwarden provenance attestation.
type Attestation struct {
	// Top-level fields exposed for inspection.
	RunID               string
	Schema              string
	Signer              string
	ResponseHash        string
	ProvenanceGraphHash string
	PolicyVersion       string
	Sig                 string

	// SignatureChain is the ordered list of chain entries (may be empty).
	SignatureChain []map[string]any

	// raw is the full parsed JSON map (numbers preserved as json.Number).
	raw map[string]any
}

// ParseAttestation parses a flowwarden attestation from JSON bytes.
// Numbers in the JSON are preserved with their exact string representation
// so that canonical re-encoding matches what the Python signer produced.
func ParseAttestation(data []byte) (*Attestation, error) {
	m, err := decodeJSON(data)
	if err != nil {
		return nil, fmt.Errorf("flowwarden: invalid attestation JSON: %w", err)
	}

	a := &Attestation{raw: m}
	a.RunID = jsonStr(m["run_id"])
	a.Schema = jsonStr(m["schema"])
	a.Signer = jsonStr(m["signer"])
	a.Sig = jsonStr(m["sig"])
	a.ResponseHash = jsonStr(m["response_hash"])
	a.ProvenanceGraphHash = jsonStr(m["provenance_graph_hash"])
	a.PolicyVersion = jsonStr(m["policy_version"])

	if chain, ok := m["signature_chain"]; ok {
		if chainList, ok := chain.([]any); ok {
			for _, entry := range chainList {
				if entryMap, ok := entry.(map[string]any); ok {
					a.SignatureChain = append(a.SignatureChain, entryMap)
				}
			}
		}
	}

	return a, nil
}

// Verify is a convenience function that parses and verifies the Ed25519
// signature chain in attestationJSON. It returns nil on success or a
// descriptive error on any failure.
func Verify(attestationJSON []byte) error {
	att, err := ParseAttestation(attestationJSON)
	if err != nil {
		return err
	}
	return VerifySignatureChain(att)
}

// VerifySignatureChain verifies every Ed25519 signature in att's chain.
//
// It returns nil only when every link verifies. A descriptive error is
// returned for any structural problem (empty chain, wrong algorithm, bad
// DID, wrong hex) or cryptographic failure.
func VerifySignatureChain(att *Attestation) error {
	if len(att.SignatureChain) == 0 {
		return errors.New("flowwarden: attestation has no Ed25519 signature chain")
	}

	body := buildBody(att.raw)
	prior := make([]any, 0, len(att.SignatureChain))

	for i, entry := range att.SignatureChain {
		// Validate alg field.
		if jsonStr(entry["alg"]) != "ed25519" {
			return fmt.Errorf("flowwarden: chain[%d]: unsupported alg %q", i, jsonStr(entry["alg"]))
		}

		// Validate prev field: must equal the previous entry's sig, or null for the first.
		var expectedPrev any
		if i > 0 {
			expectedPrev = jsonStr(att.SignatureChain[i-1]["sig"])
		}
		prev := entry["prev"]
		if !prevFieldEqual(prev, expectedPrev) {
			return fmt.Errorf("flowwarden: chain[%d]: prev field mismatch", i)
		}

		// Compute the canonical payload that was signed.
		payload := map[string]any{
			"body":  body,
			"chain": prior,
		}
		payloadBytes, err := canonicalJSON(payload)
		if err != nil {
			return fmt.Errorf("flowwarden: chain[%d]: canonical JSON error: %w", i, err)
		}

		// Decode the signature.
		sigStr := jsonStr(entry["sig"])
		if !strings.HasPrefix(sigStr, "ed25519:") {
			return fmt.Errorf("flowwarden: chain[%d]: sig must start with \"ed25519:\"", i)
		}
		sigBytes, err := hex.DecodeString(strings.TrimPrefix(sigStr, "ed25519:"))
		if err != nil {
			return fmt.Errorf("flowwarden: chain[%d]: invalid sig hex: %w", i, err)
		}
		if len(sigBytes) != ed25519.SignatureSize {
			return fmt.Errorf("flowwarden: chain[%d]: sig length %d, want %d", i, len(sigBytes), ed25519.SignatureSize)
		}

		// Decode the public key from the did:key signer field.
		pubBytes, err := pubkeyFromDIDKey(jsonStr(entry["signer"]))
		if err != nil {
			return fmt.Errorf("flowwarden: chain[%d]: %w", i, err)
		}

		// Verify the signature.
		if !ed25519.Verify(ed25519.PublicKey(pubBytes), payloadBytes, sigBytes) {
			return fmt.Errorf("flowwarden: chain[%d]: signature verification failed", i)
		}

		prior = append(prior, entry)
	}

	return nil
}

// buildBody reconstructs the attestation body dict exactly as Python's
// ProvenanceAttestation.body() method produces it. The body is the
// canonical content that was signed (not the full attestation JSON).
//
// Required fields are always included (even when empty). Optional fields
// (label_coverage, sidechannel_calibration, hybrid_signatures) are only
// included when truthy (non-empty map or slice).
func buildBody(m map[string]any) map[string]any {
	body := map[string]any{
		"schema":               jsonValOrDefault(m["schema"], ""),
		"run_id":               jsonValOrDefault(m["run_id"], ""),
		"response_hash":        jsonValOrDefault(m["response_hash"], ""),
		"provenance_graph_hash": jsonValOrDefault(m["provenance_graph_hash"], ""),
		"label_inheritance":    coalesceList(m["label_inheritance"]),
		"policy_version":       jsonValOrDefault(m["policy_version"], ""),
		"policy_decisions":     coalesceList(m["policy_decisions"]),
		"signer":               jsonValOrDefault(m["signer"], ""),
	}

	if lc, ok := m["label_coverage"].(map[string]any); ok && len(lc) > 0 {
		body["label_coverage"] = lc
	}
	if sc, ok := m["sidechannel_calibration"].(map[string]any); ok && len(sc) > 0 {
		body["sidechannel_calibration"] = sc
	}
	if hs, ok := m["hybrid_signatures"].([]any); ok && len(hs) > 0 {
		body["hybrid_signatures"] = hs
	}

	return body
}

// prevFieldEqual compares the "prev" field of a chain entry.
// For i==0: prev must be null/nil.
// For i>0: prev must equal the previous entry's sig string.
func prevFieldEqual(prev, expected any) bool {
	if expected == nil {
		// First entry: prev must be null (JSON null decodes to nil)
		return prev == nil
	}
	// Subsequent entries: prev must equal the previous sig string.
	prevStr, ok := prev.(string)
	if !ok {
		return false
	}
	expectedStr, ok := expected.(string)
	if !ok {
		return false
	}
	return bytes.Equal([]byte(prevStr), []byte(expectedStr))
}

// jsonStr extracts a string value from a JSON-decoded interface{}.
func jsonStr(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// jsonValOrDefault returns v if non-nil, otherwise def.
func jsonValOrDefault(v any, def any) any {
	if v == nil {
		return def
	}
	return v
}

// coalesceList returns v as []any if non-nil, otherwise an empty slice.
func coalesceList(v any) any {
	if v == nil {
		return []any{}
	}
	if list, ok := v.([]any); ok {
		return list
	}
	return []any{}
}
