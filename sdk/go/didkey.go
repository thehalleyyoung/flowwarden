package flowwarden

// pubkeyFromDIDKey decodes a W3C did:key identifier (Ed25519) into a
// 32-byte raw public key.
//
// The encoding is: "did:key:z" + base58btc( 0xed 0x01 + pubkey_bytes )
// where 0xed 0x01 is the Ed25519 multicodec prefix (unsigned varint).
//
// Reference: https://w3c-ccg.github.io/did-method-key/

import (
	"fmt"
	"math/big"
)

const (
	_did_key_prefix   = "did:key:z"
	_ed25519_codec_b0 = 0xed
	_ed25519_codec_b1 = 0x01
)

// pubkeyFromDIDKey decodes a did:key Ed25519 identifier to a raw 32-byte pubkey.
func pubkeyFromDIDKey(did string) ([]byte, error) {
	if len(did) < len(_did_key_prefix) || did[:len(_did_key_prefix)] != _did_key_prefix {
		return nil, fmt.Errorf("invalid did:key (must start with %q): %q", _did_key_prefix, did)
	}
	// The portion after "did:key:z" is base58btc-encoded.
	encoded := did[len(_did_key_prefix):]
	decoded, err := b58Decode(encoded)
	if err != nil {
		return nil, fmt.Errorf("did:key base58 decode: %w", err)
	}
	// Verify and strip the Ed25519 multicodec prefix (two bytes: 0xed 0x01).
	if len(decoded) < 2 || decoded[0] != _ed25519_codec_b0 || decoded[1] != _ed25519_codec_b1 {
		return nil, fmt.Errorf("did:key payload does not have Ed25519 multicodec prefix (0xed 0x01)")
	}
	pubkey := decoded[2:]
	if len(pubkey) != 32 {
		return nil, fmt.Errorf("did:key Ed25519 pubkey must be 32 bytes, got %d", len(pubkey))
	}
	return pubkey, nil
}

// ---------------------------------------------------------------------------
// Base58btc (Bitcoin alphabet) — used by the did:key multibase encoding.
// ---------------------------------------------------------------------------

const b58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// b58Decode decodes a base58btc string (Bitcoin alphabet) into bytes.
func b58Decode(s string) ([]byte, error) {
	n := new(big.Int)
	base := big.NewInt(58)
	for _, ch := range s {
		idx := -1
		for i, c := range b58Alphabet {
			if c == ch {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, fmt.Errorf("invalid base58btc character %q", ch)
		}
		n.Mul(n, base)
		n.Add(n, big.NewInt(int64(idx)))
	}

	// Count leading '1' characters → each becomes a 0x00 byte.
	pad := 0
	for _, ch := range s {
		if ch == '1' {
			pad++
		} else {
			break
		}
	}

	nb := n.Bytes()
	result := make([]byte, pad+len(nb))
	copy(result[pad:], nb)
	return result, nil
}

// b58Encode encodes bytes as a base58btc string (for testing / round-trip).
func b58Encode(data []byte) string {
	n := new(big.Int).SetBytes(data)
	base := big.NewInt(58)
	zero := new(big.Int)
	mod := new(big.Int)

	var out []byte
	for n.Cmp(zero) > 0 {
		n.DivMod(n, base, mod)
		out = append(out, b58Alphabet[mod.Int64()])
	}

	// Leading zero bytes → '1' characters.
	for _, b := range data {
		if b != 0 {
			break
		}
		out = append(out, '1')
	}

	// Reverse.
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}
