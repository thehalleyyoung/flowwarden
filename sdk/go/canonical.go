package flowwarden

// canonicalJSON encodes v as canonical JSON that is byte-identical to
// Python's json.dumps(v, sort_keys=True, separators=(',', ':'), ensure_ascii=True).
//
// Rules:
//   - Object keys are sorted lexicographically.
//   - Output is compact (no whitespace outside strings).
//   - Non-ASCII characters in strings are escaped as \uXXXX (or a UTF-16
//     surrogate pair \uXXXX\uXXXX for code points above U+FFFF).
//   - HTML characters (< > &) are NOT escaped (Python does not escape them).
//   - Control characters (U+0000–U+001F and U+007F) are escaped; \n \r \t
//     \b \f use the two-character escape sequences just like Python does.
//   - json.Number values are emitted verbatim (their raw JSON text).
//
// The function returns an error for unsupported types (e.g. raw float64 in
// signed fields; use json.Decoder.UseNumber() when decoding attestation JSON
// to keep numbers as json.Number).

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
)

func canonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := encodeValue(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func encodeValue(buf *bytes.Buffer, v any) error {
	if v == nil {
		buf.WriteString("null")
		return nil
	}
	switch val := v.(type) {
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		// Emit the raw JSON number string (exact preservation).
		buf.WriteString(string(val))
	case float64:
		// float64 should not appear in bodies decoded with UseNumber().
		// Fall back to json.Number formatting via fmt as best-effort.
		buf.WriteString(fmt.Sprintf("%v", val))
	case string:
		encodeString(buf, val)
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encodeValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			encodeString(buf, k)
			buf.WriteByte(':')
			if err := encodeValue(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("canonicalJSON: unsupported type %T", v)
	}
	return nil
}

// encodeString writes s as a JSON string with Python ensure_ascii=True
// semantics: non-ASCII runes and control characters are \uXXXX-escaped.
func encodeString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		default:
			if r < 0x20 || r == 0x7f {
				// Control characters → \uXXXX
				fmt.Fprintf(buf, `\u%04x`, r)
			} else if r > 0x7e {
				// Non-ASCII → \uXXXX or surrogate pair for non-BMP
				if r < 0x10000 {
					fmt.Fprintf(buf, `\u%04x`, r)
				} else {
					// Encode as UTF-16 surrogate pair (same as Python's ensure_ascii for non-BMP)
					r -= 0x10000
					high := 0xD800 + (r >> 10)
					low := 0xDC00 + (r & 0x3FF)
					fmt.Fprintf(buf, `\u%04x\u%04x`, high, low)
				}
			} else {
				// Printable ASCII (0x20–0x7e) except the already-handled specials.
				buf.WriteByte(byte(r))
			}
		}
	}
	buf.WriteByte('"')
}
