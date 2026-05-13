package flowwarden

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// decodeJSON decodes a JSON object into map[string]any using json.Number
// for all numeric values (no float64 conversion). This is important for
// canonical re-encoding: numbers preserve their exact textual representation
// from the JSON produced by the Python signer.
func decodeJSON(data []byte) (map[string]any, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var m map[string]any
	if err := d.Decode(&m); err != nil {
		return nil, fmt.Errorf("JSON decode: %w", err)
	}
	return m, nil
}
