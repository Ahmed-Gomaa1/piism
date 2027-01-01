package masker

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
)

// MaskJSON masks pretty-printed JSON arrays ([{...}, {...}]), single multi-line JSON objects ({...}),
// or multi-object NDJSON streams stored in .json files, preserving exact 64-bit numeric precision via UseNumber().
func (m *Masker) MaskJSON(r io.Reader, w io.Writer) (Stats, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	if bom, err := br.Peek(3); err == nil && bom[0] == 0xEF && bom[1] == 0xBB && bom[2] == 0xBF {
		_, _ = br.Discard(3)
	}

	dec := json.NewDecoder(br)
	dec.UseNumber()

	var first any
	if err := dec.Decode(&first); err != nil {
		if err == io.EOF {
			return Stats{}, nil
		}
		return Stats{}, fmt.Errorf("decoding JSON document: %w", err)
	}

	// Probe for a second top-level JSON value (multi-object NDJSON stored with .json extension).
	var second any
	secondErr := dec.Decode(&second)
	if secondErr != nil && secondErr != io.EOF {
		return Stats{}, fmt.Errorf("decoding JSON document: %w", secondErr)
	}

	var stats Stats
	if secondErr == io.EOF {
		// Single JSON document (object or array): emit pretty-printed JSON.
		if arr, ok := first.([]any); ok {
			stats.RowsProcessed = len(arr)
		} else {
			stats.RowsProcessed = 1
		}
		maskedDoc, cnt := m.maskJSONValue("", first)
		stats.TokensMasked += cnt

		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(maskedDoc); err != nil {
			return stats, fmt.Errorf("encoding masked JSON: %w", err)
		}
		return stats, nil
	}

	// Multiple top-level JSON objects: stream compact NDJSON without losing records.
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	emitObj := func(v any) error {
		stats.RowsProcessed++
		masked, cnt := m.maskJSONValue("", v)
		stats.TokensMasked += cnt
		return enc.Encode(masked)
	}
	if err := emitObj(first); err != nil {
		return stats, err
	}
	if err := emitObj(second); err != nil {
		return stats, err
	}
	for {
		var next any
		err := dec.Decode(&next)
		if err == io.EOF {
			return stats, nil
		}
		if err != nil {
			return stats, fmt.Errorf("decoding JSON object %d: %w", stats.RowsProcessed+1, err)
		}
		if err := emitObj(next); err != nil {
			return stats, err
		}
	}
}
