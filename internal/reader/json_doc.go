package reader

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
)

// jsonDocStream streams pretty-printed JSON arrays ([{...}, {...}]), single multi-line JSON objects ({...}),
// or NDJSON/JSONL streams using json.Decoder with UseNumber() in bounded memory.
type jsonDocStream struct {
	dec     *json.Decoder
	inArray bool
	init    bool
	rowNum  int
}

func newJSONDocStream(r io.Reader) *jsonDocStream {
	br := bufio.NewReaderSize(r, 64*1024)
	if bom, err := br.Peek(3); err == nil && bom[0] == 0xEF && bom[1] == 0xBB && bom[2] == 0xBF {
		_, _ = br.Discard(3)
	}
	dec := json.NewDecoder(br)
	dec.UseNumber()
	return &jsonDocStream{dec: dec}
}

func (s *jsonDocStream) Next() (Record, error) {
	if !s.init {
		s.init = true
		tok, err := s.dec.Token()
		if err == io.EOF {
			return Record{}, io.EOF
		}
		if err != nil {
			return Record{}, fmt.Errorf("parsing JSON stream: %w", err)
		}
		if delim, ok := tok.(json.Delim); ok && delim == '[' {
			s.inArray = true
		} else if delim, ok := tok.(json.Delim); ok && delim == '{' {
			// Decode the first top-level JSON object cleanly by reading its key/value pairs.
			obj, err := decodeObjectBody(s.dec)
			if err != nil {
				return Record{}, err
			}
			s.rowNum++
			var fields []Field
			flattenJSON("", obj, &fields)
			return Record{RowNum: s.rowNum, Fields: fields}, nil
		} else {
			s.rowNum++
			var fields []Field
			flattenJSON("$value", tok, &fields)
			return Record{RowNum: s.rowNum, Fields: fields}, nil
		}
	}

	if s.inArray {
		if !s.dec.More() {
			if _, err := s.dec.Token(); err != nil {
				return Record{}, fmt.Errorf("closing JSON array: %w", err)
			}
			return Record{}, io.EOF
		}
		var obj any
		if err := s.dec.Decode(&obj); err != nil {
			return Record{}, fmt.Errorf("decoding JSON array element %d: %w", s.rowNum+1, err)
		}
		s.rowNum++
		var fields []Field
		flattenJSON("", obj, &fields)
		return Record{RowNum: s.rowNum, Fields: fields}, nil
	}

	var obj any
	err := s.dec.Decode(&obj)
	if err == io.EOF {
		return Record{}, io.EOF
	}
	if err != nil {
		return Record{}, fmt.Errorf("decoding JSON object %d: %w", s.rowNum+1, err)
	}
	s.rowNum++
	var fields []Field
	flattenJSON("", obj, &fields)
	return Record{RowNum: s.rowNum, Fields: fields}, nil
}

func decodeObjectBody(dec *json.Decoder) (map[string]any, error) {
	out := make(map[string]any)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, fmt.Errorf("expected JSON string key, got %T", keyTok)
		}
		var val any
		if err := dec.Decode(&val); err != nil {
			return nil, err
		}
		out[key] = val
	}
	if _, err := dec.Token(); err != nil { // consume closing '}'
		return nil, err
	}
	return out, nil
}
