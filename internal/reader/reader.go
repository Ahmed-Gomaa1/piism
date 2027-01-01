package reader

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
)

// maxLineBytes caps single-line allocation in JSONL/Text streams (16 MB) so corrupt or
// newline-less multi-GB binary blobs cannot exhaust memory.
const maxLineBytes = 16 * 1024 * 1024

// Field represents one named text value extracted from a row (CSV cell, nested JSON path, or log line).
type Field struct {
	Column string
	Value  string
}

// Record represents a single streamed row/line in memory at a time (O(1) memory).
type Record struct {
	RowNum int
	Fields []Field
}

// Stream is a Go interface satisfied implicitly by any format reader that yields one Record at a time.
// Returns io.EOF when all records have been consumed.
type Stream interface {
	Next() (Record, error)
}

// DetectFormat determines the input format ("csv", "tsv", "jsonl", "json", "parquet", "xlsx", "xml", "text")
// from an explicit flag or file extension.
func DetectFormat(explicit string, filename string) string {
	f := strings.ToLower(strings.TrimSpace(explicit))
	if f != "" && f != "auto" {
		if f == "excel" {
			return "xlsx"
		}
		return f
	}
	switch strings.ToLower(filepath.Ext(filename)) {
	case ".csv":
		return "csv"
	case ".tsv":
		return "tsv"
	case ".jsonl", ".ndjson":
		return "jsonl"
	case ".json":
		return "json"
	case ".parquet", ".pq":
		return "parquet"
	case ".xlsx", ".xlsm", ".xltx", ".xltm":
		return "xlsx"
	case ".xls":
		return "xls"
	case ".xml":
		return "xml"
	default:
		return "text"
	}
}

// OpenStream wraps any io.Reader (file on disk, stdin pipe, or in-memory buffer) into a Stream.
func OpenStream(r io.Reader, format string, filename string) (Stream, error) {
	resolved := DetectFormat(format, filename)
	switch resolved {
	case "csv":
		return newDelimitedStream(r, ',')
	case "tsv":
		return newDelimitedStream(r, '\t')
	case "jsonl":
		return newJSONLStream(r), nil
	case "json":
		return newJSONDocStream(r), nil
	case "xml":
		return newXMLStream(r), nil
	case "parquet":
		return nil, fmt.Errorf("parquet scanning requires a local file path or remote URI (not stdin)")
	case "xlsx":
		return OpenExcelReader(r)
	case "xls":
		return nil, fmt.Errorf("legacy binary Excel (.xls) is not supported; save/convert as .xlsx or .csv")
	case "text", "log":
		return newTextStream(r), nil
	default:
		return nil, fmt.Errorf("unsupported format %q (use auto, csv, tsv, json, jsonl, parquet, xlsx, xml, or text)", resolved)
	}
}

// --- 1. CSV / TSV Streaming Reader ---

type csvStream struct {
	reader  *csv.Reader
	headers []string
	rowNum  int
}

func newDelimitedStream(r io.Reader, comma rune) (*csvStream, error) {
	cr := csv.NewReader(r)
	cr.Comma = comma
	cr.FieldsPerRecord = -1 // Allow variable column counts without aborting entire file
	cr.LazyQuotes = true

	headers, err := cr.Read()
	if err == io.EOF {
		return &csvStream{reader: cr}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading CSV header: %w", err)
	}
	// Strip UTF-8 BOM from first header if present (common in Windows/Excel CSV exports).
	if len(headers) > 0 {
		headers[0] = strings.TrimPrefix(headers[0], "\uFEFF")
	}
	// Copy and normalize header names once before enabling ReuseRecord on cr.
	cleanHeaders := make([]string, len(headers))
	for i, h := range headers {
		trimmed := strings.TrimSpace(h)
		if trimmed == "" {
			trimmed = fmt.Sprintf("col_%d", i+1)
		}
		cleanHeaders[i] = trimmed
	}
	cr.ReuseRecord = true

	return &csvStream{
		reader:  cr,
		headers: cleanHeaders,
		rowNum:  1, // Row 1 was the header
	}, nil
}

func (s *csvStream) Next() (Record, error) {
	row, err := s.reader.Read()
	if err != nil {
		return Record{}, err
	}
	s.rowNum++
	fields := make([]Field, len(row))
	for i, val := range row {
		colName := ""
		if i < len(s.headers) {
			colName = s.headers[i]
		} else {
			colName = fmt.Sprintf("col_%d", i+1)
		}
		fields[i] = Field{Column: colName, Value: val}
	}
	return Record{RowNum: s.rowNum, Fields: fields}, nil
}

// --- 2. JSONL / NDJSON Streaming Reader (supports arbitrarily long lines & nested objects) ---

type jsonlStream struct {
	br     *bufio.Reader
	rowNum int
}

func newJSONLStream(r io.Reader) *jsonlStream {
	// Using bufio.Reader instead of bufio.Scanner avoids the 64KB token limit crash on wide JSON rows.
	return &jsonlStream{br: bufio.NewReaderSize(r, 64*1024)}
}

// readBoundedLine reads up to maxLineBytes until '\n' (or EOF) without unbounded allocation.
func readBoundedLine(br *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(buf)+len(frag) > maxLineBytes {
			return nil, fmt.Errorf("line exceeds maximum supported length (%d bytes)", maxLineBytes)
		}
		buf = append(buf, frag...)
		if err == bufio.ErrBufferFull {
			continue
		}
		return buf, err
	}
}

func (s *jsonlStream) Next() (Record, error) {
	for {
		line, err := readBoundedLine(s.br)
		if len(line) == 0 && err == io.EOF {
			return Record{}, io.EOF
		}
		if err != nil && err != io.EOF {
			return Record{}, err
		}
		s.rowNum++
		trimmed := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("\uFEFF")))
		if len(trimmed) == 0 {
			if err == io.EOF {
				return Record{}, io.EOF
			}
			continue
		}

		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		var obj any
		if decErr := dec.Decode(&obj); decErr != nil {
			// Fall back to scanning raw line text if one JSON line is malformed.
			return Record{
				RowNum: s.rowNum,
				Fields: []Field{{Column: "$raw", Value: string(trimmed)}},
			}, nil
		}

		var fields []Field
		flattenJSON("", obj, &fields)
		return Record{RowNum: s.rowNum, Fields: fields}, nil
	}
}

// isLikelyDataKey returns true when a JSON map key looks like a data value (email, phone, secret,
// URI, or long token) rather than a schema field name, so column labels never leak raw PII/secrets.
func isLikelyDataKey(k string) bool {
	if len(k) > 40 {
		return true
	}
	if strings.ContainsAny(k, "@+/:") {
		return true
	}
	digits := 0
	for i := 0; i < len(k); i++ {
		if k[i] >= '0' && k[i] <= '9' {
			digits++
		}
	}
	return digits >= 6 || strings.HasPrefix(k, "sk_live_") || strings.HasPrefix(k, "ghp_") ||
		strings.HasPrefix(k, "github_pat_") || strings.HasPrefix(k, "AIza") ||
		strings.HasPrefix(k, "AKIA") || strings.HasPrefix(k, "ASIA") || strings.HasPrefix(k, "eyJ")
}

// flattenJSON walks nested JSON maps and arrays recursively so PII buried inside nested payloads,
// 64-bit numeric fields, or JSON object keys is reported cleanly without leaking raw secret keys into column labels.
func flattenJSON(prefix string, v any, out *[]Field) {
	switch val := v.(type) {
	case map[string]any:
		for k, child := range val {
			safeSeg := k
			if isLikelyDataKey(k) {
				safeSeg = "<key>"
			}
			nextPath := safeSeg
			if prefix != "" {
				nextPath = prefix + "." + safeSeg
			}
			// Scan key text (using safe parent path label so raw secret keys never leak into Match.Column or ObservedColumns).
			if len(k) >= 8 {
				keyCol := "$key"
				if prefix != "" {
					keyCol = prefix + ".$key"
				}
				*out = append(*out, Field{Column: keyCol, Value: k})
			}
			flattenJSON(nextPath, child, out)
		}
	case []any:
		for i, child := range val {
			nextPath := fmt.Sprintf("%s[%d]", prefix, i)
			flattenJSON(nextPath, child, out)
		}
	case string:
		*out = append(*out, Field{Column: prefix, Value: val})
	case json.Number:
		*out = append(*out, Field{Column: prefix, Value: val.String()})
	case float64:
		*out = append(*out, Field{Column: prefix, Value: strconv.FormatFloat(val, 'f', -1, 64)})
	}
}

// --- 3. Raw Text / Log Streaming Reader ---

type textStream struct {
	br     *bufio.Reader
	rowNum int
}

func newTextStream(r io.Reader) *textStream {
	return &textStream{br: bufio.NewReaderSize(r, 64*1024)}
}

func (s *textStream) Next() (Record, error) {
	rawLine, err := readBoundedLine(s.br)
	if len(rawLine) == 0 && err == io.EOF {
		return Record{}, io.EOF
	}
	if err != nil && err != io.EOF {
		return Record{}, err
	}
	s.rowNum++
	cleaned := strings.TrimRight(string(rawLine), "\r\n")
	if s.rowNum == 1 {
		cleaned = strings.TrimPrefix(cleaned, "\uFEFF")
	}
	return Record{
		RowNum: s.rowNum,
		Fields: []Field{{Column: "line", Value: cleaned}},
	}, nil
}
