package masker

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/Ahmed-Gomaa1/piism/internal/reader"
	"github.com/parquet-go/parquet-go"
)

const exportParquetFlushRows = 50_000

// RecordExporter streams masked database records directly into Parquet (Snappy, 50K RG flush),
// CSV, TSV, or JSONL in bounded memory without writing anything back to the source database.
type RecordExporter struct {
	masker *Masker
	format string
	w      io.Writer

	cols       []string
	colIndex   map[string]int
	csvW       *csv.Writer
	bufW       *bufio.Writer
	pqW        *parquet.Writer
	pqBatch    []parquet.Row
	pqSinceRG  int
	stats      Stats
	headerDone bool
}

// NewRecordExporter creates a streaming masked exporter for csv, tsv, jsonl, or parquet output.
func (m *Masker) NewRecordExporter(w io.Writer, format string) (*RecordExporter, error) {
	f := strings.ToLower(strings.TrimSpace(format))
	switch f {
	case "csv", "tsv", "jsonl", "parquet":
	default:
		return nil, fmt.Errorf("unsupported database export format %q (use parquet, csv, tsv, or jsonl)", format)
	}
	return &RecordExporter{
		masker: m,
		format: f,
		w:      w,
	}, nil
}

// WriteHeader initializes the output schema/headers from database column names.
func (e *RecordExporter) WriteHeader(cols []string) error {
	if e.headerDone {
		return nil
	}
	if len(cols) == 0 {
		return fmt.Errorf("database table has no exportable non-binary columns")
	}
	cleanCols := make([]string, len(cols))
	seen := make(map[string]int, len(cols))
	for i, c := range cols {
		base := strings.TrimSpace(c)
		if base == "" {
			base = fmt.Sprintf("col_%d", i+1)
		}
		name := base
		if n := seen[base]; n > 0 {
			for suffix := n + 1; ; suffix++ {
				cand := fmt.Sprintf("%s_%d", base, suffix)
				if seen[cand] == 0 {
					name = cand
					seen[base] = suffix
					break
				}
			}
		}
		seen[name] = 1
		cleanCols[i] = name
	}
	e.cols = cleanCols
	e.colIndex = make(map[string]int, len(cleanCols))
	for i, c := range cleanCols {
		e.colIndex[c] = i
	}
	e.headerDone = true

	switch e.format {
	case "csv", "tsv":
		e.csvW = csv.NewWriter(e.w)
		if e.format == "tsv" {
			e.csvW.Comma = '\t'
		}
		if err := e.csvW.Write(e.cols); err != nil {
			return fmt.Errorf("writing %s header: %w", e.format, err)
		}
	case "jsonl":
		e.bufW = bufio.NewWriterSize(e.w, 64*1024)
	case "parquet":
		group := make(parquet.Group, len(e.cols))
		for _, c := range e.cols {
			group[c] = parquet.Optional(parquet.String())
		}
		schema := parquet.NewSchema("piism_export", group)
		// parquet-go sorts map keys lexicographically when constructing schema; align colIndex to schema order.
		schemaCols := schema.Columns()
		e.cols = make([]string, len(schemaCols))
		e.colIndex = make(map[string]int, len(schemaCols))
		for i, path := range schemaCols {
			name := strings.Join(path, ".")
			e.cols[i] = name
			e.colIndex[name] = i
		}
		e.pqW = parquet.NewWriter(e.w, schema, parquet.Compression(&parquet.Snappy))
		e.pqBatch = make([]parquet.Row, 0, 256)
	}
	return nil
}

// WriteRecord masks every field of rec and writes it to the underlying output format.
func (e *RecordExporter) WriteRecord(rec reader.Record) error {
	if !e.headerDone {
		cols := make([]string, 0, len(rec.Fields))
		for _, f := range rec.Fields {
			cols = append(cols, f.Column)
		}
		if err := e.WriteHeader(cols); err != nil {
			return err
		}
	}

	e.stats.RowsProcessed++

	switch e.format {
	case "csv", "tsv":
		rowVals := make([]string, len(e.cols))
		for _, f := range rec.Fields {
			if idx, ok := e.colIndex[f.Column]; ok {
				masked, cnt := e.masker.MaskField(f.Column, f.Value)
				e.stats.TokensMasked += cnt
				rowVals[idx] = masked
			}
		}
		return e.csvW.Write(rowVals)

	case "jsonl":
		obj := make(map[string]any, len(e.cols))
		present := make(map[string]bool, len(rec.Fields))
		for _, f := range rec.Fields {
			if _, ok := e.colIndex[f.Column]; ok {
				masked, cnt := e.masker.MaskField(f.Column, f.Value)
				e.stats.TokensMasked += cnt
				obj[f.Column] = masked
				present[f.Column] = true
			}
		}
		for _, c := range e.cols {
			if !present[c] {
				obj[c] = nil
			}
		}
		raw, err := json.Marshal(obj)
		if err != nil {
			return err
		}
		if _, err := e.bufW.Write(raw); err != nil {
			return err
		}
		return e.bufW.WriteByte('\n')

	case "parquet":
		pqRow := make(parquet.Row, len(e.cols))
		present := make([]bool, len(e.cols))
		for _, f := range rec.Fields {
			if idx, ok := e.colIndex[f.Column]; ok {
				masked, cnt := e.masker.MaskField(f.Column, f.Value)
				e.stats.TokensMasked += cnt
				pqRow[idx] = parquet.ByteArrayValue([]byte(masked)).Level(0, 1, idx)
				present[idx] = true
			}
		}
		for idx := range e.cols {
			if !present[idx] {
				pqRow[idx] = parquet.NullValue().Level(0, 0, idx)
			}
		}
		e.pqBatch = append(e.pqBatch, pqRow)
		if len(e.pqBatch) >= 256 {
			if err := e.flushParquetBatch(); err != nil {
				return err
			}
		}
		return nil
	}
	return nil
}

func (e *RecordExporter) flushParquetBatch() error {
	if len(e.pqBatch) == 0 {
		return nil
	}
	if _, err := e.pqW.WriteRows(e.pqBatch); err != nil {
		return fmt.Errorf("writing parquet export rows: %w", err)
	}
	e.pqSinceRG += len(e.pqBatch)
	e.pqBatch = e.pqBatch[:0]
	if e.pqSinceRG >= exportParquetFlushRows {
		if err := e.pqW.Flush(); err != nil {
			return fmt.Errorf("flushing parquet row group: %w", err)
		}
		e.pqSinceRG = 0
	}
	return nil
}

// Close flushes all buffered output and finalizes Parquet footers.
func (e *RecordExporter) Close() (Stats, error) {
	switch e.format {
	case "csv", "tsv":
		if e.csvW != nil {
			e.csvW.Flush()
			if err := e.csvW.Error(); err != nil {
				return e.stats, err
			}
		}
	case "jsonl":
		if e.bufW != nil {
			if err := e.bufW.Flush(); err != nil {
				return e.stats, err
			}
		}
	case "parquet":
		if e.pqW != nil {
			if err := e.flushParquetBatch(); err != nil {
				return e.stats, err
			}
			if err := e.pqW.Close(); err != nil {
				return e.stats, err
			}
		}
	}
	return e.stats, nil
}
