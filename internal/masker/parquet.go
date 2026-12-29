package masker

import (
	"fmt"
	"io"
	"strings"

	"github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/format"
)

// defaultParquetMaxRowsPerRowGroup bounds writer memory when streaming large Parquet files
// so masking 1M+ rows flushes row groups incrementally instead of buffering the entire file.
const defaultParquetMaxRowsPerRowGroup = 50_000

// isTextParquetColumn returns true only for Parquet ByteArray leaf columns that represent text
// (UTF8/String, JSON, Enum, or untyped ByteArray). FixedLenByteArray and binary logical types
// such as DECIMAL, UUID, BSON, or GEOMETRY are never regex-scanned or modified.
func isTextParquetColumn(typ parquet.Type) bool {
	if typ == nil || typ.Kind() != parquet.ByteArray {
		return false
	}
	lt := typ.LogicalType()
	if lt == nil || lt.Value == nil {
		return true
	}
	switch lt.Value.(type) {
	case *format.StringType, *format.JsonType, *format.EnumType:
		return true
	default:
		return false
	}
}

// MaskParquet streams an Apache Parquet file row-group by row-group, preserving the exact
// original schema and non-string column types (INT, DATE, TIMESTAMP, DECIMAL, UUID, structs,
// lists, NULLs) while masking PII only in text columns with bounded row-group flushing.
func (m *Masker) MaskParquet(ra io.ReaderAt, size int64, w io.Writer) (Stats, error) {
	var stats Stats
	if size == 0 {
		return stats, fmt.Errorf("empty parquet file (0 bytes)")
	}

	pf, err := parquet.OpenFile(ra, size)
	if err != nil {
		return stats, fmt.Errorf("opening parquet input: %w", err)
	}

	schema := pf.Schema()
	cols := schema.Columns()
	colNames := make([]string, len(cols))
	colIsText := make([]bool, len(cols))
	for i, c := range cols {
		colNames[i] = strings.Join(c, ".")
		if leaf, ok := schema.Lookup(c...); ok && leaf.Node != nil {
			colIsText[i] = isTextParquetColumn(leaf.Node.Type())
		}
	}

	pw := parquet.NewWriter(w, schema, parquet.MaxRowsPerRowGroup(defaultParquetMaxRowsPerRowGroup))
	buf := make([]parquet.Row, 256)

	for _, rg := range pf.RowGroups() {
		if m.sampleLimit > 0 && stats.RowsProcessed >= m.sampleLimit {
			break
		}
		rows := rg.Rows()
		for {
			if m.sampleLimit > 0 && stats.RowsProcessed >= m.sampleLimit {
				break
			}
			n, readErr := rows.ReadRows(buf)
			if n > 0 {
				if m.sampleLimit > 0 && stats.RowsProcessed+n > m.sampleLimit {
					n = m.sampleLimit - stats.RowsProcessed
				}
				outRows := make([]parquet.Row, n)
				for i := 0; i < n; i++ {
					stats.RowsProcessed++
					inRow := buf[i]
					newRow := make(parquet.Row, len(inRow))
					for j, val := range inRow {
						colIdx := val.Column()
						if val.IsNull() || colIdx < 0 || colIdx >= len(colIsText) || !colIsText[colIdx] {
							newRow[j] = val.Clone()
							continue
						}

						rawStr := string(val.ByteArray())
						maskedStr, count := m.MaskField(colNames[colIdx], rawStr)
						if count > 0 {
							stats.TokensMasked += count
							newVal := parquet.ByteArrayValue([]byte(maskedStr))
							newRow[j] = newVal.Level(val.RepetitionLevel(), val.DefinitionLevel(), colIdx)
						} else {
							newRow[j] = val.Clone()
						}
					}
					outRows[i] = newRow
				}

				if _, writeErr := pw.WriteRows(outRows); writeErr != nil {
					_ = rows.Close()
					_ = pw.Close()
					return stats, fmt.Errorf("writing parquet rows: %w", writeErr)
				}
			}

			if readErr == io.EOF {
				break
			}
			if readErr != nil {
				_ = rows.Close()
				_ = pw.Close()
				return stats, fmt.Errorf("reading parquet rows: %w", readErr)
			}
		}
		_ = rows.Close()
	}

	if err := pw.Close(); err != nil {
		return stats, fmt.Errorf("closing parquet writer: %w", err)
	}
	return stats, nil
}
