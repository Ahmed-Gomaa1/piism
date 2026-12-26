package masker

import (
	"fmt"
	"io"
	"strings"

	"github.com/parquet-go/parquet-go"
)

// MaskParquet streams an Apache Parquet file row-group by row-group, preserving the exact
// original schema and non-string column types while masking PII in string/byte columns.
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
	for i, c := range cols {
		colNames[i] = strings.Join(c, ".")
	}

	pw := parquet.NewWriter(w, schema)
	buf := make([]parquet.Row, 256)

	for _, rg := range pf.RowGroups() {
		rows := rg.Rows()
		for {
			n, readErr := rows.ReadRows(buf)
			if n > 0 {
				outRows := make([]parquet.Row, n)
				for i := 0; i < n; i++ {
					stats.RowsProcessed++
					inRow := buf[i]
					newRow := make(parquet.Row, len(inRow))
					for j, val := range inRow {
						if val.IsNull() || (val.Kind() != parquet.ByteArray && val.Kind() != parquet.FixedLenByteArray) {
							newRow[j] = val.Clone()
							continue
						}

						colIdx := val.Column()
						colName := ""
						if colIdx >= 0 && colIdx < len(colNames) {
							colName = colNames[colIdx]
						}

						rawStr := string(val.ByteArray())
						maskedStr, count := m.MaskField(colName, rawStr)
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
