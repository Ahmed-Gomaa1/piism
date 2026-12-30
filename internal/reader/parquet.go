package reader

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/format"
)

// parquetStream streams Apache Parquet rows in bounded row-group batches across all row groups.
type parquetStream struct {
	file          *parquet.File
	colNames      []string
	colSkipBinary []bool
	rgIdx         int
	rows          parquet.Rows
	buf           []parquet.Row
	bufPos        int
	bufLen        int
	rowNum        int
	closer        io.Closer
}

func isBinaryNonTextParquetType(typ parquet.Type) bool {
	if typ == nil {
		return false
	}
	if typ.Kind() == parquet.FixedLenByteArray {
		return true
	}
	if typ.Kind() == parquet.ByteArray {
		lt := typ.LogicalType()
		if lt == nil || lt.Value == nil {
			// Untyped raw BYTE_ARRAY (binary blobs, images, protobuf, hashes) — skip text scanning.
			return true
		}
		switch lt.Value.(type) {
		case *format.StringType, *format.JsonType, *format.EnumType:
			return false
		default:
			return true
		}
	}
	return false
}

// OpenParquetFile opens a local .parquet file as a streaming Record reader.
// Caller should call Close() when done.
func OpenParquetFile(path string) (*parquetStream, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	ps, err := OpenParquetReaderAt(f, info.Size())
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	ps.closer = f
	return ps, nil
}

// OpenParquetReaderAt opens a Parquet stream from any io.ReaderAt (local file or cloud buffer).
func OpenParquetReaderAt(ra io.ReaderAt, size int64) (*parquetStream, error) {
	if size == 0 {
		return nil, fmt.Errorf("empty parquet file (0 bytes)")
	}
	pf, err := parquet.OpenFile(ra, size)
	if err != nil {
		return nil, fmt.Errorf("opening parquet metadata: %w", err)
	}

	schema := pf.Schema()
	cols := schema.Columns()
	colNames := make([]string, len(cols))
	colSkipBinary := make([]bool, len(cols))
	for i, c := range cols {
		colNames[i] = strings.Join(c, ".")
		if leaf, ok := schema.Lookup(c...); ok && leaf.Node != nil {
			colSkipBinary[i] = isBinaryNonTextParquetType(leaf.Node.Type())
		}
	}

	return &parquetStream{
		file:          pf,
		colNames:      colNames,
		colSkipBinary: colSkipBinary,
		rgIdx:         0,
		buf:           make([]parquet.Row, 256),
	}, nil
}

// Close releases any open row-group reader and underlying file handle.
func (p *parquetStream) Close() error {
	if p.rows != nil {
		_ = p.rows.Close()
		p.rows = nil
	}
	if p.closer != nil {
		return p.closer.Close()
	}
	return nil
}

// Next yields the next Parquet row as a Record (O(1) memory batching).
func (p *parquetStream) Next() (Record, error) {
	for {
		if p.bufPos < p.bufLen {
			row := p.buf[p.bufPos]
			p.bufPos++
			p.rowNum++
			fields := make([]Field, 0, len(row))
			for _, val := range row {
				if val.IsNull() {
					continue
				}
				colIdx := val.Column()
				if colIdx >= 0 && colIdx < len(p.colSkipBinary) && p.colSkipBinary[colIdx] {
					continue
				}
				colName := fmt.Sprintf("col_%d", colIdx+1)
				if colIdx >= 0 && colIdx < len(p.colNames) {
					colName = p.colNames[colIdx]
				}
				var strVal string
				switch val.Kind() {
				case parquet.ByteArray:
					strVal = string(val.ByteArray())
				default:
					strVal = val.String()
				}
				fields = append(fields, Field{Column: colName, Value: strVal})
			}
			return Record{RowNum: p.rowNum, Fields: fields}, nil
		}

		// Refill batch from current row group or advance to the next row group.
		if p.rows == nil {
			rgs := p.file.RowGroups()
			if p.rgIdx >= len(rgs) {
				return Record{}, io.EOF
			}
			p.rows = rgs[p.rgIdx].Rows()
			p.rgIdx++
		}

		n, err := p.rows.ReadRows(p.buf)
		if n > 0 {
			p.bufPos = 0
			p.bufLen = n
			continue
		}
		if err == io.EOF {
			_ = p.rows.Close()
			p.rows = nil
			continue
		}
		if err != nil {
			return Record{}, fmt.Errorf("reading parquet rows: %w", err)
		}
	}
}
