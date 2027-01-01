package reader

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/format"
)

// parquetStream streams Apache Parquet rows in bounded row-group batches across all row groups
// (or a spread subset of row groups when opened via OpenParquetSpreadReaderAt).
type parquetStream struct {
	file          *parquet.File
	colNames      []string
	colSkipBinary []bool
	rgIdx         int
	selectedRGs   []int   // Optional spread row-group indices
	rgQuotas      []int   // Optional per-selected-RG row quotas
	rgStartRows   []int64 // Optional 0-based global start row offset per RG
	selPos        int
	rgRowsRead    int
	rows          parquet.Rows
	buf           []parquet.Row
	bufPos        int
	bufLen        int
	rowNum        int
	closer        io.Closer
}

// IsSpreadSampled reports whether this stream already performs unbiased row-group spread sampling.
func (p *parquetStream) IsSpreadSampled() bool {
	return len(p.selectedRGs) > 0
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

// OpenParquetSpreadFile opens a local .parquet file using unbiased multi-row-group spread sampling
// when sampleLimit > 0 and the file has multiple row groups.
func OpenParquetSpreadFile(path string, sampleLimit int) (*parquetStream, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	ps, err := OpenParquetSpreadReaderAt(f, info.Size(), sampleLimit)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	ps.closer = f
	return ps, nil
}

// OpenParquetSpreadReaderAt opens a Parquet stream from any io.ReaderAt (local or HTTP 206 Range)
// and distributes sampleLimit evenly across first, middle, and last row groups so late-file leaks
// are detected without downloading or scanning the full file.
func OpenParquetSpreadReaderAt(ra io.ReaderAt, size int64, sampleLimit int) (*parquetStream, error) {
	ps, err := OpenParquetReaderAt(ra, size)
	if err != nil {
		return nil, err
	}
	rgs := ps.file.RowGroups()
	if sampleLimit <= 0 || len(rgs) <= 1 {
		return ps, nil
	}

	startRows := make([]int64, len(rgs))
	nonEmpty := make([]int, 0, len(rgs))
	var acc int64
	for i, rg := range rgs {
		startRows[i] = acc
		nr := rg.NumRows()
		if nr > 0 {
			nonEmpty = append(nonEmpty, i)
		}
		acc += nr
	}
	if len(nonEmpty) <= 1 {
		return ps, nil
	}

	k := len(nonEmpty)
	if sampleLimit < k {
		k = sampleLimit
	}
	selected := make([]int, k)
	for i := 0; i < k; i++ {
		if k == 1 {
			selected[i] = nonEmpty[0]
		} else {
			selected[i] = nonEmpty[(i*(len(nonEmpty)-1))/(k-1)]
		}
	}
	quotas := make([]int, k)
	base := sampleLimit / k
	rem := sampleLimit % k
	for i := 0; i < k; i++ {
		quotas[i] = base
		if i < rem {
			quotas[i]++
		}
	}

	ps.selectedRGs = selected
	ps.rgQuotas = quotas
	ps.rgStartRows = startRows
	return ps, nil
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
	spread := len(p.selectedRGs) > 0
	for {
		if spread && p.rows != nil && p.selPos > 0 && p.rgRowsRead >= p.rgQuotas[p.selPos-1] {
			_ = p.rows.Close()
			p.rows = nil
			p.bufPos = 0
			p.bufLen = 0
		}
		if p.bufPos < p.bufLen {
			row := p.buf[p.bufPos]
			p.bufPos++
			p.rowNum++
			if spread {
				p.rgRowsRead++
			}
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
			if spread {
				if p.selPos >= len(p.selectedRGs) {
					return Record{}, io.EOF
				}
				rgIdx := p.selectedRGs[p.selPos]
				p.selPos++
				p.rgRowsRead = 0
				p.rowNum = int(p.rgStartRows[rgIdx])
				p.rows = rgs[rgIdx].Rows()
			} else {
				if p.rgIdx >= len(rgs) {
					return Record{}, io.EOF
				}
				p.rows = rgs[p.rgIdx].Rows()
				p.rgIdx++
			}
		}

		n, err := p.rows.ReadRows(p.buf)
		if n > 0 {
			p.bufPos = 0
			p.bufLen = n
			continue
		}
		if err == io.EOF {
			if spread && p.selPos > 0 && p.selPos < len(p.rgQuotas) {
				if shortfall := p.rgQuotas[p.selPos-1] - p.rgRowsRead; shortfall > 0 {
					p.rgQuotas[p.selPos] += shortfall
				}
			}
			_ = p.rows.Close()
			p.rows = nil
			continue
		}
		if err != nil {
			return Record{}, fmt.Errorf("reading parquet rows: %w", err)
		}
	}
}
