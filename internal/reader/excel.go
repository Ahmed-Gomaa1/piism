package reader

import (
	"fmt"
	"io"
	"strings"

	"github.com/xuri/excelize/v2"
)

// excelStream streams rows across every worksheet of an Office Open XML workbook (.xlsx/.xlsm/.xltx/.xltm)
// using excelize's streaming Rows iterator so large workbooks stay in bounded memory.
type excelStream struct {
	file       *excelize.File
	sheets     []string
	multiSheet bool
	sheetIdx   int
	rows       *excelize.Rows
	headers    []string
	rowNum     int
}

// OpenExcelFile opens a local .xlsx/.xlsm/.xltx/.xltm workbook as a streaming Record reader.
func OpenExcelFile(path string) (*excelStream, error) {
	f, err := excelize.OpenFile(path)
	if err != nil {
		return nil, fmt.Errorf("opening excel workbook %s: %w", path, err)
	}
	return newExcelStream(f), nil
}

// OpenExcelReader opens an Excel workbook from any io.Reader (e.g. cloud object or gzip stream).
func OpenExcelReader(r io.Reader) (*excelStream, error) {
	f, err := excelize.OpenReader(r)
	if err != nil {
		return nil, fmt.Errorf("opening excel workbook stream: %w", err)
	}
	return newExcelStream(f), nil
}

func newExcelStream(f *excelize.File) *excelStream {
	sheets := f.GetSheetList()
	return &excelStream{
		file:       f,
		sheets:     sheets,
		multiSheet: len(sheets) > 1,
	}
}

// Close releases the active sheet iterator and workbook resources.
func (e *excelStream) Close() error {
	if e.rows != nil {
		_ = e.rows.Close()
		e.rows = nil
	}
	if e.file != nil {
		err := e.file.Close()
		e.file = nil
		return err
	}
	return nil
}

// Next yields the next non-header row across all sheets in the workbook.
func (e *excelStream) Next() (Record, error) {
	for {
		if e.rows == nil {
			if e.sheetIdx >= len(e.sheets) {
				return Record{}, io.EOF
			}
			sheet := e.sheets[e.sheetIdx]
			e.sheetIdx++
			rows, err := e.file.Rows(sheet)
			if err != nil {
				return Record{}, fmt.Errorf("reading excel sheet %q: %w", sheet, err)
			}
			e.rows = rows
			e.headers = nil
			e.rowNum = 0

			// Read header row (row 1 of this sheet).
			if e.rows.Next() {
				e.rowNum = 1
				rawHdr, err := e.rows.Columns()
				if err != nil {
					return Record{}, fmt.Errorf("reading excel header on sheet %q: %w", sheet, err)
				}
				e.headers = make([]string, len(rawHdr))
				for i, h := range rawHdr {
					trimmed := strings.TrimSpace(h)
					if trimmed == "" {
						trimmed = fmt.Sprintf("col_%d", i+1)
					}
					if e.multiSheet {
						e.headers[i] = sheet + "!" + trimmed
					} else {
						e.headers[i] = trimmed
					}
				}
			}
		}

		if !e.rows.Next() {
			if err := e.rows.Error(); err != nil {
				return Record{}, fmt.Errorf("iterating excel rows: %w", err)
			}
			_ = e.rows.Close()
			e.rows = nil
			continue
		}

		e.rowNum++
		cols, err := e.rows.Columns()
		if err != nil {
			return Record{}, fmt.Errorf("reading excel row %d: %w", e.rowNum, err)
		}

		sheetPrefix := ""
		if e.multiSheet && e.sheetIdx > 0 {
			sheetPrefix = e.sheets[e.sheetIdx-1] + "!"
		}

		fields := make([]Field, 0, len(cols))
		for i, val := range cols {
			if val == "" {
				continue
			}
			colName := ""
			if i < len(e.headers) {
				colName = e.headers[i]
			} else {
				colName = fmt.Sprintf("%scol_%d", sheetPrefix, i+1)
			}
			fields = append(fields, Field{Column: colName, Value: val})
		}
		return Record{RowNum: e.rowNum, Fields: fields}, nil
	}
}
