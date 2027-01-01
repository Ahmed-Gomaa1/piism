package masker

import (
	"fmt"
	"io"
	"strings"

	"github.com/xuri/excelize/v2"
)

// MaskExcel masks PII and secrets across every worksheet of an Office Open XML workbook
// (.xlsx/.xlsm/.xltx/.xltm), preserving sheet names, styles, column widths, and Excel formulas.
func (m *Masker) MaskExcel(r io.Reader, w io.Writer) (Stats, error) {
	f, err := excelize.OpenReader(r)
	if err != nil {
		return Stats{}, fmt.Errorf("opening excel workbook: %w", err)
	}
	defer f.Close()

	var stats Stats
	sheets := f.GetSheetList()
	multiSheet := len(sheets) > 1

	for _, sheet := range sheets {
		rows, err := f.GetRows(sheet)
		if err != nil {
			return stats, fmt.Errorf("reading excel sheet %q: %w", sheet, err)
		}
		if len(rows) == 0 {
			continue
		}

		// Row 1 is treated as column headers (honoring ignore_columns and --auto-kyc / force_mask_columns).
		headers := make([]string, len(rows[0]))
		for i, h := range rows[0] {
			trimmed := strings.TrimSpace(h)
			if trimmed == "" {
				trimmed = fmt.Sprintf("col_%d", i+1)
			}
			if multiSheet {
				headers[i] = sheet + "!" + trimmed
			} else {
				headers[i] = trimmed
			}
		}

		for rIdx := 1; rIdx < len(rows); rIdx++ {
			row := rows[rIdx]
			stats.RowsProcessed++
			excelRowNum := rIdx + 1
			for cIdx, val := range row {
				if strings.TrimSpace(val) == "" {
					continue
				}
				cellRef, err := excelize.CoordinatesToCellName(cIdx+1, excelRowNum)
				if err != nil {
					return stats, err
				}
				// Preserve live Excel formulas without overwriting them with cached string results.
				if formula, fErr := f.GetCellFormula(sheet, cellRef); fErr == nil && formula != "" {
					continue
				}

				colName := fmt.Sprintf("col_%d", cIdx+1)
				if multiSheet {
					colName = sheet + "!" + colName
				}
				if cIdx < len(headers) {
					colName = headers[cIdx]
				}
				masked, cnt := m.MaskField(colName, val)
				if cnt > 0 && masked != val {
					if err := f.SetCellStr(sheet, cellRef, masked); err != nil {
						return stats, fmt.Errorf("updating excel cell %s!%s: %w", sheet, cellRef, err)
					}
					stats.TokensMasked += cnt
				}
			}
		}
	}

	// Clear cached formula values (<v>) so formulas referencing masked cells cannot leak stale raw PII;
	// Excel recalculates fresh values automatically when the workbook is opened.
	_ = f.UpdateLinkedValue()

	if _, err := f.WriteTo(w); err != nil {
		return stats, fmt.Errorf("writing masked excel workbook: %w", err)
	}
	return stats, nil
}
