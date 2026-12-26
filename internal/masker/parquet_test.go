package masker

import (
	"bytes"
	"encoding/csv"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ahmed-Gomaa1/piism/internal/config"
	"github.com/Ahmed-Gomaa1/piism/internal/detector"
	"github.com/Ahmed-Gomaa1/piism/internal/reader"
	"github.com/parquet-go/parquet-go"
)

type bankParquetRow struct {
	TxID         int64   `parquet:"tx_id"`
	Amount       float64 `parquet:"amount"`
	IsSettled    bool    `parquet:"is_settled"`
	CustomerName string  `parquet:"customer_name"`
	Email        string  `parquet:"email"`
	SupportEmail string  `parquet:"support_email"`
	SwiftNote    string  `parquet:"swift_note"`
}

func writeSampleParquet(t *testing.T, path string, rows []bankParquetRow) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create parquet failed: %v", err)
	}
	defer f.Close()

	// Write in small row groups (2 rows/group) to verify multi-row-group streaming!
	w := parquet.NewGenericWriter[bankParquetRow](f, parquet.MaxRowsPerRowGroup(2))
	if _, err := w.Write(rows); err != nil {
		t.Fatalf("write parquet failed: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close parquet writer failed: %v", err)
	}
}

func TestParquetMaskingPolicyAndCrossFormatJoin(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "bank_tx.parquet")
	outPath := filepath.Join(dir, "bank_tx_safe.parquet")

	inputRows := []bankParquetRow{
		{
			TxID:         1001,
			Amount:       15250.75,
			IsSettled:    true,
			CustomerName: "Ahmed Gomaa",
			Email:        "Ahmed.Gomaa@NBK.com",
			SupportEmail: "help@bank.internal",
			SwiftNote:    "تحويل بنكي CIF-12345678 IBAN EG380019000500000000263180002",
		},
		{
			TxID:         1002,
			Amount:       499.00,
			IsSettled:    false,
			CustomerName: "Sara Ali",
			Email:        "sara@fintech.de",
			SupportEmail: "help@bank.internal",
			SwiftNote:    "Card 4532-0151-1283-0366 phone 01012345678",
		},
		{
			TxID:         1003,
			Amount:       88.50,
			IsSettled:    true,
			CustomerName: "Clean User",
			Email:        "u_1122334455@anon.invalid",
			SupportEmail: "help@bank.internal",
			SwiftNote:    "Normal order ref 9999888877776661",
		},
	}
	writeSampleParquet(t, inPath, inputRows)

	policyYAML := `
ignore_columns:
  - support_email
force_mask_columns:
  - customer_name
custom_rules:
  - id: BANK001
    name: bank-cif
    category: FINANCIAL
    pattern: '\bCIF-\d{8}\b'
    mask_prefix: "CIF_"
`
	cfg, err := config.Parse([]byte(policyYAML))
	if err != nil {
		t.Fatalf("config.Parse failed: %v", err)
	}
	customRules, _ := cfg.CompileCustomRules()
	eng := detector.NewEngineWithCustom(nil, nil, customRules)
	m, err := New(eng, ModeHMAC, "parquet-secret-salt-2026")
	if err != nil {
		t.Fatalf("New masker failed: %v", err)
	}
	m.WithPolicy(cfg)

	inFile, err := os.Open(inPath)
	if err != nil {
		t.Fatalf("open input parquet: %v", err)
	}
	defer inFile.Close()
	info, _ := inFile.Stat()

	outFile, err := os.Create(outPath)
	if err != nil {
		t.Fatalf("create output parquet: %v", err)
	}
	stats, err := m.MaskParquet(inFile, info.Size(), outFile)
	_ = outFile.Close()
	if err != nil {
		t.Fatalf("MaskParquet failed: %v", err)
	}
	if stats.RowsProcessed != 3 {
		t.Fatalf("expected 3 parquet rows processed, got %d", stats.RowsProcessed)
	}

	// Read back the masked Parquet file using GenericReader to prove valid Parquet schema & preserved types!
	gotRows, err := parquet.ReadFile[bankParquetRow](outPath)
	if err != nil {
		t.Fatalf("reading back masked parquet failed: %v", err)
	}
	if len(gotRows) != 3 {
		t.Fatalf("expected 3 rows read back, got %d", len(gotRows))
	}

	// 1. Numeric & boolean columns untouched
	if gotRows[0].TxID != 1001 || gotRows[0].Amount != 15250.75 || !gotRows[0].IsSettled {
		t.Errorf("non-string parquet columns corrupted: %+v", gotRows[0])
	}
	// 2. force_mask_columns masked plain name ("Ahmed Gomaa") and is idempotent on re-masking
	if !strings.HasPrefix(gotRows[0].CustomerName, "FIELD_") {
		t.Errorf("expected customer_name force-masked with FIELD_, got %q", gotRows[0].CustomerName)
	}
	if reMasked, cnt := m.MaskField("customer_name", gotRows[0].CustomerName); cnt != 0 || reMasked != gotRows[0].CustomerName {
		t.Errorf("force_mask_columns not idempotent: got %q (cnt=%d)", reMasked, cnt)
	}
	// 3. ignore_columns left support_email untouched
	if gotRows[0].SupportEmail != "help@bank.internal" {
		t.Errorf("ignore_columns failed, support_email became %q", gotRows[0].SupportEmail)
	}
	// 4. Custom rule BANK001 masked CIF-12345678 with CIF_ prefix AND preserved Arabic text
	if !strings.Contains(gotRows[0].SwiftNote, "تحويل بنكي") || !strings.Contains(gotRows[0].SwiftNote, "CIF_") || strings.Contains(gotRows[0].SwiftNote, "CIF-12345678") {
		t.Errorf("custom rule / Arabic surgical masking failed: %q", gotRows[0].SwiftNote)
	}

	// 5. Cross-format JOIN proof: mask a CSV file with lowercase email using the same salt -> tokens MUST match!
	var csvBuf bytes.Buffer
	_, err = m.MaskCSV(strings.NewReader("order_id,email\n50,ahmed.gomaa@nbk.com\n"), &csvBuf)
	if err != nil {
		t.Fatalf("MaskCSV failed: %v", err)
	}
	csvRows, _ := csv.NewReader(&csvBuf).ReadAll()
	if gotRows[0].Email != csvRows[1][1] {
		t.Errorf("CROSS-FORMAT JOIN BROKEN! parquet email=%q vs csv email=%q", gotRows[0].Email, csvRows[1][1])
	}

	// 6. Re-scan masked Parquet with streaming reader -> 0 leaks on non-ignored columns!
	ps, err := reader.OpenParquetFile(outPath)
	if err != nil {
		t.Fatalf("OpenParquetFile on masked output failed: %v", err)
	}
	defer ps.Close()
	for {
		rec, err := ps.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("stream Next error: %v", err)
		}
		for _, f := range rec.Fields {
			if cfg.ShouldIgnoreColumn(f.Column) {
				continue
			}
			if leaks := eng.Scan(f.Value); len(leaks) > 0 {
				t.Errorf("leak remained in masked parquet col=%s val=%q: %+v", f.Column, f.Value, leaks)
			}
		}
	}
}

func TestParquetCorruptAndEmptyErrors(t *testing.T) {
	eng := detector.DefaultEngine()
	m, _ := New(eng, ModeRedact, "")

	var out bytes.Buffer
	if _, err := m.MaskParquet(bytes.NewReader(nil), 0, &out); err == nil {
		t.Errorf("expected error for 0-byte parquet")
	}
	corrupt := []byte("NOT_A_PARQUET_FILE_AT_ALL")
	if _, err := m.MaskParquet(bytes.NewReader(corrupt), int64(len(corrupt)), &out); err == nil {
		t.Errorf("expected error for corrupt parquet bytes")
	}
}
