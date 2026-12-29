package masker

import (
	"bytes"
	"encoding/csv"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

type nestedCustomer struct {
	FullName string `parquet:"full_name"`
	Email    string `parquet:"email"`
	Phone    string `parquet:"phone"`
}

type richParquetRow struct {
	TxID          int64          `parquet:"tx_id"`
	TxDate        int32          `parquet:"tx_date,date"`
	CreatedAt     time.Time      `parquet:"created_at,timestamp(microsecond)"`
	AmountDec12   int64          `parquet:"amount_dec12,decimal(2:12)"`
	BigAmountFLBA [16]byte       `parquet:"big_amount_dec38,decimal(2:38)"`
	EventUUID     [16]byte       `parquet:"event_uuid,uuid"`
	OptionalEmail *string        `parquet:"optional_email,optional"`
	Customer      nestedCustomer `parquet:"customer"`
	Tags          []string       `parquet:"tags,list"`
}

func TestParquetRichSchemaPreservationAndCrossFormatJoin(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "rich_bank.parquet")
	outPath := filepath.Join(dir, "rich_bank_safe.parquet")

	optEmail := "Vip.Client@Bank.EG"
	// FixedLenByteArray bytes that deliberately contain ASCII digits resembling a card/NID if blindly cast to string!
	var dec38 [16]byte
	copy(dec38[:], []byte("4532015112830366"))
	var evUUID [16]byte
	copy(evUUID[:], []byte("3010515010123499"))

	ts1 := time.Date(2026, 6, 15, 14, 30, 0, 0, time.UTC)
	ts2 := time.Date(2026, 6, 16, 9, 15, 0, 0, time.UTC)

	input := []richParquetRow{
		{
			TxID:          5001,
			TxDate:        20619, // days since epoch
			CreatedAt:     ts1,
			AmountDec12:   1525075, // 15250.75
			BigAmountFLBA: dec38,
			EventUUID:     evUUID,
			OptionalEmail: &optEmail,
			Customer: nestedCustomer{
				FullName: "Ahmed Gomaa",
				Email:    "Ahmed.Gomaa@NBK.com",
				Phone:    "+20 10-1234-5678",
			},
			Tags: []string{"IBAN EG380019000500000000263180002", "tier_gold"},
		},
		{
			TxID:          5002,
			TxDate:        20620,
			CreatedAt:     ts2,
			AmountDec12:   9900,
			BigAmountFLBA: dec38,
			EventUUID:     evUUID,
			OptionalEmail: nil, // Explicit NULL preserved
			Customer: nestedCustomer{
				FullName: "Mona Hassan",
				Email:    "mona@cairo.eg",
				Phone:    "01112345678",
			},
			Tags: []string{"clean_tag"},
		},
	}

	f, err := os.Create(inPath)
	if err != nil {
		t.Fatalf("create rich parquet failed: %v", err)
	}
	w := parquet.NewGenericWriter[richParquetRow](f)
	if _, err := w.Write(input); err != nil {
		t.Fatalf("write rich parquet failed: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close rich parquet failed: %v", err)
	}
	_ = f.Close()

	cfg, err := config.Parse([]byte("force_mask_columns:\n  - full_name\n  - buyer_name\n"))
	if err != nil {
		t.Fatalf("config.Parse failed: %v", err)
	}
	eng := detector.DefaultEngine()
	m, err := New(eng, ModeHMAC, "rich-schema-secret-key-2026")
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	m.WithPolicy(cfg)

	inFile, _ := os.Open(inPath)
	defer inFile.Close()
	info, _ := inFile.Stat()
	outFile, _ := os.Create(outPath)
	stats, err := m.MaskParquet(inFile, info.Size(), outFile)
	_ = outFile.Close()
	if err != nil {
		t.Fatalf("MaskParquet failed: %v", err)
	}
	if stats.RowsProcessed != 2 {
		t.Fatalf("expected 2 rows processed, got %d", stats.RowsProcessed)
	}

	got, err := parquet.ReadFile[richParquetRow](outPath)
	if err != nil {
		t.Fatalf("reading back rich masked parquet failed: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 rows, got %d", len(got))
	}

	// 1. Exact preservation of DATE, TIMESTAMP, DECIMAL(12,2), FixedLenByteArray DECIMAL(38,2), and UUID!
	if got[0].TxID != 5001 || got[0].TxDate != 20619 || !got[0].CreatedAt.Equal(ts1) || got[0].AmountDec12 != 1525075 {
		t.Errorf("scalar/temporal/decimal12 types corrupted: %+v", got[0])
	}
	if got[0].BigAmountFLBA != dec38 {
		t.Errorf("FixedLenByteArray DECIMAL(38,2) was corrupted! got=%x want=%x", got[0].BigAmountFLBA, dec38)
	}
	if got[0].EventUUID != evUUID {
		t.Errorf("FixedLenByteArray UUID was corrupted! got=%x want=%x", got[0].EventUUID, evUUID)
	}

	// 2. NULL preservation on optional column
	if got[0].OptionalEmail == nil || !strings.HasSuffix(*got[0].OptionalEmail, "@anon.invalid") {
		t.Errorf("non-null optional email not masked properly: %v", got[0].OptionalEmail)
	}
	if got[1].OptionalEmail != nil {
		t.Errorf("expected NULL optional_email preserved, got %q", *got[1].OptionalEmail)
	}

	// 3. LIST<string> element masked while clean element untouched
	if len(got[0].Tags) != 2 || !strings.Contains(got[0].Tags[0], "IBAN_") || got[0].Tags[1] != "tier_gold" {
		t.Errorf("LIST<string> masking unexpected: %+v", got[0].Tags)
	}

	// 4. Cross-format JOIN proof on Egyptian phone (+20 10-1234-5678 vs 01012345678) AND force_mask_columns (full_name vs buyer_name)!
	var csvOut bytes.Buffer
	csvInput := "order_id,buyer_name,email,phone\n1,ahmed gomaa,ahmed.gomaa@nbk.com,01012345678\n"
	if _, err := m.MaskCSV(strings.NewReader(csvInput), &csvOut); err != nil {
		t.Fatalf("MaskCSV failed: %v", err)
	}
	csvRows, _ := csv.NewReader(&csvOut).ReadAll()
	if got[0].Customer.FullName != csvRows[1][1] {
		t.Errorf("cross-format force_mask JOIN broken! parquet=%q csv=%q", got[0].Customer.FullName, csvRows[1][1])
	}
	if got[0].Customer.Email != csvRows[1][2] {
		t.Errorf("cross-format email JOIN broken! parquet=%q csv=%q", got[0].Customer.Email, csvRows[1][2])
	}
	if got[0].Customer.Phone != csvRows[1][3] {
		t.Errorf("cross-format Egyptian phone JOIN broken! parquet=%q csv=%q", got[0].Customer.Phone, csvRows[1][3])
	}
}
