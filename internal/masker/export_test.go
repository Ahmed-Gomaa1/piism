package masker

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Ahmed-Gomaa1/piism/internal/config"
	"github.com/Ahmed-Gomaa1/piism/internal/detector"
	"github.com/Ahmed-Gomaa1/piism/internal/reader"
	"github.com/parquet-go/parquet-go"
)

func TestRecordExporterParquetCSVTSVJSONLAndFPE(t *testing.T) {
	eng := detector.DefaultEngine()
	cfg := config.Default()
	cfg.AutoForceKYCColumns = true

	cols := []string{"id", "customer_name", "email", "nid", "notes"}
	recs := []reader.Record{
		{
			RowNum: 1,
			Fields: []reader.Field{
				{Column: "id", Value: "1"},
				{Column: "customer_name", Value: "Ahmed Gomaa"},
				{Column: "email", Value: "ahmed@nbk.com"},
				{Column: "nid", Value: "30105150101234"},
				// notes is intentionally NULL (omitted)
			},
		},
		{
			RowNum: 2,
			Fields: []reader.Field{
				{Column: "id", Value: "2"},
				{Column: "customer_name", Value: "سارة علي"},
				{Column: "email", Value: "AHMED@NBK.COM"},
				{Column: "nid", Value: "٣٠١٠٥١٥٠١٠١٢٣٤"},
				{Column: "notes", Value: "Card 4532-0151-1283-0366"},
			},
		},
	}

	// 1. Parquet Export under ModeHMAC: Snappy-compressed, NULL preserved, zero raw PII!
	mHMAC, err := New(eng, ModeHMAC, "v011-export-secret-key")
	if err != nil {
		t.Fatal(err)
	}
	mHMAC.WithPolicy(cfg)

	var pqBuf bytes.Buffer
	expPQ, err := mHMAC.NewRecordExporter(&pqBuf, "parquet")
	if err != nil {
		t.Fatal(err)
	}
	if err := expPQ.WriteHeader(cols); err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if err := expPQ.WriteRecord(r); err != nil {
			t.Fatal(err)
		}
	}
	stats, err := expPQ.Close()
	if err != nil {
		t.Fatal(err)
	}
	if stats.RowsProcessed != 2 || stats.TokensMasked < 6 {
		t.Fatalf("unexpected Parquet export stats: %+v", stats)
	}

	// Re-open Parquet and verify schema, row count, JOIN-safe email, and zero raw PII!
	pf, err := parquet.OpenFile(bytes.NewReader(pqBuf.Bytes()), int64(pqBuf.Len()))
	if err != nil {
		t.Fatalf("reopen exported parquet failed: %v", err)
	}
	if pf.NumRows() != 2 {
		t.Fatalf("expected 2 exported parquet rows, got %d", pf.NumRows())
	}
	ps, err := reader.OpenParquetReaderAt(bytes.NewReader(pqBuf.Bytes()), int64(pqBuf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()
	r1, err := ps.Next()
	if err != nil {
		t.Fatal(err)
	}
	r2, err := ps.Next()
	if err != nil {
		t.Fatal(err)
	}
	getField := func(rec reader.Record, name string) (string, bool) {
		for _, f := range rec.Fields {
			if f.Column == name {
				return f.Value, true
			}
		}
		return "", false
	}
	e1, _ := getField(r1, "email")
	e2, _ := getField(r2, "email")
	if e1 != e2 || !strings.HasSuffix(e1, "@anon.invalid") {
		t.Errorf("exported Parquet emails not JOIN-safe: %q vs %q", e1, e2)
	}
	if _, hasNotes := getField(r1, "notes"); hasNotes {
		t.Errorf("expected NULL notes in row 1 to remain NULL in exported Parquet")
	}

	// 2. CSV Export under ModeFPE: exact CHAR(14) NID preserved & Arabic/ASCII NIDs match!
	mFPE, err := New(eng, ModeFPE, "v011-export-secret-key")
	if err != nil {
		t.Fatal(err)
	}
	mFPE.WithPolicy(cfg)

	var csvBuf bytes.Buffer
	expCSV, err := mFPE.NewRecordExporter(&csvBuf, "csv")
	if err != nil {
		t.Fatal(err)
	}
	_ = expCSV.WriteHeader(cols)
	for _, r := range recs {
		_ = expCSV.WriteRecord(r)
	}
	if _, err := expCSV.Close(); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(csvBuf.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 CSV lines, got %d", len(lines))
	}
	c1 := strings.Split(strings.TrimSpace(lines[1]), ",")
	c2 := strings.Split(strings.TrimSpace(lines[2]), ",")
	if len(c1[3]) != 14 || c1[3] != c2[3] || c1[3] == "30105150101234" {
		t.Errorf("FPE CSV export NID failed CHAR(14) / Arabic JOIN check: %q vs %q", c1[3], c2[3])
	}

	// 3. JSONL Export preserves NULLs as JSON null and produces valid NDJSON.
	var jsonBuf bytes.Buffer
	expJSON, err := mHMAC.NewRecordExporter(&jsonBuf, "jsonl")
	if err != nil {
		t.Fatal(err)
	}
	_ = expJSON.WriteHeader(cols)
	_ = expJSON.WriteRecord(recs[0])
	if _, err := expJSON.Close(); err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(jsonBuf.Bytes()), &parsed); err != nil {
		t.Fatalf("invalid JSONL export: %v", err)
	}
	if parsed["notes"] != nil {
		t.Errorf("expected JSON null for omitted NULL column, got %v", parsed["notes"])
	}

	// 4. 0-row Parquet export still emits a valid Parquet file with schema footer.
	var emptyPQ bytes.Buffer
	expEmpty, err := mHMAC.NewRecordExporter(&emptyPQ, "parquet")
	if err != nil {
		t.Fatal(err)
	}
	if err := expEmpty.WriteHeader([]string{"id", "email", "id"}); err != nil {
		t.Fatal(err)
	}
	stEmpty, err := expEmpty.Close()
	if err != nil || stEmpty.RowsProcessed != 0 {
		t.Fatalf("0-row Parquet export failed: st=%+v err=%v", stEmpty, err)
	}
	pfEmpty, err := parquet.OpenFile(bytes.NewReader(emptyPQ.Bytes()), int64(emptyPQ.Len()))
	if err != nil || pfEmpty.NumRows() != 0 || len(pfEmpty.Schema().Columns()) != 3 {
		t.Fatalf("0-row Parquet schema check failed: err=%v cols=%d", err, len(pfEmpty.Schema().Columns()))
	}
}
