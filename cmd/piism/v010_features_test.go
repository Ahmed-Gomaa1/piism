package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ahmed-Gomaa1/piism/internal/config"
	"github.com/parquet-go/parquet-go"
)

type spreadParquetRow struct {
	ID    int64  `parquet:"id"`
	Email string `parquet:"email"`
}

func TestV010ExtraCardBINsSpreadSamplingAndFPECLI(t *testing.T) {
	tmp := t.TempDir()

	// 1. extra_card_bins: proprietary domestic BIN 778899 (valid Luhn: 7788990000000005, invalid Luhn: 7788990000000003).
	cardCSV := filepath.Join(tmp, "domestic_cards.csv")
	if err := os.WriteFile(cardCSV, []byte("id,pan\n1,7788-9900-0000-0005\n2,7788-9900-0000-0003\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	// Without extra_card_bins -> 0 leaks (exit 0)
	if code := runScan([]string{cardCSV}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 without extra_card_bins, got %d (out=%s)", code, out.String())
	}

	cfgPath := filepath.Join(tmp, "bin_policy.yaml")
	if err := os.WriteFile(cfgPath, []byte("extra_card_bins:\n  - \"778899\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := runScan([]string{"--config", cfgPath, "--json", cardCSV}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 with extra_card_bins, got %d (err=%s)", code, errBuf.String())
	}
	var binRep struct {
		TotalMatches int `json:"total_matches"`
	}
	if err := json.Unmarshal(out.Bytes(), &binRep); err != nil || binRep.TotalMatches != 1 {
		t.Fatalf("expected exactly 1 Luhn-valid extra BIN match (invalid Luhn rejected), got %+v (err=%v)", binRep, err)
	}

	// Invalid extra_card_bins config rejected cleanly.
	if _, err := config.Parse([]byte("extra_card_bins:\n  - \"77AB\"\n")); err == nil {
		t.Errorf("expected error for non-digit extra_card_bins")
	}
	if _, err := config.Parse([]byte("extra_card_bins:\n  - \"7\"\n")); err == nil {
		t.Errorf("expected error for 1-digit extra_card_bins")
	}

	// 2. --sample-mode spread on multi-row-group Parquet catches leak in LAST row group (missed by head).
	pqPath := filepath.Join(tmp, "multi_rg.parquet")
	f, err := os.Create(pqPath)
	if err != nil {
		t.Fatal(err)
	}
	// Force 5 separate row groups of 100 rows each (500 total rows); leak ONLY in row group 4 (rows 401..500).
	w := parquet.NewGenericWriter[spreadParquetRow](f, parquet.MaxRowsPerRowGroup(100))
	for rg := 0; rg < 5; rg++ {
		batch := make([]spreadParquetRow, 100)
		for i := 0; i < 100; i++ {
			email := "clean-row"
			if rg == 4 {
				email = fmt.Sprintf("late%d@bank.eg", i)
			}
			batch[i] = spreadParquetRow{ID: int64(rg*100 + i + 1), Email: email}
		}
		if _, err := w.Write(batch); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	// head mode (first 50 rows) misses RG 4 -> exit 0
	out.Reset()
	errBuf.Reset()
	if code := runScan([]string{"--sample", "50", "--sample-mode", "head", pqPath}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("expected head sample to miss RG 4 leak, got code=%d", code)
	}

	// spread mode (50 rows across 5 RGs = 10 rows per RG) catches RG 4 leaks with true global Row >= 401!
	out.Reset()
	errBuf.Reset()
	if code := runScan([]string{"--sample", "50", "--sample-mode", "spread", "--json", pqPath}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("expected spread sample to catch RG 4 leak, got code=%d err=%s", code, errBuf.String())
	}
	var spreadRep struct {
		RowsScanned  int `json:"rows_scanned"`
		TotalMatches int `json:"total_matches"`
		Matches      []struct {
			Row int `json:"row"`
		} `json:"matches"`
	}
	if err := json.Unmarshal(out.Bytes(), &spreadRep); err != nil {
		t.Fatal(err)
	}
	if spreadRep.RowsScanned != 50 || spreadRep.TotalMatches != 10 || spreadRep.Matches[0].Row < 401 {
		t.Errorf("unexpected spread parquet report: rows=%d matches=%d firstRow=%d",
			spreadRep.RowsScanned, spreadRep.TotalMatches, spreadRep.Matches[0].Row)
	}

	// 3. --sample-mode spread on CSV uses deterministic reservoir sampling and catches late-file leaks.
	csvPath := filepath.Join(tmp, "late_leak.csv")
	var csvBuf strings.Builder
	csvBuf.WriteString("id,email\n")
	for i := 1; i <= 500; i++ {
		if i <= 300 {
			csvBuf.WriteString(fmt.Sprintf("%d,clean\n", i))
		} else {
			csvBuf.WriteString(fmt.Sprintf("%d,user%d@bank.eg\n", i, i))
		}
	}
	if err := os.WriteFile(csvPath, []byte(csvBuf.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := runScan([]string{"--sample", "50", "--sample-mode", "spread", "--json", csvPath}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("expected CSV reservoir spread sample to catch late leaks, got code=%d", code)
	}
	// Invalid --sample-mode rejected with exit 2.
	if code := runScan([]string{"--sample", "10", "--sample-mode", "bogus", csvPath}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on invalid --sample-mode, got %d", code)
	}

	// 4. CLI E2E `piism mask --mode fpe` preserves CHAR(14) NIDs & joins across CSV files.
	t.Setenv("PIISM_KEY", "v010-cli-fpe-secret")
	fpeIn := filepath.Join(tmp, "fpe_in.csv")
	fpeOut := filepath.Join(tmp, "fpe_out.csv")
	if err := os.WriteFile(fpeIn, []byte("id,nid,email\n1,30105150101234,ahmed@nbk.com\n2,٣٠١٠٥١٥٠١٠١٢٣٤,AHMED@NBK.COM\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := runMask([]string{"--mode", "fpe", "-o", fpeOut, fpeIn}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("piism mask --mode fpe failed: code=%d err=%s", code, errBuf.String())
	}
	rawMasked, err := os.ReadFile(fpeOut)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawMasked)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 CSV lines, got %d: %q", len(lines), string(rawMasked))
	}
	row1 := strings.Split(strings.TrimSpace(lines[1]), ",")
	row2 := strings.Split(strings.TrimSpace(lines[2]), ",")
	if len(row1[1]) != 14 || row1[1] != row2[1] || row1[1] == "30105150101234" {
		t.Errorf("FPE CLI NID failed CHAR(14) or Arabic JOIN check: row1=%q row2=%q", row1[1], row2[1])
	}
	if row1[2] != row2[2] || !strings.HasSuffix(row1[2], "@anon.invalid") {
		t.Errorf("FPE CLI email fallback JOIN check failed: row1=%q row2=%q", row1[2], row2[2])
	}
}
