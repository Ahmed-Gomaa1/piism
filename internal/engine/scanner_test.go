package engine

import (
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ahmed-Gomaa1/piism/internal/detector"
)

func TestConcurrentWorkerPoolAndGzipStreaming(t *testing.T) {
	dir := t.TempDir()

	// Create 6 CSV files + 1 GZIP-compressed CSV file to exercise concurrent workers & .gz decompression.
	for i := 0; i < 6; i++ {
		p := filepath.Join(dir, fmt.Sprintf("batch_%d.csv", i))
		content := fmt.Sprintf("id,email,notes\n%d,user%d@bank.de,\"IBAN DE89 3704 0044 0532 0130 00\"\n", i, i)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatalf("write failed: %v", err)
		}
	}

	// Gzipped CSV file (.csv.gz)
	gzPath := filepath.Join(dir, "archive.csv.gz")
	f, err := os.Create(gzPath)
	if err != nil {
		t.Fatalf("create gz failed: %v", err)
	}
	gw := gzip.NewWriter(f)
	_, _ = gw.Write([]byte("id,email,notes\n99,gzuser@nbk.com,\"Card 4532-0151-1283-0366\"\n"))
	_ = gw.Close()
	_ = f.Close()

	files, err := CollectFiles([]string{dir})
	if err != nil {
		t.Fatalf("CollectFiles failed: %v", err)
	}
	if len(files) != 7 {
		t.Fatalf("expected 7 files, got %d", len(files))
	}

	eng := detector.DefaultEngine()
	report, err := ScanFiles(files, eng, Options{Format: "auto", Workers: 4})
	if err != nil {
		t.Fatalf("ScanFiles failed: %v", err)
	}

	if report.FilesScanned != 7 || report.RowsScanned != 7 {
		t.Errorf("unexpected scan counts: files=%d rows=%d", report.FilesScanned, report.RowsScanned)
	}
	// Each of the 7 files has 2 PII findings -> 14 total.
	if report.TotalMatches != 14 {
		t.Errorf("expected 14 total matches, got %d", report.TotalMatches)
	}
	// Verify deterministic sorting by File name.
	for i := 1; i < len(report.Matches); i++ {
		if report.Matches[i].File < report.Matches[i-1].File {
			t.Errorf("matches are not deterministically sorted by File")
		}
	}
}

// BenchmarkScan100KRows measures real streaming throughput and memory allocations on 100,000 rows.
func BenchmarkScan100KRows(b *testing.B) {
	var sb strings.Builder
	sb.WriteString("tx_id,email,amount,notes\n")
	for i := 0; i < 100_000; i++ {
		if i%50 == 0 {
			sb.WriteString("TX-1,ahmed.gomaa@nbk.com,150.00,\"IBAN EG380019000500000000263180002\"\n")
		} else {
			sb.WriteString("TX-2,u_9f8a2c1e@anon.invalid,42.50,\"Clean order ref 9999888877776661\"\n")
		}
	}
	payload := sb.String()
	eng := detector.DefaultEngine()

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		rep, err := ScanReader(strings.NewReader(payload), "bench.csv", eng, Options{Format: "csv"})
		if err != nil {
			b.Fatalf("scan failed: %v", err)
		}
		if rep.RowsScanned != 100_000 {
			b.Fatalf("expected 100000 rows, got %d", rep.RowsScanned)
		}
	}
}
