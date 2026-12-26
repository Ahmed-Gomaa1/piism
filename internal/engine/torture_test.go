package engine

import (
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ahmed-Gomaa1/piism/internal/config"
	"github.com/Ahmed-Gomaa1/piism/internal/detector"
	"github.com/parquet-go/parquet-go"
)

type tortureRow struct {
	ID    int64  `parquet:"id"`
	Email string `parquet:"email"`
	Note  string `parquet:"note"`
}

func TestHeavyTorture50FilesMixedFormatsAndDeterminism(t *testing.T) {
	dir := t.TempDir()

	// 1. 20 CSV files
	for i := 0; i < 20; i++ {
		p := filepath.Join(dir, fmt.Sprintf("c_%02d.csv", i))
		_ = os.WriteFile(p, []byte(fmt.Sprintf("\uFEFFid,email,note\n%d,u%d@bank.de,\"أهلا 🚀 IBAN DE89 3704 0044 0532 0130 00\"\n", i, i)), 0o644)
	}
	// 2. 10 JSONL files (including malformed line mixed with valid nested JSON)
	for i := 0; i < 10; i++ {
		p := filepath.Join(dir, fmt.Sprintf("j_%02d.jsonl", i))
		content := fmt.Sprintf("{\"a\":{\"b\":\"uk=AB 12 34 56 C\"}}\n{NOT_VALID_JSON card 4532-0151-1283-0366}\n")
		_ = os.WriteFile(p, []byte(content), 0o644)
	}
	// 3. 10 GZIP-compressed log files (.log.gz)
	for i := 0; i < 10; i++ {
		p := filepath.Join(dir, fmt.Sprintf("l_%02d.log.gz", i))
		f, _ := os.Create(p)
		gw := gzip.NewWriter(f)
		_, _ = gw.Write([]byte("ERROR db=postgres://admin:RealPass99@db.prod.de:5432/aml\n"))
		_ = gw.Close()
		_ = f.Close()
	}
	// 4. 5 Parquet files (10 rows each)
	for i := 0; i < 5; i++ {
		p := filepath.Join(dir, fmt.Sprintf("p_%02d.parquet", i))
		f, _ := os.Create(p)
		w := parquet.NewGenericWriter[tortureRow](f)
		rows := make([]tortureRow, 10)
		for r := 0; r < 10; r++ {
			rows[r] = tortureRow{ID: int64(r), Email: "u_abc123@anon.invalid", Note: "clean"}
		}
		rows[0].Email = fmt.Sprintf("pq%d@nbk.com", i)
		_, _ = w.Write(rows)
		_ = w.Close()
		_ = f.Close()
	}
	// 5. 5 Edge-case empty / header-only files (must NEVER crash!)
	_ = os.WriteFile(filepath.Join(dir, "empty.csv"), []byte(""), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "header_only.csv"), []byte("id,email\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "empty.jsonl"), []byte("   \n\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "empty.log"), []byte(""), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "clean_private_ip.log"), []byte("127.0.0.1 192.168.1.1 10.0.0.1 CUSTOMER TRANSFER\n"), 0o644)

	files, err := CollectFiles([]string{dir})
	if err != nil {
		t.Fatalf("CollectFiles failed: %v", err)
	}
	if len(files) != 50 {
		t.Fatalf("expected 50 files, got %d", len(files))
	}

	eng := detector.DefaultEngine()
	// Run 3 times with 8 concurrent workers and verify 100% identical deterministic output!
	var baseline Report
	for run := 0; run < 3; run++ {
		rep, err := ScanFiles(files, eng, Options{Format: "auto", Workers: 8})
		if err != nil {
			t.Fatalf("run %d ScanFiles failed: %v", run, err)
		}
		// Expected matches: 20*2 (CSV) + 10*2 (JSONL) + 10*1 (log.gz) + 5*1 (parquet) = 75 matches!
		if rep.TotalMatches != 75 {
			t.Fatalf("run %d: expected 75 matches, got %d", run, rep.TotalMatches)
		}
		if run == 0 {
			baseline = rep
		} else {
			for i := range rep.Matches {
				if rep.Matches[i] != baseline.Matches[i] {
					t.Fatalf("non-deterministic match at index %d on run %d: %+v vs %+v", i, run, rep.Matches[i], baseline.Matches[i])
				}
			}
		}
	}
}

func TestSampleLimitOnParquetAndRemoteS3(t *testing.T) {
	dir := t.TempDir()
	pqPath := filepath.Join(dir, "big.parquet")
	f, _ := os.Create(pqPath)
	w := parquet.NewGenericWriter[tortureRow](f)
	rows := make([]tortureRow, 500)
	for i := 0; i < 500; i++ {
		rows[i] = tortureRow{ID: int64(i), Email: fmt.Sprintf("user%d@bank.de", i), Note: "ok"}
	}
	_, _ = w.Write(rows)
	_ = w.Close()
	_ = f.Close()

	pqBytes, _ := os.ReadFile(pqPath)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(pqBytes)
	}))
	defer srv.Close()

	t.Setenv("AWS_ENDPOINT_URL", srv.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIA_TEST")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "SECRET_TEST")

	eng := detector.DefaultEngine()
	// Sample ONLY 5 rows out of 500 from remote S3 Parquet!
	rep, err := ScanTargets(context.Background(), []string{"s3://lakehouse/staging/big.parquet"}, eng, Options{
		Format:      "auto",
		SampleLimit: 5,
	})
	if err != nil {
		t.Fatalf("ScanTargets S3 parquet failed: %v", err)
	}
	if rep.RowsScanned != 5 || rep.TotalMatches != 5 {
		t.Errorf("expected exactly 5 sampled rows & 5 matches, got rows=%d matches=%d", rep.RowsScanned, rep.TotalMatches)
	}
}

func TestCorruptGzipAndPolicyFailOnCategory(t *testing.T) {
	dir := t.TempDir()
	badGz := filepath.Join(dir, "broken.csv.gz")
	_ = os.WriteFile(badGz, []byte("not-gzip-bytes"), 0o644)

	eng := detector.DefaultEngine()
	if _, err := ScanFiles([]string{badGz}, eng, Options{Format: "auto"}); err == nil {
		t.Errorf("expected clean error on corrupt .gz file")
	}

	// Test fail_on_categories: [SECRET] -> email (PII) reported but FailingMatches == 0!
	cfg, _ := config.Parse([]byte("fail_on_categories:\n  - SECRET\n"))
	csvPath := filepath.Join(dir, "only_pii.csv")
	_ = os.WriteFile(csvPath, []byte("id,email\n1,alice@bank.de\n"), 0o644)
	rep, err := ScanFiles([]string{csvPath}, eng, Options{Format: "auto", Policy: cfg})
	if err != nil {
		t.Fatalf("ScanFiles failed: %v", err)
	}
	if rep.TotalMatches != 1 || rep.FailingMatches != 0 {
		t.Errorf("expected 1 warning match and 0 failing matches, got total=%d failing=%d", rep.TotalMatches, rep.FailingMatches)
	}
	if strings.Contains(rep.Matches[0].Preview, "alice@bank.de") {
		t.Errorf("raw email leaked into SafePreview!")
	}
}
