package source

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Ahmed-Gomaa1/piism/internal/detector"
	"github.com/Ahmed-Gomaa1/piism/internal/reader"
	_ "github.com/lib/pq"
	"github.com/parquet-go/parquet-go"
)

// TestIntegrationRealPostgres runs against a live PostgreSQL instance when PIISM_TEST_POSTGRES_URI
// is set (executed automatically in GitHub Actions CI via a postgres:16-alpine service container).
func TestIntegrationRealPostgres(t *testing.T) {
	uri := strings.TrimSpace(os.Getenv("PIISM_TEST_POSTGRES_URI"))
	if uri == "" {
		t.Skip("set PIISM_TEST_POSTGRES_URI to run live PostgreSQL integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Seed synthetic banking data using a writable admin connection.
	db, err := sql.Open("postgres", uri)
	if err != nil {
		t.Fatalf("sql.Open failed: %v", err)
	}
	defer db.Close()

	_, err = db.ExecContext(ctx, `
		DROP TABLE IF EXISTS public.piism_ci_customers;
		CREATE TABLE public.piism_ci_customers (
			id INT PRIMARY KEY,
			email TEXT,
			kyc_note TEXT
		);
		INSERT INTO public.piism_ci_customers (id, email, kyc_note) VALUES
			(1, 'Ahmed.Gomaa@NBK.com', 'الرقم القومي ٣٠١٠٥١٥٠١٠١٢٣٤ وموبايل ٠١٠١٢٣٤٥٦٧٨'),
			(2, 'sara@fintech.de', 'IBAN EG380019000500000000263180002 Card 5078-0300-0000-0003');
	`)
	if err != nil {
		t.Fatalf("seeding postgres table failed: %v", err)
	}

	// Verify SamplePostgres discovers and samples rows in read-only mode.
	samples, err := SamplePostgres(ctx, uri, nil, 10)
	if err != nil {
		t.Fatalf("SamplePostgres auto-discovery failed: %v", err)
	}
	foundTable := false
	eng := detector.DefaultEngine()
	ruleHits := map[string]int{}
	for _, s := range samples {
		if s.TableLabel != "postgres:public.piism_ci_customers" {
			continue
		}
		foundTable = true
		if len(s.Records) != 2 {
			t.Fatalf("expected 2 sampled rows, got %d", len(s.Records))
		}
		for _, rec := range s.Records {
			for _, f := range rec.Fields {
				for _, hit := range eng.Scan(f.Value) {
					ruleHits[hit.RuleID]++
				}
			}
		}
	}
	if !foundTable {
		t.Fatalf("expected auto-discovered table postgres:public.piism_ci_customers in %+v", samples)
	}
	for _, want := range []string{"PII001", "PII002", "PII003", "PII004", "PII005"} {
		if ruleHits[want] == 0 {
			t.Errorf("expected rule %s hit from real PostgreSQL table, got hits=%+v", want, ruleHits)
		}
	}
	t.Logf("Live PostgreSQL 16 integration PASS: rule hits=%+v", ruleHits)
}

// TestIntegrationRealMinIOS3Parquet runs against a live S3-compatible MinIO server when
// PIISM_TEST_S3_URI is set (executed automatically in GitHub Actions CI via minio/minio).
func TestIntegrationRealMinIOS3Parquet(t *testing.T) {
	s3URI := strings.TrimSpace(os.Getenv("PIISM_TEST_S3_URI"))
	if s3URI == "" {
		t.Skip("set PIISM_TEST_S3_URI (and AWS_ENDPOINT_URL/AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY) to run live MinIO S3 test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Build a multi-row-group Parquet file (~300KB+) to verify real S3 SigV4 HTTP Range partial reads!
	type row struct {
		ID   int64  `parquet:"id"`
		Note string `parquet:"note"`
	}
	var pqBuf bytes.Buffer
	w := parquet.NewGenericWriter[row](&pqBuf, parquet.MaxRowsPerRowGroup(500))
	batch := make([]row, 500)
	for rg := 0; rg < 16; rg++ {
		for i := range batch {
			id := int64(rg*500 + i)
			batch[i] = row{
				ID:   id,
				Note: fmt.Sprintf("TX-%06d %012x ahmed.%d@nbk.com الرقم ٣٠١٠٥١٥٠١٠١٢٣٤", id, id*2654435761, id),
			}
		}
		if _, err := w.Write(batch); err != nil {
			t.Fatalf("write parquet batch failed: %v", err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close parquet failed: %v", err)
	}
	payload := pqBuf.Bytes()

	// Upload bucket + object to MinIO via pure-Go AWS SigV4 PUT (no external CLI needed).
	endpoint := strings.TrimRight(os.Getenv("AWS_ENDPOINT_URL"), "/")
	accessKey := os.Getenv("AWS_ACCESS_KEY_ID")
	secretKey := os.Getenv("AWS_SECRET_ACCESS_KEY")
	region := os.Getenv("AWS_REGION")
	if region == "" {
		region = "us-east-1"
	}
	trimmed := strings.TrimPrefix(s3URI, "s3://")
	slash := strings.Index(trimmed, "/")
	if slash <= 0 {
		t.Fatalf("invalid PIISM_TEST_S3_URI: %q", s3URI)
	}
	bucket := trimmed[:slash]
	key := trimmed[slash+1:]

	client := &http.Client{Timeout: 20 * time.Second}
	// Ensure bucket exists (idempotent: 200 OK or 409 BucketAlreadyOwnedByYou).
	mkBucketReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, fmt.Sprintf("%s/%s", endpoint, bucket), nil)
	SignAWSSigV4(mkBucketReq, accessKey, secretKey, "", region, "s3", time.Now().UTC())
	resp, err := client.Do(mkBucketReq)
	if err != nil {
		t.Fatalf("MinIO create bucket failed: %v", err)
	}
	_ = resp.Body.Close()

	// PUT Parquet object.
	sum := sha256.Sum256(payload)
	putReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, fmt.Sprintf("%s/%s/%s", endpoint, bucket, escapeS3Path(key)), bytes.NewReader(payload))
	putReq.ContentLength = int64(len(payload))
	SignAWSSigV4WithPayloadHash(putReq, hex.EncodeToString(sum[:]), accessKey, secretKey, "", region, "s3", time.Now().UTC())
	putResp, err := client.Do(putReq)
	if err != nil {
		t.Fatalf("MinIO PUT object failed: %v", err)
	}
	_ = putResp.Body.Close()
	if putResp.StatusCode < 200 || putResp.StatusCode >= 300 {
		t.Fatalf("MinIO PUT returned HTTP %d", putResp.StatusCode)
	}

	// Now test OpenRemoteReaderAt + Parquet sampling against live MinIO!
	ra, size, _, err := OpenRemoteReaderAt(ctx, s3URI)
	if err != nil {
		t.Fatalf("OpenRemoteReaderAt against MinIO failed: %v", err)
	}
	ps, err := reader.OpenParquetReaderAt(ra, size)
	if err != nil {
		t.Fatalf("OpenParquetReaderAt against MinIO failed: %v", err)
	}
	defer ps.Close()

	eng := detector.DefaultEngine()
	emailHits, nidHits := 0, 0
	for i := 0; i < 5; i++ {
		rec, err := ps.Next()
		if err != nil {
			t.Fatalf("Next row %d failed: %v", i, err)
		}
		for _, f := range rec.Fields {
			for _, hit := range eng.Scan(f.Value) {
				if hit.RuleID == "PII003" {
					emailHits++
				}
				if hit.RuleID == "PII004" {
					nidHits++
				}
			}
		}
	}
	if emailHits != 5 || nidHits != 5 {
		t.Errorf("expected 5 email + 5 Arabic-Indic NID hits from live MinIO Parquet, got email=%d nid=%d", emailHits, nidHits)
	}
	if ra.RangeRequests() == 0 || ra.BytesFetched() >= size/2 {
		t.Errorf("expected partial HTTP 206 fetch from MinIO, fetched %d/%d bytes in %d range requests",
			ra.BytesFetched(), size, ra.RangeRequests())
	}
	t.Logf("Live MinIO S3 Parquet Range integration PASS: fetched %d/%d bytes (%.1f%%) in %d HTTP 206 requests",
		ra.BytesFetched(), size, float64(ra.BytesFetched())/float64(size)*100, ra.RangeRequests())
}
