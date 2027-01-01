package source

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Ahmed-Gomaa1/piism/internal/detector"
	"github.com/Ahmed-Gomaa1/piism/internal/reader"
	_ "github.com/lib/pq"
	"github.com/parquet-go/parquet-go"
)

func buildMultiRowGroupIntegrationParquet(t *testing.T) []byte {
	t.Helper()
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
	return pqBuf.Bytes()
}

func assertRemoteParquetRangeSample(t *testing.T, ctx context.Context, uri string) {
	t.Helper()
	ra, size, _, err := OpenRemoteReaderAt(ctx, uri)
	if err != nil {
		t.Fatalf("OpenRemoteReaderAt(%s) failed: %v", uri, err)
	}
	ps, err := reader.OpenParquetReaderAt(ra, size)
	if err != nil {
		t.Fatalf("OpenParquetReaderAt(%s) failed: %v", uri, err)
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
		t.Errorf("%s: expected 5 email + 5 Arabic-Indic NID hits, got email=%d nid=%d", uri, emailHits, nidHits)
	}
	if ra.RangeRequests() == 0 || ra.BytesFetched() >= size/2 {
		t.Errorf("%s: expected partial HTTP 206 Range fetch (<50%% of %d bytes), fetched %d bytes across %d range requests",
			uri, size, ra.BytesFetched(), ra.RangeRequests())
	}
	t.Logf("Live %s Parquet Range PASS: fetched %d/%d bytes (%.1f%%) in %d HTTP 206 requests",
		uri, ra.BytesFetched(), size, float64(ra.BytesFetched())/float64(size)*100, ra.RangeRequests())
}

// TestIntegrationRealPostgres runs against a live PostgreSQL instance when PIISM_TEST_POSTGRES_URI
// is set (executed automatically in GitHub Actions CI via postgres:16-alpine).
func TestIntegrationRealPostgres(t *testing.T) {
	uri := strings.TrimSpace(os.Getenv("PIISM_TEST_POSTGRES_URI"))
	if uri == "" {
		t.Skip("set PIISM_TEST_POSTGRES_URI to run live PostgreSQL integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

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

	// Also verify v0.11.0 full scan (limit=0), spread mode fallback, and StreamDatabaseExport on live Postgres 16!
	var exportCols []string
	exportRows := 0
	chosen, err := StreamDatabaseExport(ctx, uri, "public.piism_ci_customers", 0, "spread", func(cols []string) error {
		exportCols = cols
		return nil
	}, func(rec reader.Record) error {
		exportRows++
		return nil
	})
	if err != nil || chosen != "public.piism_ci_customers" || len(exportCols) != 3 || exportRows != 2 {
		t.Fatalf("StreamDatabaseExport live Postgres failed: chosen=%q cols=%v rows=%d err=%v", chosen, exportCols, exportRows, err)
	}
	t.Logf("Live PostgreSQL 16 integration PASS: rule hits=%+v, exported=%d rows (%v)", ruleHits, exportRows, exportCols)
}

// TestIntegrationRealSQLServer runs against a live SQL Server 2022 instance when
// PIISM_TEST_MSSQL_URI is set (executed automatically in GitHub Actions CI).
func TestIntegrationRealSQLServer(t *testing.T) {
	uri := strings.TrimSpace(os.Getenv("PIISM_TEST_MSSQL_URI"))
	if uri == "" {
		t.Skip("set PIISM_TEST_MSSQL_URI to run live SQL Server integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	db, err := sql.Open("sqlserver", uri)
	if err != nil {
		t.Fatalf("sql.Open(sqlserver) failed: %v", err)
	}
	defer db.Close()

	_, err = db.ExecContext(ctx, `
		IF OBJECT_ID('dbo.piism_ci_customers', 'U') IS NOT NULL DROP TABLE dbo.piism_ci_customers;
		CREATE TABLE dbo.piism_ci_customers (
			id INT PRIMARY KEY,
			guid UNIQUEIDENTIFIER NOT NULL,
			email NVARCHAR(200),
			kyc_note NVARCHAR(500)
		);
		INSERT INTO dbo.piism_ci_customers (id, guid, email, kyc_note) VALUES
			(1, '00112233-4455-6677-8899-AABBCCDDEEFF', N'Ahmed.Gomaa@NBK.com', N'الرقم القومي ٣٠١٠٥١٥٠١٠١٢٣٤ وموبايل ٠١٠١٢٣٤٥٦٧٨'),
			(2, '11223344-5566-7788-99AA-BBCCDDEEFF00', N'sara@fintech.de', N'IBAN EG380019000500000000263180002 Card 5078-0300-0000-0003');
	`)
	if err != nil {
		t.Fatalf("seeding sqlserver table failed: %v", err)
	}

	eng := detector.DefaultEngine()
	ruleHits := map[string]int{}
	sawGUID := false
	rowsSeen := 0
	err = StreamDatabase(ctx, uri, []string{"dbo.piism_ci_customers"}, 0, "head", func(tableLabel string, rec reader.Record) error {
		rowsSeen++
		for _, f := range rec.Fields {
			if strings.EqualFold(f.Column, "guid") && strings.EqualFold(f.Value, "00112233-4455-6677-8899-aabbccddeeff") {
				sawGUID = true
			}
			for _, hit := range eng.Scan(f.Value) {
				ruleHits[hit.RuleID]++
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("StreamDatabase(sqlserver) failed: %v", err)
	}
	if rowsSeen != 2 || !sawGUID {
		t.Fatalf("expected 2 rows and formatted UNIQUEIDENTIFIER, got rows=%d sawGUID=%v", rowsSeen, sawGUID)
	}
	for _, want := range []string{"PII001", "PII002", "PII003", "PII004", "PII005"} {
		if ruleHits[want] == 0 {
			t.Errorf("expected rule %s hit from live SQL Server table, got %+v", want, ruleHits)
		}
	}

	var exportCols []string
	exportRows := 0
	chosen, err := StreamDatabaseExport(ctx, uri, "dbo.piism_ci_customers", 10, "spread", func(cols []string) error {
		exportCols = cols
		return nil
	}, func(rec reader.Record) error {
		exportRows++
		return nil
	})
	if err != nil || chosen != "dbo.piism_ci_customers" || len(exportCols) != 4 || exportRows != 2 {
		t.Fatalf("StreamDatabaseExport(sqlserver) failed: chosen=%q cols=%v rows=%d err=%v", chosen, exportCols, exportRows, err)
	}
	t.Logf("Live SQL Server 2022 integration PASS: rule hits=%+v, exported=%d rows (%v)", ruleHits, exportRows, exportCols)
}

// TestIntegrationRealOracle runs against a live Oracle 23ai Free instance when
// PIISM_TEST_ORACLE_URI is set (executed automatically in GitHub Actions CI).
func TestIntegrationRealOracle(t *testing.T) {
	uri := strings.TrimSpace(os.Getenv("PIISM_TEST_ORACLE_URI"))
	if uri == "" {
		t.Skip("set PIISM_TEST_ORACLE_URI to run live Oracle integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	db, err := sql.Open("oracle", uri)
	if err != nil {
		t.Fatalf("sql.Open(oracle) failed: %v", err)
	}
	defer db.Close()

	_, _ = db.ExecContext(ctx, `DROP TABLE PIISM_CI_CUSTOMERS`)
	if _, err := db.ExecContext(ctx, `
		CREATE TABLE PIISM_CI_CUSTOMERS (
			ID NUMBER PRIMARY KEY,
			EMAIL VARCHAR2(200),
			KYC_NOTE NVARCHAR2(500)
		)`); err != nil {
		t.Fatalf("creating oracle table failed: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO PIISM_CI_CUSTOMERS (ID, EMAIL, KYC_NOTE) VALUES (1, 'Ahmed.Gomaa@NBK.com', N'الرقم القومي ٣٠١٠٥١٥٠١٠١٢٣٤ وموبايل ٠١٠١٢٣٤٥٦٧٨')`); err != nil {
		t.Fatalf("insert oracle row 1 failed: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO PIISM_CI_CUSTOMERS (ID, EMAIL, KYC_NOTE) VALUES (2, 'sara@fintech.de', N'IBAN EG380019000500000000263180002 Card 5078-0300-0000-0003')`); err != nil {
		t.Fatalf("insert oracle row 2 failed: %v", err)
	}
	// Oracle's SET TRANSACTION READ ONLY checks OBJ$.MTIME (1-second resolution).
	// Wait >1s after CREATE TABLE DDL so the read-only snapshot SCN does not race
	// with the table's creation timestamp and raise ORA-01466.
	time.Sleep(2 * time.Second)

	eng := detector.DefaultEngine()
	ruleHits := map[string]int{}
	rowsSeen := 0
	err = StreamDatabase(ctx, uri, nil, 0, "head", func(tableLabel string, rec reader.Record) error {
		if !strings.HasSuffix(strings.ToUpper(tableLabel), "PIISM_CI_CUSTOMERS") {
			return nil
		}
		rowsSeen++
		for _, f := range rec.Fields {
			for _, hit := range eng.Scan(f.Value) {
				ruleHits[hit.RuleID]++
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("StreamDatabase(oracle) failed: %v", err)
	}
	if rowsSeen != 2 {
		t.Fatalf("expected 2 oracle rows, got %d", rowsSeen)
	}
	for _, want := range []string{"PII001", "PII002", "PII003", "PII004", "PII005"} {
		if ruleHits[want] == 0 {
			t.Errorf("expected rule %s hit from live Oracle table, got %+v", want, ruleHits)
		}
	}

	var exportCols []string
	exportRows := 0
	chosen, err := StreamDatabaseExport(ctx, uri, "PIISM_CI_CUSTOMERS", 0, "head", func(cols []string) error {
		exportCols = cols
		return nil
	}, func(rec reader.Record) error {
		exportRows++
		return nil
	})
	if err != nil || chosen != "PIISM_CI_CUSTOMERS" || len(exportCols) != 3 || exportRows != 2 {
		t.Fatalf("StreamDatabaseExport(oracle head) failed: chosen=%q cols=%v rows=%d err=%v", chosen, exportCols, exportRows, err)
	}
	spreadRows := 0
	_, err = StreamDatabaseExport(ctx, uri, "PIISM_CI_CUSTOMERS", 10, "spread", nil, func(rec reader.Record) error {
		spreadRows++
		return nil
	})
	if err != nil || spreadRows < 1 || spreadRows > 2 {
		t.Fatalf("StreamDatabaseExport(oracle spread) failed: rows=%d err=%v", spreadRows, err)
	}
	t.Logf("Live Oracle 23ai Free integration PASS: rule hits=%+v, exported=%d rows (spread=%d, cols=%v)", ruleHits, exportRows, spreadRows, exportCols)
}

// TestIntegrationRealS3Parquet runs against a live S3-compatible server (e.g., RustFS)
// when PIISM_TEST_S3_URI is set.
func TestIntegrationRealS3Parquet(t *testing.T) {
	s3URI := strings.TrimSpace(os.Getenv("PIISM_TEST_S3_URI"))
	if s3URI == "" {
		t.Skip("set PIISM_TEST_S3_URI (and AWS_ENDPOINT_URL/AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY) to run live S3 test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	payload := buildMultiRowGroupIntegrationParquet(t)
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
	bucket, key := trimmed[:slash], trimmed[slash+1:]

	client := &http.Client{Timeout: 20 * time.Second}
	mkBucketReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, fmt.Sprintf("%s/%s", endpoint, bucket), nil)
	SignAWSSigV4(mkBucketReq, accessKey, secretKey, "", region, "s3", time.Now().UTC())
	resp, err := client.Do(mkBucketReq)
	if err != nil {
		t.Fatalf("S3 create bucket failed: %v", err)
	}
	_ = resp.Body.Close()

	sum := sha256.Sum256(payload)
	putReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, fmt.Sprintf("%s/%s/%s", endpoint, bucket, escapeS3Path(key)), bytes.NewReader(payload))
	putReq.ContentLength = int64(len(payload))
	SignAWSSigV4WithPayloadHash(putReq, hex.EncodeToString(sum[:]), accessKey, secretKey, "", region, "s3", time.Now().UTC())
	putResp, err := client.Do(putReq)
	if err != nil {
		t.Fatalf("S3 PUT object failed: %v", err)
	}
	_ = putResp.Body.Close()
	if putResp.StatusCode < 200 || putResp.StatusCode >= 300 {
		t.Fatalf("S3 PUT returned HTTP %d", putResp.StatusCode)
	}

	assertRemoteParquetRangeSample(t, ctx, s3URI)
}

// TestIntegrationRealGCSParquet runs against fake-gcs-server when PIISM_TEST_GCS_URI is set.
func TestIntegrationRealGCSParquet(t *testing.T) {
	gcsURI := strings.TrimSpace(os.Getenv("PIISM_TEST_GCS_URI"))
	if gcsURI == "" {
		t.Skip("set PIISM_TEST_GCS_URI and GCS_ENDPOINT_URL to run live GCS emulator test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	payload := buildMultiRowGroupIntegrationParquet(t)
	base := strings.TrimRight(os.Getenv("GCS_ENDPOINT_URL"), "/")
	trimmed := strings.TrimPrefix(gcsURI, "gs://")
	slash := strings.Index(trimmed, "/")
	if slash <= 0 {
		t.Fatalf("invalid PIISM_TEST_GCS_URI: %q", gcsURI)
	}
	bucket, obj := trimmed[:slash], trimmed[slash+1:]

	client := &http.Client{Timeout: 20 * time.Second}
	// Create bucket in fake-gcs-server (idempotent: 200 or 409).
	bReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, base+"/storage/v1/b", strings.NewReader(fmt.Sprintf(`{"name":%q}`, bucket)))
	bReq.Header.Set("Content-Type", "application/json")
	bResp, err := client.Do(bReq)
	if err != nil {
		t.Fatalf("fake-gcs-server create bucket failed: %v", err)
	}
	_ = bResp.Body.Close()

	// Upload Parquet object via GCS JSON media upload API.
	upURL := fmt.Sprintf("%s/upload/storage/v1/b/%s/o?uploadType=media&name=%s", base, url.PathEscape(bucket), url.QueryEscape(obj))
	uReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, upURL, bytes.NewReader(payload))
	uReq.Header.Set("Content-Type", "application/octet-stream")
	uResp, err := client.Do(uReq)
	if err != nil {
		t.Fatalf("fake-gcs-server upload failed: %v", err)
	}
	_ = uResp.Body.Close()
	if uResp.StatusCode < 200 || uResp.StatusCode >= 300 {
		t.Fatalf("fake-gcs-server upload returned HTTP %d", uResp.StatusCode)
	}

	assertRemoteParquetRangeSample(t, ctx, gcsURI)
}

// TestIntegrationRealAzuriteParquet runs against Microsoft Azurite when PIISM_TEST_AZURE_URI is set.
func TestIntegrationRealAzuriteParquet(t *testing.T) {
	azURI := strings.TrimSpace(os.Getenv("PIISM_TEST_AZURE_URI"))
	if azURI == "" {
		t.Skip("set PIISM_TEST_AZURE_URI and AZURE_BLOB_ENDPOINT_URL to run live Azurite Blob test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Azurite's well-known public emulator credentials for devstoreaccount1.
	const devAccount = "devstoreaccount1"
	const devKeyB64 = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="
	sas := buildAzuriteAccountSAS(t, devAccount, devKeyB64)
	t.Setenv("AZURE_STORAGE_SAS_TOKEN", sas)

	payload := buildMultiRowGroupIntegrationParquet(t)
	base := strings.TrimRight(os.Getenv("AZURE_BLOB_ENDPOINT_URL"), "/")
	trimmed := strings.TrimPrefix(azURI, "az://")
	parts := strings.SplitN(trimmed, "/", 3)
	if len(parts) != 3 {
		t.Fatalf("invalid PIISM_TEST_AZURE_URI: %q", azURI)
	}
	container, blob := parts[1], parts[2]

	client := &http.Client{Timeout: 20 * time.Second}
	// Create container (201 Created or 409 ContainerAlreadyExists).
	cReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, fmt.Sprintf("%s/%s?restype=container&%s", base, url.PathEscape(container), sas), nil)
	cResp, err := client.Do(cReq)
	if err != nil {
		t.Fatalf("Azurite create container failed: %v", err)
	}
	_ = cResp.Body.Close()

	// Upload BlockBlob Parquet file.
	pReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, fmt.Sprintf("%s/%s/%s?%s", base, url.PathEscape(container), escapeS3Path(blob), sas), bytes.NewReader(payload))
	pReq.Header.Set("x-ms-blob-type", "BlockBlob")
	pReq.ContentLength = int64(len(payload))
	pResp, err := client.Do(pReq)
	if err != nil {
		t.Fatalf("Azurite upload blob failed: %v", err)
	}
	_ = pResp.Body.Close()
	if pResp.StatusCode < 200 || pResp.StatusCode >= 300 {
		t.Fatalf("Azurite PUT blob returned HTTP %d", pResp.StatusCode)
	}

	assertRemoteParquetRangeSample(t, ctx, azURI)
}

func buildAzuriteAccountSAS(t *testing.T, account, keyB64 string) string {
	t.Helper()
	keyBytes, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil {
		t.Fatalf("decode dev key: %v", err)
	}
	sv := "2020-08-04"
	ss := "b"
	srt := "sco"
	sp := "rwdlac"
	st := time.Now().UTC().Add(-5 * time.Minute).Format("2006-01-02T15:04:05Z")
	se := time.Now().UTC().Add(1 * time.Hour).Format("2006-01-02T15:04:05Z")
	spr := "http,https"

	stringToSign := strings.Join([]string{
		account, sp, ss, srt, st, se, "", spr, sv, "",
	}, "\n")
	mac := hmac.New(sha256.New, keyBytes)
	mac.Write([]byte(stringToSign))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	q := url.Values{}
	q.Set("sv", sv)
	q.Set("ss", ss)
	q.Set("srt", srt)
	q.Set("sp", sp)
	q.Set("st", st)
	q.Set("se", se)
	q.Set("spr", spr)
	q.Set("sig", sig)
	return q.Encode()
}
