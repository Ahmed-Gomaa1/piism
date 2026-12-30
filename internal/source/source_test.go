package source

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Ahmed-Gomaa1/piism/internal/reader"
	"github.com/parquet-go/parquet-go"
)

func TestRemoteS3SigV4GCSAzureAndErrors(t *testing.T) {
	var seenS3Auth, seenS3Token, seenGCSAuth, seenAzureQuery string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/mybucket/exports/users.csv"):
			seenS3Auth = r.Header.Get("Authorization")
			seenS3Token = r.Header.Get("X-Amz-Security-Token")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("id,email\n1,s3user@bank.de\n"))
		case strings.HasPrefix(r.URL.Path, "/storage/v1/b/gcsbucket/o/"):
			seenGCSAuth = r.Header.Get("Authorization")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"email":"gcsuser@bank.eg"}` + "\n"))
		case strings.HasPrefix(r.URL.Path, "/mycontainer/data.log"):
			seenAzureQuery = r.URL.RawQuery
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ERROR key=sk_live_9fK2mQp8xL4vN7wR3zT6\n"))
		case strings.HasPrefix(r.URL.Path, "/forbidden"):
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx := context.Background()

	// 1. S3 with SigV4 signing + session token
	t.Setenv("AWS_ENDPOINT_URL", srv.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7TESTKEY")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYTESTSECRET")
	t.Setenv("AWS_SESSION_TOKEN", "session-tok-123")
	t.Setenv("AWS_REGION", "eu-central-1")

	rc, name, err := OpenRemote(ctx, "s3://mybucket/exports/users.csv")
	if err != nil {
		t.Fatalf("OpenRemote S3 failed: %v", err)
	}
	body, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !strings.Contains(string(body), "s3user@bank.de") || name != "exports/users.csv" {
		t.Errorf("unexpected S3 body=%q name=%q", string(body), name)
	}
	if !strings.HasPrefix(seenS3Auth, "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7TESTKEY/") || !strings.Contains(seenS3Auth, "/eu-central-1/s3/aws4_request") {
		t.Errorf("invalid AWS SigV4 Authorization header: %q", seenS3Auth)
	}
	if seenS3Token != "session-tok-123" {
		t.Errorf("expected X-Amz-Security-Token header, got %q", seenS3Token)
	}

	// 2. GCS with Bearer token
	t.Setenv("GCS_ENDPOINT_URL", srv.URL)
	t.Setenv("GOOGLE_OAUTH_ACCESS_TOKEN", "ya29.test-gcp-token")
	rc, _, err = OpenRemote(ctx, "gs://gcsbucket/folder/events.jsonl")
	if err != nil {
		t.Fatalf("OpenRemote GCS failed: %v", err)
	}
	body, _ = io.ReadAll(rc)
	_ = rc.Close()
	if !strings.Contains(string(body), "gcsuser@bank.eg") || seenGCSAuth != "Bearer ya29.test-gcp-token" {
		t.Errorf("GCS test failed: body=%q auth=%q", string(body), seenGCSAuth)
	}

	// 3. Azure Blob with SAS token
	t.Setenv("AZURE_BLOB_ENDPOINT_URL", srv.URL)
	t.Setenv("AZURE_STORAGE_SAS_TOKEN", "sv=2024-01-01&sig=test123")
	rc, _, err = OpenRemote(ctx, "az://myaccount/mycontainer/data.log")
	if err != nil {
		t.Fatalf("OpenRemote Azure failed: %v", err)
	}
	body, _ = io.ReadAll(rc)
	_ = rc.Close()
	if !strings.Contains(string(body), "sk_live_") || !strings.Contains(seenAzureQuery, "sig=test123") {
		t.Errorf("Azure test failed: body=%q query=%q", string(body), seenAzureQuery)
	}

	// 4. HTTP 403 error propagation
	if _, _, err := OpenRemote(ctx, srv.URL+"/forbidden"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("expected HTTP 403 error, got %v", err)
	}
}

func TestPostgresSecurityHelpers(t *testing.T) {
	// Attempting to pass default_transaction_read_only=off in URI must be stripped (PgBouncer-safe
	// read-only enforcement happens server-side via BeginTx(&sql.TxOptions{ReadOnly: true})).
	safe, err := enforceReadOnlyPostgresURI("postgres://user:pass@localhost:5432/prod?sslmode=disable&default_transaction_read_only=off")
	if err != nil {
		t.Fatalf("enforceReadOnly failed: %v", err)
	}
	if strings.Contains(safe, "default_transaction_read_only=off") {
		t.Errorf("expected read-only bypass param to be stripped, got %q", safe)
	}

	// SanitizeURI must redact embedded passwords and presigned/SAS query tokens.
	sanPG := SanitizeURI("postgres://ro_user:SuperSecretPass!@db.bank.eg:5432/core?sslmode=require")
	if strings.Contains(sanPG, "SuperSecretPass!") || strings.Contains(sanPG, "sslmode") {
		t.Errorf("SanitizeURI leaked credentials or query: %q", sanPG)
	}
	sanHTTP := SanitizeURI("https://bucket.s3.amazonaws.com/dt=2026-01-01/data.parquet?X-Amz-Signature=deadbeef&X-Amz-Credential=AKIA")
	if strings.Contains(sanHTTP, "deadbeef") || strings.Contains(sanHTTP, "AKIA") {
		t.Errorf("SanitizeURI leaked presigned query tokens: %q", sanHTTP)
	}

	// SQL injection attempt inside table name must be safely double-quoted
	quoted := QuotePGIdentifier(`public.users"; DROP TABLE users; --`)
	if quoted != `"public"."users""; DROP TABLE users; --"` {
		t.Errorf("unexpected quoted identifier: %q", quoted)
	}
}

func TestAWSSigV4EncodesHivePartitionEquals(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
	t.Setenv("AWS_REGION", "eu-west-1")
	t.Setenv("AWS_ENDPOINT_URL", "")

	req, key, err := buildRemoteRequest(context.Background(), http.MethodGet, "s3://lakehouse/events/dt=2026-01-01/part=0/data.parquet")
	if err != nil {
		t.Fatalf("buildRemoteRequest failed: %v", err)
	}
	if key != "events/dt=2026-01-01/part=0/data.parquet" {
		t.Fatalf("unexpected logical key: %q", key)
	}
	if !strings.Contains(req.URL.RawPath+req.URL.EscapedPath(), "dt%3D2026-01-01") {
		t.Errorf("expected '=' to be RFC 3986 encoded as %%3D in S3 URL, got %s", req.URL.String())
	}
	if got := awsURIEncode("/events/dt=2026-01-01/part=0/file+1.parquet", false); got != "/events/dt%3D2026-01-01/part%3D0/file%2B1.parquet" {
		t.Errorf("awsURIEncode mismatch: got %q", got)
	}
}

func TestPresignedParquetFallbackWhenHEADReturns403(t *testing.T) {
	payload := bytes.Repeat([]byte("PAR1testpayload"), 100)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			// Mimic S3/GCS presigned GET URL that rejects HEAD with 403 Forbidden.
			http.Error(w, "SignatureDoesNotMatch", http.StatusForbidden)
			return
		}
		if r.Header.Get("Range") == "bytes=0-0" {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-0/%d", len(payload)))
			w.Header().Set("ETag", `"etag-presigned"`)
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(payload[:1])
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	rr, size, _, err := OpenRemoteReaderAt(context.Background(), srv.URL+"/staging/users.parquet?X-Amz-Signature=secret123")
	if err != nil {
		t.Fatalf("expected presigned GET Range probe to succeed after HEAD 403, got: %v", err)
	}
	if size != int64(len(payload)) {
		t.Errorf("expected size=%d, got %d", len(payload), size)
	}
	if rr.fallback != nil {
		t.Errorf("expected streaming Range reader (not full fallback) when Range probe returns 206")
	}
}

// TestSamplePostgresWireProtocol spins up a minimal PostgreSQL v3 TCP wire server in-process
// to prove SamplePostgres() executes real SQL queries over lib/pq and parses returned rows!
func TestSamplePostgresWireProtocol(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleMockPGConn(conn)
		}
	}()

	uri := "postgres://ro_user@127.0.0.1:" + strings.Split(ln.Addr().String(), ":")[1] + "/bank?sslmode=disable"
	samples, err := SamplePostgres(context.Background(), uri, []string{"public.customers"}, 2)
	if err != nil {
		t.Fatalf("SamplePostgres against wire mock failed: %v", err)
	}
	if len(samples) != 1 || samples[0].TableLabel != "postgres:public.customers" {
		t.Fatalf("unexpected samples: %+v", samples)
	}
	if len(samples[0].Records) != 2 {
		t.Fatalf("expected 2 sampled rows, got %d", len(samples[0].Records))
	}
	if samples[0].Records[0].Fields[1].Column != "email" || samples[0].Records[0].Fields[1].Value != "pguser@nbk.com" {
		t.Errorf("unexpected row 0: %+v", samples[0].Records[0])
	}
}

// Minimal PostgreSQL v3 wire protocol responder supporting lib/pq Ping + simple SELECT query.
func handleMockPGConn(c net.Conn) {
	defer c.Close()
	// Read startup packet length + payload
	lenBuf := make([]byte, 4)
	if _, err := io.ReadFull(c, lenBuf); err != nil {
		return
	}
	msgLen := int(binary.BigEndian.Uint32(lenBuf))
	if msgLen < 4 || msgLen > 65536 {
		return
	}
	payload := make([]byte, msgLen-4)
	if _, err := io.ReadFull(c, payload); err != nil {
		return
	}

	// Send AuthenticationOk ('R', len=8, code=0) + ReadyForQuery ('Z', len=5, 'I')
	writePGMsg(c, 'R', []byte{0, 0, 0, 0})
	writePGMsg(c, 'Z', []byte{'I'})

	for {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}
		mType := hdr[0]
		mLen := int(binary.BigEndian.Uint32(hdr[1:5]))
		if mLen < 4 || mLen > 65536 {
			return
		}
		body := make([]byte, mLen-4)
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}

		switch mType {
		case 'X': // Terminate
			return
		case 'Q': // Simple Query
			q := strings.TrimRight(string(body), "\x00")
			upperQ := strings.ToUpper(strings.TrimSpace(q))
			switch {
			case strings.HasPrefix(upperQ, "BEGIN"):
				writePGMsg(c, 'C', []byte("BEGIN\x00"))
				writePGMsg(c, 'Z', []byte{'T'})
			case strings.HasPrefix(upperQ, "ROLLBACK"):
				writePGMsg(c, 'C', []byte("ROLLBACK\x00"))
				writePGMsg(c, 'Z', []byte{'I'})
			case strings.HasPrefix(upperQ, "COMMIT"):
				writePGMsg(c, 'C', []byte("COMMIT\x00"))
				writePGMsg(c, 'Z', []byte{'I'})
			case strings.Contains(upperQ, "SELECT * FROM"):
				sendMockCustomersResult(c)
				writePGMsg(c, 'Z', []byte{'T'})
			default:
				// Empty query / Ping
				writePGMsg(c, 'I', nil)
				writePGMsg(c, 'Z', []byte{'I'})
			}
		}
	}
}

func sendMockCustomersResult(c net.Conn) {
	// RowDescription ('T') for 2 text columns: id, email
	var rd []byte
	rd = binary.BigEndian.AppendUint16(rd, 2)
	for _, col := range []string{"id", "email"} {
		rd = append(rd, []byte(col)...)
		rd = append(rd, 0)                      // null-terminated name
		rd = binary.BigEndian.AppendUint32(rd, 0)  // table OID
		rd = binary.BigEndian.AppendUint16(rd, 0)  // attr num
		rd = binary.BigEndian.AppendUint32(rd, 25) // TEXT OID = 25
		rd = binary.BigEndian.AppendUint16(rd, 0xFFFF)
		rd = binary.BigEndian.AppendUint32(rd, 0xFFFFFFFF)
		rd = binary.BigEndian.AppendUint16(rd, 0) // text format
	}
	writePGMsg(c, 'T', rd)

	// 2 DataRows ('D')
	rows := [][]string{
		{"1", "pguser@nbk.com"},
		{"2", "IBAN EG380019000500000000263180002"},
	}
	for _, r := range rows {
		var dr []byte
		dr = binary.BigEndian.AppendUint16(dr, uint16(len(r)))
		for _, v := range r {
			dr = binary.BigEndian.AppendUint32(dr, uint32(len(v)))
			dr = append(dr, []byte(v)...)
		}
		writePGMsg(c, 'D', dr)
	}
	writePGMsg(c, 'C', append([]byte("SELECT 2"), 0))
}

func writePGMsg(c net.Conn, typ byte, payload []byte) {
	var buf []byte
	buf = append(buf, typ)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(payload)+4))
	buf = append(buf, payload...)
	_, _ = c.Write(buf)
}

// TestRemoteParquetHTTPRangeReaderPartialFetch proves that sampling a multi-row-group Parquet file
// over S3/HTTP uses HTTP 206 Partial Content Range reads and downloads only a fraction of the file.
func TestRemoteParquetHTTPRangeReaderPartialFetch(t *testing.T) {
	type pqRow struct {
		ID   int64  `parquet:"id"`
		Note string `parquet:"note"`
	}

	var pqBuf bytes.Buffer
	w := parquet.NewGenericWriter[pqRow](&pqBuf, parquet.MaxRowsPerRowGroup(500))
	batch := make([]pqRow, 500)
	for rg := 0; rg < 20; rg++ {
		for i := range batch {
			id := int64(rg*500 + i)
			batch[i] = pqRow{
				ID:   id,
				Note: fmt.Sprintf("ROW-%06d unique-payload-%012x-padding-to-prevent-tiny-compression-ahmed.%d@nbk.com", id, id*2654435761, id),
			}
		}
		if _, err := w.Write(batch); err != nil {
			t.Fatalf("write parquet batch failed: %v", err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close parquet failed: %v", err)
	}
	rawParquet := pqBuf.Bytes()
	if len(rawParquet) < 256*1024 {
		t.Fatalf("expected multi-row-group test parquet > 256KB, got %d bytes", len(rawParquet))
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "big.parquet", time.Unix(0, 0), bytes.NewReader(rawParquet))
	}))
	defer srv.Close()

	t.Setenv("AWS_ENDPOINT_URL", srv.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7TESTKEY")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYTESTSECRET")
	t.Setenv("AWS_REGION", "eu-central-1")

	ra, size, logicalName, err := OpenRemoteReaderAt(context.Background(), "s3://lake/exports/big.parquet")
	if err != nil {
		t.Fatalf("OpenRemoteReaderAt failed: %v", err)
	}
	if size != int64(len(rawParquet)) || logicalName != "exports/big.parquet" {
		t.Fatalf("unexpected size=%d name=%q", size, logicalName)
	}

	ps, err := reader.OpenParquetReaderAt(ra, size)
	if err != nil {
		t.Fatalf("OpenParquetReaderAt failed: %v", err)
	}
	defer ps.Close()

	// Sample only the first 5 rows (1st row group only!)
	for i := 0; i < 5; i++ {
		rec, err := ps.Next()
		if err != nil {
			t.Fatalf("Next row %d failed: %v", i, err)
		}
		if len(rec.Fields) != 2 {
			t.Fatalf("expected 2 fields, got %d", len(rec.Fields))
		}
	}

	if ra.RangeRequests() == 0 {
		t.Errorf("expected HTTP 206 Range requests, got 0")
	}
	if ra.BytesFetched() >= size/2 {
		t.Errorf("expected partial Range fetch (<50%% of %d bytes), fetched %d bytes across %d requests",
			size, ra.BytesFetched(), ra.RangeRequests())
	}
	t.Logf("Remote S3 Parquet Range proof: total=%d bytes, fetched=%d bytes (%.1f%%) in %d HTTP 206 requests",
		size, ra.BytesFetched(), float64(ra.BytesFetched())/float64(size)*100, ra.RangeRequests())
}

// TestRemoteParquetETagMismatchFails verifies that if a remote object is overwritten between
// HEAD and a Range GET (either via HTTP 412 Precondition Failed or a changed ETag header),
// RemoteRangeReader fails loudly rather than silently reading mixed Parquet bytes.
func TestRemoteParquetETagMismatchFails(t *testing.T) {
	// Case 1: Server enforces If-Match and returns 412 Precondition Failed.
	var seenIfMatch string
	srv412 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.Header().Set("ETag", `"v1-etag"`)
			w.Header().Set("Content-Length", "1024")
			w.WriteHeader(http.StatusOK)
			return
		}
		seenIfMatch = r.Header.Get("If-Match")
		w.WriteHeader(http.StatusPreconditionFailed)
	}))
	defer srv412.Close()

	ra1, _, _, err := OpenRemoteReaderAt(context.Background(), srv412.URL+"/mutated.parquet")
	if err != nil {
		t.Fatalf("OpenRemoteReaderAt failed: %v", err)
	}
	buf := make([]byte, 16)
	if _, err := ra1.ReadAt(buf, 0); err == nil || !strings.Contains(err.Error(), "ETag mismatch") {
		t.Errorf("expected HTTP 412 ETag mismatch error, got %v", err)
	}
	if seenIfMatch != `"v1-etag"` {
		t.Errorf("expected If-Match header \"v1-etag\", got %q", seenIfMatch)
	}

	// Case 2: Server ignores If-Match and returns 206 with a new ETag header.
	srvChanged := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.Header().Set("ETag", `"v1-etag"`)
			w.Header().Set("Content-Length", "1024")
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("ETag", `"v2-etag"`)
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(make([]byte, 64))
	}))
	defer srvChanged.Close()

	ra2, _, _, err := OpenRemoteReaderAt(context.Background(), srvChanged.URL+"/mutated2.parquet")
	if err != nil {
		t.Fatalf("OpenRemoteReaderAt failed: %v", err)
	}
	if _, err := ra2.ReadAt(buf, 0); err == nil || !strings.Contains(err.Error(), "changed during scan") {
		t.Errorf("expected ETag changed-during-scan error, got %v", err)
	}
}
