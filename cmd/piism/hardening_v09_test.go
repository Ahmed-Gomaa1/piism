package main

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ahmed-Gomaa1/piism/internal/engine"
	"github.com/Ahmed-Gomaa1/piism/internal/report"
)

func TestV09CLICriticalInPlaceMaskGzipOutputAndReports(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("PIISM_KEY", "v09-cli-secret-key")

	// 1. C1: In-place masking (`-o data.csv data.csv`) MUST NOT truncate input to 0 bytes!
	csvPath := filepath.Join(tmp, "data.csv")
	origCSV := "id,email,nid\n1,ahmed@nbk.com,30105150101234\n"
	if err := os.WriteFile(csvPath, []byte(origCSV), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := runMask([]string{"--mode", "hmac", "-o", csvPath, csvPath}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("C1: in-place mask failed (code=%d): %s", code, errBuf.String())
	}
	afterBytes, err := os.ReadFile(csvPath)
	if err != nil {
		t.Fatal(err)
	}
	after := string(afterBytes)
	if len(after) == 0 || !strings.Contains(after, "@anon.invalid") || !strings.Contains(after, "NID_") || strings.Contains(after, "ahmed@nbk.com") {
		t.Fatalf("C1: in-place masked file corrupted or truncated: %q", after)
	}

	// 2. H8: `piism mask -o safe.csv.gz input.csv.gz` MUST emit valid GZIP-compressed bytes!
	gzInPath := filepath.Join(tmp, "input.csv.gz")
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte(origCSV))
	_ = gw.Close()
	if err := os.WriteFile(gzInPath, gzBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	gzOutPath := filepath.Join(tmp, "safe.csv.gz")
	errBuf.Reset()
	code = runMask([]string{"--mode", "hmac", "-o", gzOutPath, gzInPath}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("H8: gzip mask failed (code=%d): %s", code, errBuf.String())
	}
	f, err := os.Open(gzOutPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("H8: output .gz file is not valid gzip: %v", err)
	}
	plainOut, err := io.ReadAll(gr)
	_ = gr.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(plainOut), "@anon.invalid") || strings.Contains(string(plainOut), "ahmed@nbk.com") {
		t.Errorf("H8: unexpected gunzipped masked output: %q", string(plainOut))
	}

	// 3. C3: Dockerfile MUST copy ca-certificates.crt into scratch image.
	dockerRaw, err := os.ReadFile(filepath.Join("..", "..", "Dockerfile"))
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	if !strings.Contains(string(dockerRaw), "ca-certificates.crt") {
		t.Errorf("C3: Dockerfile missing ca-certificates.crt in FROM scratch stage")
	}

	// 4. Medium HTML WARN badge + SARIF note level & forward slashes + H12 SafePreview.
	if got := engine.SafePreview("AB123456C"); got != "AB****6C" {
		t.Errorf("H12: expected tight 2+2 preview for 9-char NINO, got %q", got)
	}
	nonFailingRep := engine.Report{
		FilesScanned:   1,
		RowsScanned:    5,
		TotalMatches:   1,
		FailingMatches: 0,
		Matches: []engine.Match{
			{
				File:       `C:\data\audit.csv`,
				Row:        2,
				Column:     "ip",
				RuleID:     "PII014",
				RuleName:   "public-ipv4",
				Category:   "PII",
				Confidence: "high",
				Preview:    "18****53",
				Failing:    false,
			},
		},
	}
	var htmlBuf bytes.Buffer
	if err := report.WriteComplianceHTML(&htmlBuf, version, nonFailingRep, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(htmlBuf.String(), "badge-warn") || strings.Contains(htmlBuf.String(), ">PASS<") {
		t.Errorf("Medium HTML: expected WARN badge for non-failing findings, got:\n%s", htmlBuf.String())
	}

	var sarifBuf bytes.Buffer
	if err := report.WriteSARIF(&sarifBuf, version, nil, nonFailingRep); err != nil {
		t.Fatal(err)
	}
	sarifStr := sarifBuf.String()
	if !strings.Contains(sarifStr, `"level": "note"`) {
		t.Errorf("Medium SARIF: expected level=note for non-failing finding, got:\n%s", sarifStr)
	}
	if strings.Contains(sarifStr, `C:\\data\\audit.csv`) {
		t.Errorf("Medium SARIF: expected forward slashes in artifact URI, got:\n%s", sarifStr)
	}

	// 5. Round-2 H1: Sensitive JSON map keys MUST NEVER leak raw secrets into Match.Column or ObservedColumns.
	secretJSONL := filepath.Join(tmp, "secret_keys.jsonl")
	if err := os.WriteFile(secretJSONL, []byte(`{"sk_live_9fK2mQp8xL4vN7wR3zT6":{"owner":"ops"},"ahmed@nbk.com":{"note":"ok"}}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var scanJSON bytes.Buffer
	errBuf.Reset()
	code = runScan([]string{"--json", secretJSONL}, strings.NewReader(""), &scanJSON, &errBuf)
	if code != 1 {
		t.Fatalf("H1: expected exit 1 on secret JSON keys, got %d (%s)", code, errBuf.String())
	}
	if strings.Contains(scanJSON.String(), "sk_live_9fK2mQp8xL4vN7wR3zT6") || strings.Contains(scanJSON.String(), "ahmed@nbk.com") {
		t.Errorf("H1: raw JSON map key secret/email leaked into --json report:\n%s", scanJSON.String())
	}

	// 6. Round-2 H2: Malformed Postgres password with '%' MUST NOT leak plaintext password to stderr.
	errBuf.Reset()
	code = runInit([]string{"--from-scan", "postgres://admin:S3cr3t%2@db.prod:5432/core", "-o", filepath.Join(tmp, "p.yaml")}, &out, &errBuf)
	if code != 2 {
		t.Fatalf("H2: expected exit 2 on malformed postgres URI, got %d", code)
	}
	if strings.Contains(errBuf.String(), "S3cr3t%2") {
		t.Errorf("H2: plaintext password leaked in stderr on malformed URI: %s", errBuf.String())
	}
}
