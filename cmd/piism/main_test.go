package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIScanSARIFAndJSON(t *testing.T) {
	dir := t.TempDir()
	csvPath := filepath.Join(dir, "leaks.csv")
	_ = os.WriteFile(csvPath, []byte("id,email\n1,ops@bank.de\n"), 0o644)

	// 1. SARIF output + exit code 1 on leak
	var out, errBuf bytes.Buffer
	code := runScan([]string{"--sarif", csvPath}, strings.NewReader(""), &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit code 1 on leak, got %d (stderr=%s)", code, errBuf.String())
	}
	var sarif map[string]any
	if err := json.Unmarshal(out.Bytes(), &sarif); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if sarif["version"] != "2.1.0" {
		t.Errorf("expected SARIF 2.1.0, got %v", sarif["version"])
	}

	// 2. Mask to file via HMAC, then re-scan -> must return exit code 0!
	maskedPath := filepath.Join(dir, "safe.csv")
	out.Reset()
	errBuf.Reset()
	t.Setenv("PIISM_TEST_SALT", "ci-secret-key-2026")
	mCode := runMask([]string{"--mode", "hmac", "--salt-env", "PIISM_TEST_SALT", "-o", maskedPath, csvPath}, strings.NewReader(""), &out, &errBuf)
	if mCode != 0 {
		t.Fatalf("mask failed with code %d: %s", mCode, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "tokens_masked=1") {
		t.Errorf("expected stats on stderr, got: %s", errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	cleanCode := runScan([]string{"--json", maskedPath}, strings.NewReader(""), &out, &errBuf)
	if cleanCode != 0 {
		t.Fatalf("expected exit code 0 after masking, got %d (out=%s)", cleanCode, out.String())
	}
}
