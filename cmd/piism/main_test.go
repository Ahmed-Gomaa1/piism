package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/parquet-go/parquet-go"
)

type cliParquetRow struct {
	ID    int64  `parquet:"id"`
	Name  string `parquet:"customer_name"`
	Email string `parquet:"email"`
	Note  string `parquet:"note"`
}

func TestCLIEndToEndInitScanMaskParquetAndPolicy(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "piism.yaml")

	// 1. `piism init` creates starter config, refuses overwrite without --force, overwrites with --force
	var out, errBuf bytes.Buffer
	if code := runInit([]string{"-o", cfgPath}, &out, &errBuf); code != 0 {
		t.Fatalf("piism init failed: code=%d err=%s", code, errBuf.String())
	}
	if code := runInit([]string{"-o", cfgPath}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 when overwriting without --force, got %d", code)
	}
	if code := runInit([]string{"-o", cfgPath, "--force"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 with --force, got %d", code)
	}

	// 2. `piism rules --config` lists 14 built-in + 1 custom BANK001 rule = 15 rules
	out.Reset()
	errBuf.Reset()
	if code := runRules([]string{"--config", cfgPath}, &out, &errBuf); code != 0 {
		t.Fatalf("piism rules failed: %s", errBuf.String())
	}
	if !strings.Contains(out.String(), "PII014") || !strings.Contains(out.String(), "BANK001") {
		t.Errorf("expected PII014 and BANK001 in rules output:\n%s", out.String())
	}

	// 3. Create real Parquet file with PII + custom BANK001 CIF + force_mask customer_name
	pqIn := filepath.Join(dir, "customers.parquet")
	pqOut := filepath.Join(dir, "customers_safe.parquet")
	f, _ := os.Create(pqIn)
	w := parquet.NewGenericWriter[cliParquetRow](f)
	_, _ = w.Write([]cliParquetRow{
		{ID: 1, Name: "Ahmed Gomaa", Email: "ahmed@bank.de", Note: "Customer CIF-88776655"},
	})
	_ = w.Close()
	_ = f.Close()

	// 4. `piism scan --sarif --config` catches both email & custom CIF -> exit 1
	out.Reset()
	errBuf.Reset()
	code := runScan([]string{"--config", cfgPath, "--sarif", pqIn}, strings.NewReader(""), &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit 1 on parquet leak, got %d (stderr=%s)", code, errBuf.String())
	}
	var sarif map[string]any
	if err := json.Unmarshal(out.Bytes(), &sarif); err != nil || sarif["version"] != "2.1.0" {
		t.Fatalf("invalid SARIF output: err=%v", err)
	}

	// 5. `piism mask --config --mode hmac` masks Parquet using primary --key-env -> re-scan exits 0!
	out.Reset()
	errBuf.Reset()
	t.Setenv("PIISM_CLI_KEY", "prod-secret-key-999")
	mCode := runMask([]string{"--config", cfgPath, "--mode", "hmac", "--key-env", "PIISM_CLI_KEY", "-o", pqOut, pqIn}, strings.NewReader(""), &out, &errBuf)
	if mCode != 0 {
		t.Fatalf("parquet mask failed: code=%d err=%s", mCode, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "format=parquet") {
		t.Errorf("expected parquet stats on stderr, got: %s", errBuf.String())
	}

	// Verify backwards compatibility: legacy PIISM_SALT env var still works when PIISM_KEY is unset.
	out.Reset()
	errBuf.Reset()
	t.Setenv("PIISM_KEY", "")
	t.Setenv("PIISM_SALT", "legacy-salt-key-999")
	legacyCode := runMask([]string{"--mode", "hmac", "--format", "text", "-"}, strings.NewReader("email ahmed@bank.de\n"), &out, &errBuf)
	if legacyCode != 0 || !strings.Contains(out.String(), "@anon.invalid") {
		t.Fatalf("legacy PIISM_SALT fallback failed: code=%d out=%q err=%q", legacyCode, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	cleanCode := runScan([]string{"--config", cfgPath, "--json", pqOut}, strings.NewReader(""), &out, &errBuf)
	if cleanCode != 0 {
		t.Fatalf("expected exit 0 after masking parquet, got %d (out=%s)", cleanCode, out.String())
	}
}
