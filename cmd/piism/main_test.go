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

func TestCLIV08InitFromScanComplianceReportsFPEAndSubsetting(t *testing.T) {
	dir := t.TempDir()
	csvIn := filepath.Join(dir, "kyc_bank.csv")
	csvContent := "id,customer_name,اسم_العميل,email,nid,card\n" +
		"1,Ahmed Gomaa,أحمد جمعة,ahmed@nbk.com,٣٠١٠٥١٥٠١٠١٢٣٤,4532-0151-1283-0366\n" +
		"2,Sara Ali,سارة علي,sara@bank.de,29508201701234,5078-0300-0000-0003\n" +
		"3,Omar Hassan,عمر حسن,omar@bank.sa,30001018801234,9682-0100-0000-0005\n"
	if err := os.WriteFile(csvIn, []byte(csvContent), 0o644); err != nil {
		t.Fatalf("write csv failed: %v", err)
	}

	// 1. `piism init --from-scan` generates valid piism.yaml with auto-suggested English & Arabic KYC columns!
	genCfg := filepath.Join(dir, "generated_piism.yaml")
	var out, errBuf bytes.Buffer
	if code := runInit([]string{"--from-scan", csvIn, "-o", genCfg}, &out, &errBuf); code != 0 {
		t.Fatalf("piism init --from-scan failed: code=%d err=%s", code, errBuf.String())
	}
	cfgBytes, _ := os.ReadFile(genCfg)
	if !strings.Contains(string(cfgBytes), "customer_name") || !strings.Contains(string(cfgBytes), "اسم_العميل") {
		t.Errorf("generated piism.yaml missing KYC suggestions:\n%s", string(cfgBytes))
	}

	// 2. `piism scan --report-md --report-html` generates both compliance audit reports!
	mdPath := filepath.Join(dir, "audit.md")
	htmlPath := filepath.Join(dir, "audit.html")
	out.Reset()
	errBuf.Reset()
	scanCode := runScan([]string{"--report-md", mdPath, "--report-html", htmlPath, csvIn}, strings.NewReader(""), &out, &errBuf)
	if scanCode != 1 {
		t.Fatalf("expected exit 1 on leaks, got %d (err=%s)", scanCode, errBuf.String())
	}
	mdBytes, _ := os.ReadFile(mdPath)
	htmlBytes, _ := os.ReadFile(htmlPath)
	if !strings.Contains(string(mdBytes), "Sensitive Data Inventory Matrix") || !strings.Contains(string(htmlBytes), "<!DOCTYPE html>") {
		t.Errorf("compliance reports missing expected headers")
	}

	// 3. `piism mask --mode fpe --key-id k2 --auto-kyc --sample 2` subsets + masks cleanly!
	fpeOut := filepath.Join(dir, "subset_fpe.csv")
	t.Setenv("PIISM_KEY", "v08-banking-secret-key")
	out.Reset()
	errBuf.Reset()
	mCode := runMask([]string{"--mode", "fpe", "--key-id", "k2", "--auto-kyc", "--sample", "2", "-o", fpeOut, csvIn}, strings.NewReader(""), &out, &errBuf)
	if mCode != 0 {
		t.Fatalf("mask fpe subset failed: code=%d err=%s", mCode, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "rows=2") {
		t.Errorf("expected rows=2 subsetting, got stderr=%s", errBuf.String())
	}
	maskedBytes, _ := os.ReadFile(fpeOut)
	if strings.Contains(string(maskedBytes), "أحمد جمعة") || strings.Contains(string(maskedBytes), "Ahmed Gomaa") {
		t.Errorf("--auto-kyc failed to force-mask customer names:\n%s", string(maskedBytes))
	}

	// Re-scan FPE output -> MUST exit 0 (0 leaks)!
	out.Reset()
	errBuf.Reset()
	if reCode := runScan([]string{fpeOut}, strings.NewReader(""), &out, &errBuf); reCode != 0 {
		t.Fatalf("expected 0 leaks on FPE masked output, got code=%d out=%s", reCode, out.String())
	}

	// 4. Verify CLI error paths (invalid key-id, missing key, same src/dst postgres table)
	out.Reset()
	errBuf.Reset()
	if code := runMask([]string{"--mode", "hmac", "--key-id", "bad key!", csvIn}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Errorf("expected exit 2 on invalid --key-id, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := runMask([]string{"--mode", "hmac", "--table", "public.t", "--out-table", "public.t", "postgres://u:p@127.0.0.1:1/db"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Errorf("expected exit 2 when --table == --out-table, got %d", code)
	}
}
