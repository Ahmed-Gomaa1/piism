package main

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xuri/excelize/v2"
)

func TestV012ExcelXMLAndPrettyJSONScanAndMask(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("PIISM_KEY", "v012-banking-formats-key")

	// 1. Multi-sheet Excel (.xlsx) with Arabic KYC names, Egyptian NIDs (Arabic+ASCII), Meeza card, and a live formula!
	xlsxIn := filepath.Join(tmp, "bank_kyc.xlsx")
	xlsxOut := filepath.Join(tmp, "bank_kyc_safe.xlsx")
	xlsxFPE := filepath.Join(tmp, "bank_kyc_fpe.xlsx")

	wb := excelize.NewFile()
	wb.SetSheetName("Sheet1", "Customers")
	_ = wb.SetSheetRow("Customers", "A1", &[]any{"id", "customer_name", "email", "nid", "balance"})
	_ = wb.SetSheetRow("Customers", "A2", &[]any{1, "Ahmed Gomaa", "ahmed@nbk.com", "30105150101234", 1500})
	_ = wb.SetSheetRow("Customers", "A3", &[]any{2, "سارة علي", "AHMED@NBK.COM", "٣٠١٠٥١٥٠١٠١٢٣٤", 2500})
	_ = wb.SetCellFormula("Customers", "E4", "SUM(E2:E3)")

	_, _ = wb.NewSheet("Cards")
	_ = wb.SetSheetRow("Cards", "A1", &[]any{"tx_id", "card_pan", "notes"})
	_ = wb.SetSheetRow("Cards", "A2", &[]any{"TX-1", "5078-0300-0000-0003", "IBAN EG380019000500000000263180002"})
	if err := wb.SaveAs(xlsxIn); err != nil {
		t.Fatalf("save input xlsx failed: %v", err)
	}
	_ = wb.Close()

	var out, errBuf bytes.Buffer
	if code := runScan([]string{"--json", xlsxIn}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 scanning xlsx, got %d (err=%s)", code, errBuf.String())
	}
	var xlRep struct {
		TotalMatches int `json:"total_matches"`
	}
	if err := json.Unmarshal(out.Bytes(), &xlRep); err != nil || xlRep.TotalMatches < 6 {
		t.Fatalf("expected >=6 PII matches across 2 Excel sheets, got %+v (err=%v)", xlRep, err)
	}

	// Mask Excel with --mode hmac --auto-kyc -> verify 0 leaks on re-scan + formula preserved + JOIN-safe!
	out.Reset()
	errBuf.Reset()
	if code := runMask([]string{"--mode", "hmac", "--auto-kyc", "-o", xlsxOut, xlsxIn}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("xlsx hmac mask failed: code=%d err=%s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := runScan([]string{xlsxOut}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("expected 0 leaks on masked xlsx, got code=%d out=%s", code, out.String())
	}

	maskedWB, err := excelize.OpenFile(xlsxOut)
	if err != nil {
		t.Fatalf("reopen masked xlsx failed: %v", err)
	}
	defer maskedWB.Close()
	formula, _ := maskedWB.GetCellFormula("Customers", "E4")
	if formula != "SUM(E2:E3)" {
		t.Errorf("expected live Excel formula SUM(E2:E3) preserved, got %q", formula)
	}
	e2, _ := maskedWB.GetCellValue("Customers", "C2")
	e3, _ := maskedWB.GetCellValue("Customers", "C3")
	if e2 != e3 || !strings.HasSuffix(e2, "@anon.invalid") {
		t.Errorf("expected JOIN-safe emails across Excel rows, got %q vs %q", e2, e3)
	}
	name2, _ := maskedWB.GetCellValue("Customers", "B2")
	if !strings.HasPrefix(name2, "FIELD_") {
		t.Errorf("expected --auto-kyc to mask Customers!customer_name, got %q", name2)
	}

	// Mask Excel with --mode fpe -> exact 14-digit NID preserved & Arabic/ASCII match!
	if code := runMask([]string{"--mode", "fpe", "-o", xlsxFPE, xlsxIn}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("xlsx fpe mask failed: code=%d err=%s", code, errBuf.String())
	}
	fpeWB, err := excelize.OpenFile(xlsxFPE)
	if err != nil {
		t.Fatal(err)
	}
	defer fpeWB.Close()
	n2, _ := fpeWB.GetCellValue("Customers", "D2")
	n3, _ := fpeWB.GetCellValue("Customers", "D3")
	if len(n2) != 14 || n2 != n3 || n2 == "30105150101234" {
		t.Errorf("Excel FPE NID check failed: %q vs %q", n2, n3)
	}

	// Legacy .xls returns clear error (exit 2).
	xlsPath := filepath.Join(tmp, "legacy.xls")
	_ = os.WriteFile(xlsPath, []byte("dummy"), 0o644)
	if code := runScan([]string{xlsPath}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on legacy .xls, got %d", code)
	}

	// 2. ISO 20022 pacs.008 XML payment message scan + surgical masking + well-formedness check!
	xmlIn := filepath.Join(tmp, "pacs008.xml")
	xmlOut := filepath.Join(tmp, "pacs008_safe.xml")
	isoXML := `<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08">
  <FIToFICstmrCdtTrf>
    <CdtTrfTxInf contact="ops@nbk.com">
      <DbtrAcct><Id><IBAN>EG380019000500000000263180002</IBAN></Id></DbtrAcct>
      <DbtrAgt><FinInstnId><BICFI>NBEGEGCX</BICFI></FinInstnId></DbtrAgt>
      <RmtInf><Ustrd>NID ٣٠١٠٥١٥٠١٠١٢٣٤ mobile 01012345678</Ustrd></RmtInf>
    </CdtTrfTxInf>
  </FIToFICstmrCdtTrf>
</Document>`
	if err := os.WriteFile(xmlIn, []byte(isoXML), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := runScan([]string{"--json", xmlIn}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 scanning ISO 20022 XML, got %d (err=%s)", code, errBuf.String())
	}
	if code := runMask([]string{"--mode", "hmac", "-o", xmlOut, xmlIn}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("XML mask failed: code=%d err=%s", code, errBuf.String())
	}
	maskedXMLBytes, err := os.ReadFile(xmlOut)
	if err != nil {
		t.Fatal(err)
	}
	// Verify masked XML is well-formed XML and contains 0 raw PII!
	dec := xml.NewDecoder(bytes.NewReader(maskedXMLBytes))
	for {
		if _, err := dec.Token(); err != nil {
			if err.Error() == "EOF" {
				break
			}
			t.Fatalf("masked XML is not well-formed: %v\n%s", err, string(maskedXMLBytes))
		}
	}
	out.Reset()
	errBuf.Reset()
	if code := runScan([]string{xmlOut}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("expected 0 leaks on masked XML, got code=%d out=%s", code, out.String())
	}

	// 3. Pretty-printed multi-line JSON array (.json) scan + mask (preserving 64-bit int precision)!
	jsonIn := filepath.Join(tmp, "customers.json")
	jsonOut := filepath.Join(tmp, "customers_safe.json")
	prettyJSON := `[
  {
    "tx_id": 9007199254740993,
    "email": "ahmed@nbk.com",
    "nid": "30105150101234"
  },
  {
    "tx_id": 9007199254740994,
    "email": "sara@fintech.de",
    "card": "4532-0151-1283-0366"
  }
]`
	if err := os.WriteFile(jsonIn, []byte(prettyJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := runScan([]string{jsonIn}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 scanning pretty .json array, got %d", code)
	}
	if code := runMask([]string{"--mode", "hmac", "-o", jsonOut, jsonIn}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("pretty .json mask failed: code=%d err=%s", code, errBuf.String())
	}
	maskedJSONBytes, _ := os.ReadFile(jsonOut)
	if !strings.Contains(string(maskedJSONBytes), "9007199254740993") {
		t.Errorf("64-bit int precision lost in MaskJSON: %s", string(maskedJSONBytes))
	}
	if code := runScan([]string{jsonOut}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("expected 0 leaks on masked .json, got code=%d", code)
	}

	// 4. Final lockdown security & packaging regression checks:
	// a) Unsupported/typoed URIs MUST NEVER leak plaintext passwords or signatures to stderr.
	for _, cmd := range [][]string{
		{"scan", "postgress://admin:LeakMe99@db.prod:5432/core"},
		{"mask", "-o", filepath.Join(tmp, "x.csv"), "https://u:LeakMe99@example.com/a.csv?X-Amz-Signature=SIGSECRET"},
		{"init", "--from-scan", "mysql://admin:LeakMe99@db.prod:3306/app", "-o", filepath.Join(tmp, "m.yaml")},
	} {
		out.Reset()
		errBuf.Reset()
		var code int
		switch cmd[0] {
		case "scan":
			code = runScan(cmd[1:], strings.NewReader(""), &out, &errBuf)
		case "mask":
			code = runMask(cmd[1:], strings.NewReader(""), &out, &errBuf)
		case "init":
			code = runInit(cmd[1:], &out, &errBuf)
		}
		if code != 2 {
			t.Errorf("expected exit 2 on unsupported URI %v, got %d", cmd, code)
		}
		if strings.Contains(errBuf.String(), "LeakMe99") || strings.Contains(errBuf.String(), "SIGSECRET") {
			t.Errorf("credential leaked to stderr on %v: %s", cmd, errBuf.String())
		}
	}

	// b) Unquoted YAML injection in `init --from-scan` (header containing ':') MUST produce valid parseable YAML.
	colonCSV := filepath.Join(tmp, "colon_hdr.csv")
	_ = os.WriteFile(colonCSV, []byte("id,\"vip: customer_name\",email\n1,Ahmed,ahmed@nbk.com\n"), 0o644)
	genYAML := filepath.Join(tmp, "gen_colon.yaml")
	out.Reset()
	errBuf.Reset()
	if code := runInit([]string{"--from-scan", colonCSV, "-o", genYAML}, &out, &errBuf); code != 0 {
		t.Fatalf("init --from-scan on colon header failed: code=%d err=%s", code, errBuf.String())
	}
	if code := runScan([]string{"--config", genYAML, colonCSV}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("generated piism.yaml with colon header failed to parse: code=%d err=%s", code, errBuf.String())
	}

	// c) Markdown report escapes backticks, pipes, and newlines cleanly; SARIF encodes <stdin> -> "stdin".
	mdInjectCSV := filepath.Join(tmp, "md_inject.csv")
	_ = os.WriteFile(mdInjectCSV, []byte("\"bad`col|x\n_customer_name\",email\nAhmed,ahmed@nbk.com\n"), 0o644)
	out.Reset()
	errBuf.Reset()
	_ = runScan([]string{"--report-md", "-", mdInjectCSV}, strings.NewReader(""), &out, &errBuf)
	if !strings.Contains(out.String(), "``") {
		t.Errorf("expected dynamic double-backtick fence for backtick header in Markdown report:\n%s", out.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := runScan([]string{"--sarif", "-"}, strings.NewReader("ahmed@nbk.com\n"), &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on stdin SARIF scan, got %d", code)
	}
	if strings.Contains(out.String(), `"<stdin>"`) || !strings.Contains(out.String(), `"stdin"`) {
		t.Errorf("expected RFC 3986 valid 'stdin' URI in SARIF output, got:\n%s", out.String())
	}
}
