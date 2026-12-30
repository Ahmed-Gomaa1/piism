package masker

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Ahmed-Gomaa1/piism/internal/config"
	"github.com/Ahmed-Gomaa1/piism/internal/detector"
	"github.com/parquet-go/parquet-go"
)

func TestV09MaskerHardeningPEMPhonesJSONParquetAndPolicy(t *testing.T) {
	eng := detector.DefaultEngine()
	m, err := New(eng, ModeHMAC, "v09-hardening-secret-key")
	if err != nil {
		t.Fatalf("New masker failed: %v", err)
	}

	// 1. C2: Multi-line PEM key in raw text stream must leave ZERO Base64 body lines behind.
	pemText := "log start\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA7VJTUt9Us8cKjMzEfYyjiWA4R4/M2bS1\nbW9ja1NlY29uZExpbmVPZlNlY3JldEtleUJvZHlTaG91bGRWYW5pc2g=\n-----END RSA PRIVATE KEY-----\nlog end\n"
	var textOut bytes.Buffer
	if _, err := m.MaskText(strings.NewReader(pemText), &textOut); err != nil {
		t.Fatalf("MaskText PEM failed: %v", err)
	}
	if strings.Contains(textOut.String(), "MIIEpAIBAAKCAQEA") || strings.Contains(textOut.String(), "bW9ja1NlY29uZExpbmV") {
		t.Errorf("C2: PEM body leaked in MaskText output:\n%s", textOut.String())
	}
	if !strings.Contains(textOut.String(), "log start") || !strings.Contains(textOut.String(), "log end") {
		t.Errorf("C2: surrounding non-PEM lines should be preserved:\n%s", textOut.String())
	}

	// 2. H3: All Egyptian phone formats (+20 010, +20 (0)10, 0020 10, 010, ٠١٠) must produce the EXACT same HMAC token.
	variants := []string{
		"01012345678",
		"+20 10-1234-5678",
		"+20 010 1234 5678",
		"+20 (0)10 1234 5678",
		"0020 10-1234-5678",
		"٠١٠١٢٣٤٥٦٧٨",
	}
	var expectedTok string
	for _, v := range variants {
		masked, cnt := m.MaskString(v)
		if cnt != 1 {
			t.Fatalf("H3: expected 1 masked token for %q, got %d (%q)", v, cnt, masked)
		}
		if expectedTok == "" {
			expectedTok = masked
		} else if masked != expectedTok {
			t.Errorf("H3 JOIN break: %q -> %q, want %q", v, masked, expectedTok)
		}
	}

	// 3. H6: MaskJSONL preserves exact 64-bit integers (2^53+1), masks numeric card PAN, and masks PII in JSON keys.
	jsonlIn := `{"tx_id":9007199254740993,"card_num":4532015112830366,"ahmed@nbk.com":{"note":"ok"}}` + "\n"
	var jsonlOut bytes.Buffer
	if _, err := m.MaskJSONL(strings.NewReader(jsonlIn), &jsonlOut); err != nil {
		t.Fatalf("MaskJSONL failed: %v", err)
	}
	outStr := jsonlOut.String()
	if !strings.Contains(outStr, "9007199254740993") {
		t.Errorf("H6: 64-bit integer precision lost in MaskJSONL: %s", outStr)
	}
	if strings.Contains(outStr, "4532015112830366") {
		t.Errorf("H6: numeric card PAN was not masked: %s", outStr)
	}
	if strings.Contains(outStr, "ahmed@nbk.com") {
		t.Errorf("H6: PII inside JSON key was not masked: %s", outStr)
	}
	var checkValid map[string]any
	if err := json.Unmarshal([]byte(outStr), &checkValid); err != nil {
		t.Errorf("H6: MaskJSONL produced invalid JSON: %v", err)
	}

	// 4. H9 & Medium: FIELD_ bypass fixed, '/' glob works, product.name / bank.name NOT auto-KYC masked.
	cfg, err := config.Parse([]byte(`
auto_force_kyc_columns: true
force_mask_columns:
  - address
  - tags
ignore_patterns:
  - "postgres://*@localhost/*"
`))
	if err != nil {
		t.Fatalf("config.Parse failed: %v", err)
	}
	m.WithPolicy(cfg)

	maskedOffice, cnt := m.MaskField("address", "FIELD_OFFICE 42 Baker St")
	if cnt != 1 || maskedOffice == "FIELD_OFFICE 42 Baker St" || !strings.HasPrefix(maskedOffice, "FIELD_") || len(maskedOffice) != 38 {
		t.Errorf("H9: FIELD_ prefix bypassed force masking: got %q (cnt=%d)", maskedOffice, cnt)
	}
	// Re-masking the real 38-char FIELD_<32hex> token MUST remain idempotent.
	reMasked, cnt2 := m.MaskField("address", maskedOffice)
	if cnt2 != 0 || reMasked != maskedOffice {
		t.Errorf("H9: valid FIELD_<32hex> token was not idempotent: %q", reMasked)
	}
	// Ignore pattern with '/' must match DB URI.
	if !cfg.ShouldIgnoreValue("postgres://dev:RealPass99@localhost/devdb") {
		t.Errorf("H9: wildcard ignore_patterns with '/' failed to match DB URI")
	}
	// Nested non-person "name" columns must NOT be destroyed by auto_force_kyc_columns.
	for _, safeCol := range []string{"product.name", "bank.name", "branch.name"} {
		if cfg.IsForceMaskColumn(safeCol) {
			t.Errorf("Medium KYC: non-person column %q should NOT be auto-force-masked", safeCol)
		}
	}
	if !cfg.IsForceMaskColumn("customer.name") || !cfg.IsForceMaskColumn("tags.list.element") {
		t.Errorf("expected customer.name and Parquet LIST tags.list.element to match policy")
	}

	// 5. H7: MaskParquet preserves raw untyped BYTE_ARRAY binary payloads, Snappy compression, and KeyValueMetadata.
	schema := parquet.NewSchema("bin_test", parquet.Group{
		"email":      parquet.String(),
		"raw_binary": parquet.Leaf(parquet.ByteArrayType),
	})
	var inParquet bytes.Buffer
	pw := parquet.NewWriter(&inParquet, schema, parquet.KeyValueMetadata("ARROW:schema", "mock-arrow-schema-v1"))
	rawBytes := []byte("ahmed@nbk.com\x00\xff\xfeBINARY_PROTOBUF")
	row := parquet.Row{
		parquet.ByteArrayValue([]byte("ahmed@nbk.com")).Level(0, 0, 0),
		parquet.ByteArrayValue(rawBytes).Level(0, 0, 1),
	}
	if _, err := pw.WriteRows([]parquet.Row{row}); err != nil {
		t.Fatalf("write input parquet: %v", err)
	}
	if err := pw.Close(); err != nil {
		t.Fatalf("close input parquet: %v", err)
	}

	var outParquet bytes.Buffer
	if _, err := m.MaskParquet(bytes.NewReader(inParquet.Bytes()), int64(inParquet.Len()), &outParquet); err != nil {
		t.Fatalf("MaskParquet failed: %v", err)
	}
	outPF, err := parquet.OpenFile(bytes.NewReader(outParquet.Bytes()), int64(outParquet.Len()))
	if err != nil {
		t.Fatalf("reopen masked parquet: %v", err)
	}
	if val, ok := outPF.Lookup("ARROW:schema"); !ok || val != "mock-arrow-schema-v1" {
		t.Errorf("H7: KeyValueMetadata ARROW:schema was not preserved (ok=%v, val=%q)", ok, val)
	}
	rows := outPF.RowGroups()[0].Rows()
	defer rows.Close()
	buf := make([]parquet.Row, 1)
	n, _ := rows.ReadRows(buf)
	if n != 1 {
		t.Fatalf("expected 1 output row, got %d", n)
	}
	if string(buf[0][0].ByteArray()) == "ahmed@nbk.com" {
		t.Errorf("H7: UTF8 email column was not masked")
	}
	if !bytes.Equal(buf[0][1].ByteArray(), rawBytes) {
		t.Errorf("H7: raw untyped BYTE_ARRAY binary column was corrupted!")
	}

	// 6. Medium TSV: Tab-separated masking preserves '\t' delimiter.
	var tsvOut bytes.Buffer
	if _, err := m.MaskTSV(strings.NewReader("id\temail\n1\tahmed@nbk.com\n"), &tsvOut); err != nil {
		t.Fatalf("MaskTSV failed: %v", err)
	}
	if !strings.Contains(tsvOut.String(), "id\temail\n") || !strings.Contains(tsvOut.String(), "\tu_") {
		t.Errorf("Medium TSV: expected tab-delimited output, got %q", tsvOut.String())
	}

	// 7. Round-2 C1: Unclosed PEM header in logs MUST NOT delete remaining lines,
	//    --exclude PII012 MUST preserve PEM body & footer, and distinct PEM keys produce distinct HMACs.
	unclosedLog := "line1\nERROR rejected -----BEGIN RSA PRIVATE KEY-----\nnormal log line 3\nnormal log line 4\n"
	var unclosedOut bytes.Buffer
	if _, err := m.MaskText(strings.NewReader(unclosedLog), &unclosedOut); err != nil {
		t.Fatalf("MaskText unclosed PEM failed: %v", err)
	}
	if !strings.Contains(unclosedOut.String(), "normal log line 3") || !strings.Contains(unclosedOut.String(), "normal log line 4") {
		t.Errorf("C1: unclosed PEM header deleted subsequent log lines:\n%s", unclosedOut.String())
	}

	engNoPEM := detector.NewEngine(nil, []string{"PII012"})
	mNoPEM, _ := New(engNoPEM, ModeHMAC, "v09-hardening-secret-key")
	fullPEM := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA7V5k9pQ2x8L4mN1rT6wY0zA3bC5dE7fG9\n-----END RSA PRIVATE KEY-----\n"
	var noPEMOut bytes.Buffer
	if _, err := mNoPEM.MaskText(strings.NewReader(fullPEM), &noPEMOut); err != nil {
		t.Fatalf("MaskText --exclude PII012 failed: %v", err)
	}
	if noPEMOut.String() != fullPEM {
		t.Errorf("C1: --exclude PII012 altered/deleted PEM block:\ngot:  %q\nwant: %q", noPEMOut.String(), fullPEM)
	}

	twoKeys := "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAONE1111111111111111==\n-----END RSA PRIVATE KEY-----\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEATWO2222222222222222==\n-----END RSA PRIVATE KEY-----\n"
	var twoKeysOut bytes.Buffer
	if _, err := m.MaskText(strings.NewReader(twoKeys), &twoKeysOut); err != nil {
		t.Fatalf("MaskText two keys failed: %v", err)
	}
	tokLines := strings.Split(strings.TrimSpace(twoKeysOut.String()), "\n")
	if len(tokLines) != 2 || tokLines[0] == tokLines[1] {
		t.Errorf("C1: distinct PEM keys must yield distinct HMAC tokens, got: %v", tokLines)
	}

	// 8. Round-2 M2: MaskJSONL redact key collision must preserve BOTH records deterministically.
	mRedact, _ := New(eng, ModeRedact, "")
	var colOut bytes.Buffer
	if _, err := mRedact.MaskJSONL(strings.NewReader(`{"alice@bank.com":{"bal":100},"bob@bank.com":{"bal":5000}}`+"\n"), &colOut); err != nil {
		t.Fatalf("MaskJSONL collision failed: %v", err)
	}
	if !strings.Contains(colOut.String(), `"bal":100`) || !strings.Contains(colOut.String(), `"bal":5000`) {
		t.Errorf("M2: JSON map key collision dropped a record: %s", colOut.String())
	}
}
