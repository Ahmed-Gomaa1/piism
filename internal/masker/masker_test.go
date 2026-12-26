package masker

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Ahmed-Gomaa1/piism/internal/detector"
)

func TestJoinSafeHMACAcrossTwoFiles(t *testing.T) {
	eng := detector.DefaultEngine()
	m, err := New(eng, ModeHMAC, "super-secret-staging-pepper-2026")
	if err != nil {
		t.Fatalf("New masker failed: %v", err)
	}

	// Table 1 (users.csv): Mixed-case email + spaced IBAN
	usersCSV := "user_id,email,iban\n1,Ahmed.Gomaa@NBK.com,DE89 3704 0044 0532 0130 00\n"
	// Table 2 (orders.csv): Lowercase email + compact IBAN buried in notes
	ordersCSV := "order_id,buyer_email,notes\n900,ahmed.gomaa@nbk.com,\"Wire from DE89370400440532013000\"\n"

	var usersOut, ordersOut bytes.Buffer
	st1, err := m.MaskCSV(strings.NewReader(usersCSV), &usersOut)
	if err != nil {
		t.Fatalf("MaskCSV users failed: %v", err)
	}
	st2, err := m.MaskCSV(strings.NewReader(ordersCSV), &ordersOut)
	if err != nil {
		t.Fatalf("MaskCSV orders failed: %v", err)
	}

	if st1.TokensMasked != 2 || st2.TokensMasked != 2 {
		t.Fatalf("expected 2 tokens masked per file, got %d and %d", st1.TokensMasked, st2.TokensMasked)
	}

	// Parse both masked CSVs and verify JOIN keys match 100%!
	uRows, _ := csv.NewReader(&usersOut).ReadAll()
	oRows, _ := csv.NewReader(&ordersOut).ReadAll()

	maskedUserEmail := uRows[1][1]
	maskedOrderEmail := oRows[1][1]
	if maskedUserEmail != maskedOrderEmail {
		t.Errorf("JOIN BROKEN on email! users=%q orders=%q", maskedUserEmail, maskedOrderEmail)
	}
	if !strings.HasSuffix(maskedUserEmail, "@anon.invalid") {
		t.Errorf("expected format-preserving email, got %q", maskedUserEmail)
	}

	maskedUserIBAN := uRows[1][2]
	maskedOrderNote := oRows[1][2]
	if !strings.Contains(maskedOrderNote, maskedUserIBAN) {
		t.Errorf("JOIN BROKEN on IBAN! users=%q orderNote=%q", maskedUserIBAN, maskedOrderNote)
	}

	// Verify 0 leaks remain when re-scanning the masked outputs (GDPR clean + idempotent!).
	if leaks := eng.Scan(maskedUserEmail + " " + maskedUserIBAN + " " + maskedOrderNote); len(leaks) != 0 {
		t.Errorf("expected 0 leaks after masking, got %+v", leaks)
	}

	// Verify a DIFFERENT salt produces a DIFFERENT pseudonym (keyed HMAC security).
	mOtherSalt, _ := New(eng, ModeHMAC, "different-env-salt-9999")
	otherEmail, _ := mOtherSalt.MaskString("ahmed.gomaa@nbk.com")
	if otherEmail == maskedUserEmail {
		t.Errorf("different salts must NOT produce identical tokens")
	}
}

func TestMaskJSONLPreservesStructure(t *testing.T) {
	eng := detector.DefaultEngine()
	m, err := New(eng, ModeHMAC, "json-salt")
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	input := `{"id":1,"customer":{"email":"omar@bank.eg","billing":{"iban":"EG380019000500000000263180002"}},"amount":250.5}` + "\n"
	var out bytes.Buffer
	stats, err := m.MaskJSONL(strings.NewReader(input), &out)
	if err != nil {
		t.Fatalf("MaskJSONL failed: %v", err)
	}
	if stats.TokensMasked != 2 {
		t.Fatalf("expected 2 masked tokens, got %d", stats.TokensMasked)
	}

	// Output must still be 100% valid JSON with original numeric fields intact!
	var parsed map[string]any
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("masked output is invalid JSON: %v\nraw=%s", err, out.String())
	}
	if parsed["amount"] != 250.5 {
		t.Errorf("expected amount=250.5 preserved, got %v", parsed["amount"])
	}
	if leaks := eng.Scan(out.String()); len(leaks) != 0 {
		t.Errorf("expected 0 leaks in masked JSONL, got %+v", leaks)
	}
}

func TestRedactAndPartialModes(t *testing.T) {
	eng := detector.DefaultEngine()

	mRedact, err := New(eng, ModeRedact, "")
	if err != nil {
		t.Fatalf("redact mode should not require salt: %v", err)
	}
	out, count := mRedact.MaskString("Contact ahmed@nbk.com now")
	if count != 1 || out != "Contact [REDACTED_EMAIL_ADDRESS] now" {
		t.Errorf("unexpected redact output: %q (count=%d)", out, count)
	}

	mPartial, _ := New(eng, ModePartial, "")
	out2, _ := mPartial.MaskString("Card 4532-0151-1283-0366 paid")
	if out2 != "Card 453****366 paid" {
		t.Errorf("unexpected partial output: %q", out2)
	}
}

func TestHMACRequiresSalt(t *testing.T) {
	eng := detector.DefaultEngine()
	if _, err := New(eng, ModeHMAC, ""); err == nil {
		t.Errorf("expected error when hmac mode is created without salt")
	}
}
