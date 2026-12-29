package masker

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Ahmed-Gomaa1/piism/internal/config"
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
		t.Errorf("expected error when hmac mode is created without secret key")
	}
}

func Test128BitTokenStrengthAndIdempotency(t *testing.T) {
	eng := detector.DefaultEngine()
	m, err := New(eng, ModeHMAC, "bank-128bit-secret-key-2026")
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	// Verify every token carries a full 32-hex-char (128-bit) digest.
	emailTok, _ := m.MaskString("ahmed@nbk.com")
	if !strings.HasPrefix(emailTok, "u_") || !strings.HasSuffix(emailTok, "@anon.invalid") {
		t.Fatalf("unexpected email token format: %q", emailTok)
	}
	emailHex := strings.TrimSuffix(strings.TrimPrefix(emailTok, "u_"), "@anon.invalid")
	if len(emailHex) != 32 {
		t.Errorf("expected 32-hex (128-bit) email digest, got %d chars (%q)", len(emailHex), emailHex)
	}

	checks := []struct {
		input  string
		prefix string
	}{
		{"4532-0151-1283-0366", "CARD_"},
		{"EG380019000500000000263180002", "IBAN_"},
		{"30105150101234", "NID_"},
		{"01012345678", "PHONE_"},
	}
	for _, tc := range checks {
		tok, cnt := m.MaskString(tc.input)
		if cnt != 1 || !strings.HasPrefix(tok, tc.prefix) {
			t.Fatalf("input %q -> got %q (cnt=%d), want prefix %q", tc.input, tok, cnt, tc.prefix)
		}
		digest := strings.TrimPrefix(tok, tc.prefix)
		if len(digest) != 32 {
			t.Errorf("input %q -> expected 32-hex (128-bit) digest, got %d (%q)", tc.input, len(digest), digest)
		}
	}

	// Verify 1,000 distinct emails produce 1,000 unique tokens AND 0 leaks on re-scan (100% idempotent).
	seen := make(map[string]bool, 1000)
	for i := 0; i < 1000; i++ {
		raw := fmt.Sprintf("customer.%d@bank-eg.com", i)
		tok, cnt := m.MaskString(raw)
		if cnt != 1 {
			t.Fatalf("expected 1 match for %q, got %d", raw, cnt)
		}
		if seen[tok] {
			t.Fatalf("unexpected collision on %q -> %q", raw, tok)
		}
		seen[tok] = true
		if leaks := eng.Scan(tok); len(leaks) != 0 {
			t.Fatalf("masked token %q re-triggered detector: %+v", tok, leaks)
		}
	}
}

func TestCanonicalizationEgyptianPhonesAndForceMaskCrossTableJoin(t *testing.T) {
	cfg, err := config.Parse([]byte(`
force_mask_columns:
  - customer_name
  - buyer_name
`))
	if err != nil {
		t.Fatalf("config.Parse failed: %v", err)
	}

	eng := detector.DefaultEngine()
	m, err := New(eng, ModeHMAC, "canonical-join-key-2026")
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	m.WithPolicy(cfg)

	// 1. All Egyptian phone representations must canonicalize to +201012345678 -> IDENTICAL 128-bit token!
	phoneVariants := []string{
		"01012345678",
		"010-1234-5678",
		"010 1234 5678",
		"+201012345678",
		"+20 10-1234-5678",
		"+20 10 1234 5678",
	}
	var wantPhoneTok string
	for i, variant := range phoneVariants {
		tok, cnt := m.MaskString(variant)
		if cnt != 1 {
			t.Fatalf("phone variant %q was not detected (cnt=%d, out=%q)", variant, cnt, tok)
		}
		if i == 0 {
			wantPhoneTok = tok
		} else if tok != wantPhoneTok {
			t.Errorf("Egyptian phone JOIN broken! %q -> %q, want %q", variant, tok, wantPhoneTok)
		}
	}
	// Verify direct 0020 international prefix normalization as well.
	if got := normalizeForJoin("PII005", "0020 10-1234-5678"); got != "+201012345678" {
		t.Errorf("0020 prefix canonicalization got %q, want +201012345678", got)
	}

	// 2. force_mask_columns across differently named columns (users.customer_name vs orders.buyer_name) must JOIN!
	tokUsers, cnt1 := m.MaskField("customer_name", "  Ahmed   Gomaa ")
	tokOrders, cnt2 := m.MaskField("buyer_name", "ahmed gomaa")
	if cnt1 != 1 || cnt2 != 1 {
		t.Fatalf("expected force_mask count=1 for both columns, got %d and %d", cnt1, cnt2)
	}
	if tokUsers != tokOrders {
		t.Errorf("force_mask cross-table JOIN broken! customer_name=%q vs buyer_name=%q", tokUsers, tokOrders)
	}
	if len(strings.TrimPrefix(tokUsers, "FIELD_")) != 32 {
		t.Errorf("expected 32-hex (128-bit) FIELD_ token, got %q", tokUsers)
	}

	// 3. Eastern Arabic (٠-٩) AND Persian/Extended Arabic-Indic (۰-۹) numerals must detect,
	// surgically mask preserving surrounding UTF-8 prose, AND produce the EXACT SAME 128-bit
	// HMAC tokens as ASCII digits for cross-system JOINs!
	arabicNote := "الرقم القومي ٣٠١٠٥١٥٠١٠١٢٣٤ وموبايل ٠١٠١٢٣٤٥٦٧٨ وكارت ٤٥٣٢-٠١٥١-١٢٨٣-٠٣٦٦"
	persianNote := "کد ملی ۳۰۱۰۵۱۵۰۱۰۱۲۳۴ شماره ۰۱۰۱۲۳۴۵۶۷۸ کارت ۴۵۳۲-۰۱۵۱-۱۲۸۳-۰۳۶۶"
	asciiNote := "NID 30105150101234 phone +20 10-1234-5678 card 4532-0151-1283-0366"
	maskedArabic, cntAr := m.MaskString(arabicNote)
	maskedPersian, cntFa := m.MaskString(persianNote)
	maskedASCII, cntEn := m.MaskString(asciiNote)
	if cntAr != 3 || cntFa != 3 || cntEn != 3 {
		t.Fatalf("expected 3 masked tokens in Arabic (%d), Persian (%d), and ASCII (%d) notes: ar=%q fa=%q en=%q",
			cntAr, cntFa, cntEn, maskedArabic, maskedPersian, maskedASCII)
	}
	if !strings.Contains(maskedArabic, "الرقم القومي NID_") || !strings.Contains(maskedArabic, "وموبايل PHONE_") || !strings.Contains(maskedArabic, "وكارت CARD_") {
		t.Errorf("Arabic prose or surgical masking damaged: %q", maskedArabic)
	}
	if !strings.Contains(maskedPersian, "کد ملی NID_") || !strings.Contains(maskedPersian, "شماره PHONE_") || !strings.Contains(maskedPersian, "کارت CARD_") {
		t.Errorf("Persian prose or surgical masking damaged: %q", maskedPersian)
	}
	// Extract the exact NID, PHONE, and CARD tokens from ASCII output and verify they match both Arabic & Persian outputs identically!
	for _, field := range strings.Fields(maskedASCII) {
		if strings.HasPrefix(field, "NID_") || strings.HasPrefix(field, "PHONE_") || strings.HasPrefix(field, "CARD_") {
			if !strings.Contains(maskedArabic, field) {
				t.Errorf("Eastern Arabic vs ASCII JOIN broken! missing %q in %q", field, maskedArabic)
			}
			if !strings.Contains(maskedPersian, field) {
				t.Errorf("Persian vs ASCII JOIN broken! missing %q in %q", field, maskedPersian)
			}
		}
	}
	if leaks := eng.Scan(maskedArabic); len(leaks) != 0 {
		t.Errorf("expected 0 leaks after masking Arabic-Indic text, got %+v", leaks)
	}
	if leaks := eng.Scan(maskedPersian); len(leaks) != 0 {
		t.Errorf("expected 0 leaks after masking Persian-digit text, got %+v", leaks)
	}
}

func TestFPEModeKeyRotationAndSubsetting(t *testing.T) {
	eng := detector.DefaultEngine()
	cfg, _ := config.Parse([]byte("auto_force_kyc_columns: true\n"))

	// 1. Format-Preserving Mode (--mode fpe): exact legacy column widths + deterministic + 100% idempotent!
	mFPE, err := New(eng, ModeFPE, "fpe-banking-secret-key-2026")
	if err != nil {
		t.Fatalf("New ModeFPE failed: %v", err)
	}
	mFPE.WithPolicy(cfg)

	nidASCII, c1 := mFPE.MaskString("30105150101234")
	nidArabic, c2 := mFPE.MaskString("٣٠١٠٥١٥٠١٠١٢٣٤")
	if c1 != 1 || c2 != 1 || nidASCII != nidArabic || len(nidASCII) != 14 || nidASCII[0] != '9' {
		t.Errorf("FPE NID mismatch: ascii=%q arabic=%q", nidASCII, nidArabic)
	}
	if leaks := eng.Scan(nidASCII); len(leaks) != 0 {
		t.Errorf("FPE NID re-triggered detector: %q -> %+v", nidASCII, leaks)
	}

	cardGrouped, _ := mFPE.MaskString("4532-0151-1283-0366")
	cardPlain, _ := mFPE.MaskString("4532015112830366")
	if len(cardGrouped) != 19 || !strings.HasPrefix(cardGrouped, "99") || len(cardPlain) != 16 || !strings.HasPrefix(cardPlain, "99") {
		t.Errorf("FPE card width/prefix unexpected: grouped=%q plain=%q", cardGrouped, cardPlain)
	}
	if detector.IsValidLuhn(cardPlain) || len(eng.Scan(cardGrouped+" "+cardPlain)) != 0 {
		t.Errorf("FPE card must be non-Luhn and idempotent: %q %q", cardGrouped, cardPlain)
	}

	mob1, _ := mFPE.MaskString("01012345678")
	mob2, _ := mFPE.MaskString("+20 10-1234-5678")
	if mob1 != mob2 || len(mob1) != 11 || !strings.HasPrefix(mob1, "019") || len(eng.Scan(mob1)) != 0 {
		t.Errorf("FPE Egyptian mobile failed: mob1=%q mob2=%q", mob1, mob2)
	}

	ssnFPE, _ := mFPE.MaskString("412-88-3921")
	if len(ssnFPE) != 11 || ssnFPE[0] != '9' || ssnFPE[3] != '-' || ssnFPE[6] != '-' || len(eng.Scan(ssnFPE)) != 0 {
		t.Errorf("FPE SSN failed: %q", ssnFPE)
	}

	emailFPE, _ := mFPE.MaskString("ahmed@nbk.com")
	if len(emailFPE) != 31 || !strings.HasSuffix(emailFPE, "@anon.invalid") || len(eng.Scan(emailFPE)) != 0 {
		t.Errorf("FPE compact email failed: %q (len=%d)", emailFPE, len(emailFPE))
	}

	// auto_force_kyc_columns in FPE produces compact F_<12hex>
	kycFPE, cntKYC := mFPE.MaskField("اسم_العميل", "أحمد جمعة")
	if cntKYC != 1 || !strings.HasPrefix(kycFPE, "F_") || len(kycFPE) != 14 {
		t.Errorf("FPE KYC force mask failed: %q", kycFPE)
	}

	// 2. Key Rotation (--key-id): distinct tokens + embedded version tag + validation
	mK1, _ := New(eng, ModeHMAC, "shared-secret-key")
	if _, err := mK1.WithKeyID("k1"); err != nil {
		t.Fatalf("WithKeyID k1 failed: %v", err)
	}
	mK2, _ := New(eng, ModeHMAC, "shared-secret-key")
	if _, err := mK2.WithKeyID("k2"); err != nil {
		t.Fatalf("WithKeyID k2 failed: %v", err)
	}
	if _, err := mK2.WithKeyID("bad key!"); err == nil {
		t.Errorf("expected error for invalid key-id with spaces/symbols")
	}
	if _, err := mK2.WithKeyID("this_key_id_is_way_too_long_123"); err == nil {
		t.Errorf("expected error for >16 char key-id")
	}

	t1, _ := mK1.MaskString("ahmed@nbk.com")
	t2, _ := mK2.MaskString("ahmed@nbk.com")
	if t1 == t2 || !strings.HasPrefix(t1, "u_k1_") || !strings.HasPrefix(t2, "u_k2_") {
		t.Errorf("key-id rotation tokens unexpected: t1=%q t2=%q", t1, t2)
	}
	if len(eng.Scan(t1+" "+t2)) != 0 {
		t.Errorf("key-id tokens re-triggered detector: %q %q", t1, t2)
	}

	// 3. Deterministic Row Subsetting (--sample N across CSV, JSONL, Text)
	mSub, _ := New(eng, ModeHMAC, "subset-key")
	mSub.WithSampleLimit(2)

	var csvOut bytes.Buffer
	stCSV, err := mSub.MaskCSV(strings.NewReader("id,email\n1,a@nbk.com\n2,b@nbk.com\n3,c@nbk.com\n4,d@nbk.com\n"), &csvOut)
	if err != nil || stCSV.RowsProcessed != 2 {
		t.Fatalf("MaskCSV subsetting failed: err=%v stats=%+v", err, stCSV)
	}
	var jsonOut bytes.Buffer
	stJSON, err := mSub.MaskJSONL(strings.NewReader("{\"e\":\"a@nbk.com\"}\n{\"e\":\"b@nbk.com\"}\n{\"e\":\"c@nbk.com\"}\n"), &jsonOut)
	if err != nil || stJSON.RowsProcessed != 2 {
		t.Fatalf("MaskJSONL subsetting failed: err=%v stats=%+v", err, stJSON)
	}
	var txtOut bytes.Buffer
	stTxt, err := mSub.MaskText(strings.NewReader("a@nbk.com\nb@nbk.com\nc@nbk.com\n"), &txtOut)
	if err != nil || stTxt.RowsProcessed != 2 {
		t.Fatalf("MaskText subsetting failed: err=%v stats=%+v", err, stTxt)
	}
}
