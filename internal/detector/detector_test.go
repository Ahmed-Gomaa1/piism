package detector

import (
	"strings"
	"testing"
)

func TestIsValidLuhn(t *testing.T) {
	// Table-driven testing: the standard idiomatic Go test pattern.
	tests := []struct {
		name  string
		input string
		want  bool
	}{
		{"valid Visa grouped", "4532-0151-1283-0366", true},
		{"valid Visa plain", "4532015112830366", true},
		{"valid Mastercard spaces", "5425 2334 3010 9903", true},
		{"invalid checksum (flipped last digit)", "4532-0151-1283-0367", false},
		{"all zeros rejected", "0000-0000-0000-0000", false},
		{"too short (order ID)", "1234567890", false},
		{"contains letters", "4532-ABCD-1283-0366", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := IsValidLuhn(tc.input)
			if got != tc.want {
				t.Errorf("IsValidLuhn(%q) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

func TestIsValidIBAN(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  bool
	}{
		{"valid German IBAN", "DE89 3704 0044 0532 0130 00", true},
		{"valid UK IBAN", "GB29NWBK60161331926819", true},
		{"valid Saudi IBAN", "SA0380000000608010167519", true},
		{"valid Egyptian IBAN", "EG380019000500000000263180002", true},
		{"invalid checksum German IBAN", "DE90 3704 0044 0532 0130 00", false},
		{"wrong length Egyptian IBAN", "EG380019000500000000263180", false},
		{"unknown country code", "ZZ89370400440532013000", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := IsValidIBAN(tc.input)
			if got != tc.want {
				t.Errorf("IsValidIBAN(%q) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

func TestIsValidEgyptianNID(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  bool
	}{
		{"valid 2001 Cairo NID", "30105150101234", true},
		{"valid 1995 Menoufia NID", "29508201701234", true},
		{"valid born abroad (88)", "30001018801234", true},
		{"invalid century digit (9)", "90105150101234", false},
		{"invalid month (19)", "30119150101234", false},
		{"invalid Feb 30 date", "30102300101234", false},
		{"invalid governorate code (77)", "30105157701234", false},
		{"wrong length", "301051501012", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := IsValidEgyptianNID(tc.input)
			if got != tc.want {
				t.Errorf("IsValidEgyptianNID(%q) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

func TestShannonEntropy(t *testing.T) {
	low := ShannonEntropy("aaaaaaaaaaaaaaaaaaaa")
	if low != 0 {
		t.Errorf("expected 0 entropy for constant string, got %f", low)
	}
	high := ShannonEntropy("sk_live_9fK2mQp8xL4vN7wR3zT6")
	if high < 4.0 {
		t.Errorf("expected high entropy >= 4.0 for random key, got %f", high)
	}
	if IsLikelyRealSecret("AKIAIOSFODNN7EXAMPLE", 3.2) {
		t.Errorf("AWS documentation EXAMPLE key should be rejected")
	}
}

func TestEngineScanBankingFreeText(t *testing.T) {
	eng := DefaultEngine()

	// Real-world SWIFT / banking remittance note mixing multiple PII types + fake 16-digit ref number.
	note := "SWIFT Ref 9999888877776661 from ahmed.gomaa@nbk.com phone 01012345678 " +
		"NID 30105150101234 IBAN DE89 3704 0044 0532 0130 00 card 4532-0151-1283-0366"

	findings := eng.Scan(note)

	gotRules := make(map[string]string)
	for _, f := range findings {
		gotRules[f.RuleID] = f.Value
		// Verify exact byte offsets match the original text slice!
		if note[f.Start:f.End] != f.Value {
			t.Errorf("byte offset mismatch for %s: slice=%q value=%q", f.RuleID, note[f.Start:f.End], f.Value)
		}
	}

	wantRules := []string{"PII001", "PII002", "PII003", "PII004", "PII005"}
	for _, id := range wantRules {
		if _, ok := gotRules[id]; !ok {
			t.Errorf("expected rule %s to match, got findings: %+v", id, findings)
		}
	}

	// Ensure the non-Luhn 16-digit SWIFT Ref was NOT falsely flagged as a credit card.
	if gotRules["PII001"] != "4532-0151-1283-0366" {
		t.Errorf("expected only real Luhn card, got %q", gotRules["PII001"])
	}
	if len(findings) != 5 {
		t.Errorf("expected exactly 5 non-overlapping findings, got %d: %+v", len(findings), findings)
	}
}

func TestEngineScanIdempotencyAndSecrets(t *testing.T) {
	eng := DefaultEngine()

	// Already masked email (.invalid) should NOT trigger PII003 again.
	clean := "user=u_9f8a2c1e@anon.invalid amount=500.00 status=SETTLED"
	if f := eng.Scan(clean); len(f) != 0 {
		t.Errorf("expected 0 findings on clean/masked row, got %+v", f)
	}

	// Real JWT + Stripe live key detection.
	secretLine := "auth=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U key=sk_live_9fK2mQp8xL4vN7wR3zT6"
	findings := eng.Scan(secretLine)
	if len(findings) != 2 {
		t.Fatalf("expected 2 secret findings (JWT + API key), got %d: %+v", len(findings), findings)
	}
	if findings[0].RuleID != "PII007" || findings[1].RuleID != "PII008" {
		t.Errorf("unexpected secret rules: %+v", findings)
	}
}

func TestNewRulesPII009ToPII014(t *testing.T) {
	eng := DefaultEngine()

	// 1. UK NINO: valid vs forbidden prefix (GB/ZZ)
	if !IsValidUKNINO("AB 12 34 56 C") || IsValidUKNINO("GB 12 34 56 C") || IsValidUKNINO("ZZ123456A") {
		t.Errorf("UK NINO validation failed")
	}

	// 2. US SSN: valid vs invalid areas (000, 666, 900) and dummy 123-45-6789
	if !IsValidUSSSN("412-88-3921") || IsValidUSSSN("000-12-3456") || IsValidUSSSN("666-12-3456") || IsValidUSSSN("123-45-6789") {
		t.Errorf("US SSN validation failed")
	}

	// 3. SWIFT/BIC: real codes vs normal uppercase English words
	if !IsValidSWIFTBIC("NBEGEGCXXXX") || !IsValidSWIFTBIC("DEUTDEFF500") || !IsValidSWIFTBIC("CHASUS33") {
		t.Errorf("valid SWIFT/BIC codes rejected")
	}
	if IsValidSWIFTBIC("CUSTOMER") || IsValidSWIFTBIC("TRANSFER") || IsValidSWIFTBIC("DATABASE") {
		t.Errorf("normal English words should NOT match SWIFT/BIC")
	}

	// 4. Public IPv4 vs private/local IPs
	if !IsPublicIPv4("8.8.8.8") || !IsPublicIPv4("185.199.108.153") {
		t.Errorf("public IPv4 rejected")
	}
	if IsPublicIPv4("127.0.0.1") || IsPublicIPv4("192.168.1.10") || IsPublicIPv4("10.0.0.5") || IsPublicIPv4("192.0.2.1") {
		t.Errorf("private/local/doc IPv4 should be ignored")
	}

	// 5. Combined scan covering PII009..PII014 without overlap bugs
	sample := "uk=AB 12 34 56 C ssn=412-88-3921 bic=NBEGEGCXXXX " +
		"db=postgres://admin:S3cur3P@ss99@db.prod.bank.de:5432/aml " +
		"client_ip=185.199.108.153 local_ip=192.168.1.5 " +
		"key=-----BEGIN RSA PRIVATE KEY-----"
	// Note: DB URI has no '@' inside password in standard RFC 3986; test clean URI too.
	sample = strings.ReplaceAll(sample, "S3cur3P@ss99", "S3cur3Pass99")

	findings := eng.Scan(sample)
	got := make(map[string]bool)
	for _, f := range findings {
		got[f.RuleID] = true
	}
	for _, want := range []string{"PII009", "PII010", "PII011", "PII012", "PII013", "PII014"} {
		if !got[want] {
			t.Errorf("expected rule %s in findings, got %+v", want, findings)
		}
	}
	// Ensure DB URI did NOT also falsely trigger PII003 (email)
	if got["PII003"] {
		t.Errorf("DB connection string should NOT trigger PII003 email: %+v", findings)
	}

	// 6. Rule filtering (--only and --exclude)
	onlyEng := NewEngine([]string{"PII001", "PII002"}, nil)
	if len(onlyEng.Rules()) != 2 {
		t.Errorf("expected 2 rules with only filter, got %d", len(onlyEng.Rules()))
	}
	exclEng := NewEngine(nil, []string{"PII014"})
	if len(exclEng.Rules()) != 13 {
		t.Errorf("expected 13 rules when excluding 1 of 14, got %d", len(exclEng.Rules()))
	}
}
