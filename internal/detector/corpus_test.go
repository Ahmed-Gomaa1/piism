package detector

import "testing"

// TestBankingSyntheticRegressionSuite is a 52-fixture synthetic regression suite covering
// Egyptian/MENA/EU banking formats (27 positive cases + 25 hard negatives).
// Note: Passing a synthetic regression suite guards against rule regressions; it is NOT a
// substitute for real-world precision/recall evaluation on production datasets.
func TestBankingSyntheticRegressionSuite(t *testing.T) {
	type corpusCase struct {
		name     string
		text     string
		wantRule string // "" means expected clean (negative case)
	}

	cases := []corpusCase{
		// --- 27 Positive Banking & Compliance Cases (Synthetic Fixtures) ---
		{"visa pan grouped", "Settlement card 4532-0151-1283-0366 approved", "PII001"},
		{"mastercard pan spaced", "POS charge 5425 2334 3010 9903 Cairo", "PII001"},
		{"egypt meeza pan 507803", "Meeza card 5078-0300-0000-0003 paid", "PII001"},
		{"saudi mada pan 9682", "Mada card 9682-0100-0000-0005 paid", "PII001"},
		{"egyptian iban compact", "Beneficiary EG380019000500000000263180002 NBE", "PII002"},
		{"saudi iban compact", "KSA transfer SA0380000000608010167519", "PII002"},
		{"german iban grouped", "SEPA wire DE89 3704 0044 0532 0130 00", "PII002"},
		{"uk iban compact", "FPS credit GB29NWBK60161331926819", "PII002"},
		{"corporate email", "Alert sent to ahmed.gomaa@nbk.com", "PII003"},
		{"mixed-case email", "KYC contact: Sara.Ali@Fintech.DE", "PII003"},
		{"egyptian nid 2001 cairo", "KYC ID 30105150101234 verified", "PII004"},
		{"egyptian nid 1995 menoufia", "Customer NID 29508201701234", "PII004"},
		{"egyptian nid born abroad 88", "Passport holder NID 30001018801234", "PII004"},
		{"egyptian mobile local compact", "OTP sent to 01012345678", "PII005"},
		{"egyptian mobile local hyphen", "Call back 011-2345-6789", "PII005"},
		{"egyptian mobile e164", "WhatsApp +20 12-3456-7890", "PII005"},
		{"saudi mobile e164", "Client phone +966 50 123 4567", "PII005"},
		{"uk mobile e164", "London desk +44 7911 123456", "PII005"},
		{"aws access key high entropy", "env AWS_ACCESS_KEY_ID=AKIA9F4K2M8P7Q3X5W2Z", "PII006"},
		{"jwt bearer token", "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "PII007"},
		{"stripe live key", "stripe=sk_live_9fK2mQp8xL4vN7wR3zT6", "PII008"},
		{"uk nino spaced", "HMRC ref AB 12 34 56 C", "PII009"},
		{"us ssn valid", "FATCA W-9 TIN 412-88-3921", "PII010"},
		{"egyptian swift bic nbe", "Correspondent BIC NBEGEGCXXXX", "PII011"},
		{"german swift bic", "Route via DEUTDEFF500", "PII011"},
		{"pem private key header", "-----BEGIN RSA PRIVATE KEY-----", "PII012"},
		{"postgres credential uri", "postgres://etl_ro:S3cur3BankPass99@db.core.bank.eg:5432/aml", "PII013"},

		// --- 25 Hard Negative Cases (Expected 0 Findings) ---
		{"non-luhn 16-digit swift ref", "SWIFT Ref 9999888877776661 settled", ""},
		{"all-zero card placeholder", "Mask test 0000-0000-0000-0000 ignored", ""},
		{"short 10-digit order id", "Order ID 1234567890 completed", ""},
		{"bad checksum german iban", "Invalid DE90 3704 0044 0532 0130 00", ""},
		{"truncated egyptian iban", "Bad EG380019000500000000263180", ""},
		{"already masked email .invalid", "user=u_394674f509aa11bb22cc33dd44ee55ff@anon.invalid", ""},
		{"rfc example.com email", "docs@example.com placeholder", ""},
		{"egyptian nid invalid month 19", "Batch 30119150101234", ""},
		{"egyptian nid feb 30", "Batch 30102300101234", ""},
		{"egyptian nid invalid gov 77", "Batch 30105157701234", ""},
		{"egyptian nid century 9", "Batch 90105150101234", ""},
		{"aws example doc key", "AKIAIOSFODNN7EXAMPLE", ""},
		{"uk nino forbidden GB prefix", "Ref GB 12 34 56 C", ""},
		{"uk nino forbidden ZZ prefix", "Ref ZZ123456A", ""},
		{"us ssn invalid area 666", "Code 666-12-3456", ""},
		{"us ssn advertising dummy", "Sample 123-45-6789", ""},
		{"english uppercase CUSTOMER", "Table CUSTOMER updated", ""},
		{"english uppercase DATABASE", "Schema DATABASE migrated", ""},
		{"english uppercase TRANSFER", "Status TRANSFER complete", ""},
		{"private lan ip 192.168", "Gateway 192.168.1.25", ""},
		{"private lan ip 10.x", "Pod 10.24.0.15 healthy", ""},
		{"loopback ip", "Local 127.0.0.1:5432", ""},
		{"rfc 5737 doc ip", "Docs 192.0.2.42", ""},
		{"placeholder db password", "postgres://user:changeme@localhost:5432/test", ""},
		{"already pseudonymized 128-bit tokens", "CARD_0123456789abcdef0123456789abcdef IBAN_fedcba9876543210fedcba9876543210 FIELD_abcdef0123456789abcdef0123456789", ""},
	}

	eng := DefaultEngine()
	var tp, fp, fn, tn int

	for _, tc := range cases {
		findings := eng.Scan(tc.text)
		if tc.wantRule != "" {
			matchedWant := false
			extraWrong := false
			for _, f := range findings {
				if f.RuleID == tc.wantRule {
					matchedWant = true
				} else {
					extraWrong = true
				}
			}
			if matchedWant {
				tp++
			} else {
				fn++
				t.Errorf("[FN] %s: expected %s in %q, got %+v", tc.name, tc.wantRule, tc.text, findings)
			}
			if extraWrong {
				fp++
				t.Errorf("[FP] %s: unexpected extra rule(s) in %q: %+v", tc.name, tc.text, findings)
			}
		} else {
			if len(findings) == 0 {
				tn++
			} else {
				fp += len(findings)
				t.Errorf("[FP] %s: expected 0 findings in %q, got %+v", tc.name, tc.text, findings)
			}
		}
	}

	t.Logf("Synthetic Banking Regression Suite (N=%d): matched=%d/%d clean=%d/%d FP=%d FN=%d",
		len(cases), tp, tp+fn, tn, tn+fp, fp, fn)
}
