package detector

import (
	"strings"
	"testing"
)

func TestV09AdversarialPrecisionAndRecallHardening(t *testing.T) {
	eng := DefaultEngine()

	// 1. H1: Real 8-char alphabetic Egyptian/GCC/EU SWIFT/BIC codes MUST be detected (upper & lower),
	//    while non-bank words+years and dev prefixes MUST NOT false-positive.
	validBICs := []string{
		"NBEGEGCX", "CIBEEGCX", "RJHISARI", "EBILAEAD", "QNBAQAQA", "DEUTDEFF",
		"BMISEGCX", "ARABEGCA", "BNPAFRPP", "UBSWCHZH", "nbegegcx", "cibeegcx", "deutdeff500",
	}
	for _, bic := range validBICs {
		findings := eng.Scan("Correspondent BIC " + bic + " settled")
		if len(findings) != 1 || findings[0].RuleID != "PII011" {
			t.Errorf("H1: expected PII011 for real BIC %q, got %+v", bic, findings)
		}
	}

	fakeBICs := []string{
		"PROCESS2026", "ADDRESS2026", "SUCCESS2026", "REQUEST2026",
		"PRODUS20", "TESTDE21", "CUSTOMER", "DATABASE", "DELIVERY", "SECURITY", "Address2026",
	}
	for _, word := range fakeBICs {
		findings := eng.Scan("Status " + word + " complete")
		if len(findings) != 0 {
			t.Errorf("H1: unexpected FP on %q: %+v", word, findings)
		}
	}

	// 2. H2: Lowercase IBAN and UK NINO MUST be detected.
	if f := eng.Scan("iban=eg380019000500000000263180002"); len(f) != 1 || f[0].RuleID != "PII002" {
		t.Errorf("H2: expected lowercase IBAN match, got %+v", f)
	}
	if f := eng.Scan("nino=ab 12 34 56 c"); len(f) != 1 || f[0].RuleID != "PII009" {
		t.Errorf("H2: expected lowercase UK NINO match, got %+v", f)
	}

	// 3. H3: Egyptian phone variants (0020, +20 (0)10, +20 010, 0100-123-4567) MUST match;
	//    foo+12345678901 and 01234567890 MUST NOT match.
	validPhones := []string{
		"Call 0020 10-1234-5678 now",
		"Call +20 010 1234 5678 now",
		"Call +20 (0)10 1234 5678 now",
		"Call 0100-123-4567 now",
	}
	for _, s := range validPhones {
		if f := eng.Scan(s); len(f) != 1 || f[0].RuleID != "PII005" {
			t.Errorf("H3: expected PII005 on %q, got %+v", s, f)
		}
	}
	fakePhones := []string{
		"token foo+12345678901 bar",
		"seq 01234567890 test",
		"zeros 01000000000 test",
	}
	for _, s := range fakePhones {
		if f := eng.Scan(s); len(f) != 0 {
			t.Errorf("H3: unexpected phone FP on %q: %+v", s, f)
		}
	}

	// 4. H4: Software versions, OIDs, CGNAT, RFC 2544, Class E MUST NOT match PII014.
	fakeIPs := []string{
		"Apache 2.4.58.1",
		"Java 17.0.8.1",
		"OpenSSL v3.0.13.1",
		"OID 1.3.6.1.4.1",
		"Tailscale 100.64.1.5",
		"Bench 198.18.0.1",
		"Reserved 240.0.0.1",
		"Leading 01.02.03.04",
	}
	for _, s := range fakeIPs {
		if f := eng.Scan(s); len(f) != 0 {
			t.Errorf("H4: unexpected IPv4 FP on %q: %+v", s, f)
		}
	}
	if f := eng.Scan("client_ip=185.199.108.153"); len(f) != 1 || f[0].RuleID != "PII014" {
		t.Errorf("H4: expected real public IP match, got %+v", f)
	}

	// 5. H5: Redis password-only, base64 '/' password, and realistic password containing "Secret".
	validDBURIs := []string{
		"redis://:Pass123@host:6379/0",
		"postgres://etl:ab/cd+ef=@db.bank.eg:5432/aml",
		"postgres://etl:ProdSecretBank99@db.bank.eg:5432/aml",
	}
	for _, uri := range validDBURIs {
		if f := eng.Scan(uri); len(f) != 1 || f[0].RuleID != "PII013" {
			t.Errorf("H5: expected PII013 on %q, got %+v", uri, f)
		}
	}

	// 6. C2: Full multi-line PEM private key block (including ENCRYPTED PRIVATE KEY) matched as single span.
	pem := "prefix\n-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIFDjBABgkqhkiG9w0BBQ0wMzAbBgkqhkiG9w0BBQwwDgQI\n-----END ENCRYPTED PRIVATE KEY-----\nsuffix"
	pemFindings := eng.Scan(pem)
	if len(pemFindings) != 1 || pemFindings[0].RuleID != "PII012" {
		t.Fatalf("C2: expected 1 full-block PII012 finding, got %+v", pemFindings)
	}
	if !strings.Contains(pemFindings[0].Value, "MIIFDjBABgkqhkiG9w0BBQ0wMzAbBgkqhkiG9w0BBQwwDgQI") {
		t.Errorf("C2: PEM finding missed key body: %q", pemFindings[0].Value)
	}

	// 7. Ground truth fixes: Woolworth dummy SSN 219-09-9999 & git@github.com:org/repo rejected.
	if f := eng.Scan("Dummy SSN 219-09-9999 and git@github.com:Ahmed-Gomaa1/piism.git"); len(f) != 0 {
		t.Errorf("expected 0 FPs on Woolworth SSN & git SSH remote, got %+v", f)
	}

	// 8. Round-2 QA Audit Hardening:
	// H3: Grouped exact-multiple-of-4 IBAN followed by amount/word + alphanumeric trailing group.
	for _, s := range []string{
		"Transfer to SA03 8000 0000 6080 1016 7519 500 SAR",
		"Wire SA03 8000 0000 6080 1016 7519 PAID today",
		"IBAN CH93 0076 2011 6238 5295 7 settled",
	} {
		f := eng.Scan(s)
		if len(f) != 1 || f[0].RuleID != "PII002" {
			t.Errorf("H3: expected PII002 on %q, got %+v", s, f)
		}
	}

	// H4: Kuwait (+965), Qatar (+974), US parens (+1 (555)), and hyphenated invalid IBAN guard.
	for _, s := range []string{"+965 9912 3456", "+974 5512 3456", "+1 (555) 234-5678"} {
		if f := eng.Scan("Contact " + s); len(f) != 1 || f[0].RuleID != "PII005" {
			t.Errorf("H4: expected PII005 on %q, got %+v", s, f)
		}
	}
	if f := eng.Scan("Invalid DE90-3704-0044-0532-0130-00"); len(f) != 0 {
		t.Errorf("H4: hyphenated invalid IBAN triggered phone FP: %+v", f)
	}

	// H5: Passwordless DB URIs must NOT cross '@' or host:port into PII013 SECRET.
	if f := eng.Scan("replica1=postgres://ro@db1:5432/app,replica2=postgres://ro@db2:5432/app"); len(f) != 0 {
		t.Errorf("H5: passwordless DB URIs triggered FP: %+v", f)
	}
	if f := eng.Scan("postgres://db.internal:5432/app?contact=alice@corp.com"); len(f) != 1 || f[0].RuleID != "PII003" {
		t.Errorf("H5: expected only email PII003 (not PII013), got %+v", f)
	}

	// H6: Standard OpenPGP private key block.
	pgp := "-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG\n\nlQOYBGN1234567890==\n-----END PGP PRIVATE KEY BLOCK-----"
	if f := eng.Scan(pgp); len(f) != 1 || f[0].RuleID != "PII012" || !strings.Contains(f[0].Value, "lQOYBGN1234567890==") {
		t.Errorf("H6: expected full PGP PRIVATE KEY BLOCK match, got %+v", f)
	}

	// M3: Lowercase English words ("reassess", "nonlegal") and dev/banking stems ("branch20", "credit24") rejected.
	for _, w := range []string{"reassess", "nonlegal", "branch20", "credit24", "profit24", "commit24", "express0001"} {
		if f := eng.Scan("Status " + w + " ok"); len(f) != 0 {
			t.Errorf("M3: unexpected SWIFT FP on %q: %+v", w, f)
		}
	}

	// M4: Sentence-final public IPv4 and syslog service prefix MUST match.
	for _, s := range []string{"Client connected from 185.199.108.153.", "nginx: 185.199.108.153 GET /"} {
		if f := eng.Scan(s); len(f) != 1 || f[0].RuleID != "PII014" {
			t.Errorf("M4: expected real public IPv4 match on %q, got %+v", s, f)
		}
	}

	// 9. Real-World Public Dataset Audit Hardening (discovered on 16 HF/Loghub datasets):
	realWorldFPs := []string{
		"Package_for_KB3121255~31bf3856ad364e35~amd64~~6.1.1.0",  // Windows CBS version
		"Verification succeeded for blk_-4980916519894289629",    // Hadoop HDFS negative int64 block ID
		"payments due: 2692 1577 1040 55 20 total",               // Space-separated financial table row
		"ratio 1/85 = 0.01176470588 rounded",                     // Floating-point decimal mimicking 011 phone
		"timestamp 20211012113022 archived",                      // 14-digit YYYYMMDDHHMMSS mimicking 1902 Egyptian NID
		"broadest grandest immodest dimitris lebedeff in emails", // Lowercase prose/surname SWIFT hubs
		"mongodb+srv://username:password@cluster0.mongodb.net/db", // Dummy DB password must NOT trigger email PII003
		"welcome3 oxalate1 countries10 proxies4 margins4",        // Lowercase code/medical identifiers must NOT trigger SWIFT
		"uuid a1b2c3d4-0034-4303-8417-9f8e7d6c5b4a",              // UUID chunk must NOT trigger 0034 phone
		"clause 7.8.9.10 version 2.0.0.1 index 6.3.4.5",          // Small-int dotted clauses/versions must NOT trigger IPv4
		"genetics rs123456 A and code mb123456-a",                // SNP ID and dashed lowercase code must NOT trigger UK NINO
		"plate_z=2.2447565680208807 ax=-14.27602052598771",       // IEEE-754 float64 fractional digits must NOT trigger PII001/PII004
		"score: 0.5024955868721008 bbox 0.2558139534883721",      // ML softmax score & YOLO bbox floats must NOT trigger PII001
		"scientific 2447565680208807e-05 and 4532015112830366.5", // Scientific/decimal floats must NOT trigger PII001
		"clandestine and reassessing executive orders",           // 11-char lowercase prose matching DEST/SESS hubs must NOT trigger PII011
	}
	for _, s := range realWorldFPs {
		if f := eng.Scan(s); len(f) != 0 {
			t.Errorf("Real-world public audit FP still firing on %q: %+v", s, f)
		}
	}

	// Ensure sentence-final card PAN & Egyptian NID still match despite trailing period.
	if f := eng.Scan("Paid with 4532-0151-1283-0366."); len(f) != 1 || f[0].RuleID != "PII001" {
		t.Errorf("v0.9.2: sentence-final card PAN must still match, got %+v", f)
	}
	if f := eng.Scan("NID is 29508201701234."); len(f) != 1 || f[0].RuleID != "PII004" {
		t.Errorf("v0.9.2: sentence-final Egyptian NID must still match, got %+v", f)
	}
}
