package masker

import (
	"strings"
	"sync"
	"testing"

	"github.com/Ahmed-Gomaa1/piism/internal/config"
	"github.com/Ahmed-Gomaa1/piism/internal/detector"
)

func TestModeFPENISTFF1FormatPreservingAndJoinSafe(t *testing.T) {
	eng := detector.DefaultEngine()
	m, err := New(eng, ModeFPE, "v010-fpe-bank-secret-key")
	if err != nil {
		t.Fatalf("New(ModeFPE) failed: %v", err)
	}
	if _, err := New(eng, ModeFPE, ""); err == nil {
		t.Fatalf("expected error when secret key is empty in fpe mode")
	}

	// 1. Egyptian NID (CHAR(14) safe) & Eastern Arabic digit JOIN-safety.
	nidASCII, c1 := m.MaskString("30105150101234")
	nidArabic, c2 := m.MaskString("٣٠١٠٥١٥٠١٠١٢٣٤")
	if c1 != 1 || c2 != 1 {
		t.Fatalf("expected 1 masked NID each, got %d and %d", c1, c2)
	}
	if len(nidASCII) != 14 {
		t.Fatalf("expected exact 14-char FPE NID for CHAR(14), got %q (len=%d)", nidASCII, len(nidASCII))
	}
	if nidASCII == "30105150101234" {
		t.Fatalf("FPE NID must not equal plaintext")
	}
	for i := 0; i < len(nidASCII); i++ {
		if nidASCII[i] < '0' || nidASCII[i] > '9' {
			t.Fatalf("FPE NID must be pure ASCII digits, got %q", nidASCII)
		}
	}
	if nidASCII != nidArabic {
		t.Fatalf("FPE JOIN break: ASCII NID %q != Arabic NID %q", nidASCII, nidArabic)
	}

	// 2. Card PAN: preserves grouping & length, canonical digits match across separators.
	panDash, _ := m.MaskString("4532-0151-1283-0366")
	panPlain, _ := m.MaskString("4532015112830366")
	if len(panDash) != 19 || panDash[4] != '-' || panDash[9] != '-' || panDash[14] != '-' {
		t.Fatalf("expected 4-4-4-4 hyphenated FPE PAN, got %q", panDash)
	}
	if len(panPlain) != 16 || strings.ReplaceAll(panDash, "-", "") != panPlain {
		t.Fatalf("expected canonical FPE PAN digits to match across separators: %q vs %q", panDash, panPlain)
	}

	// 3. US SSN preserves XXX-XX-XXXX separator format.
	ssnOut, cnt := m.MaskString("SSN 241-58-9134")
	if cnt != 1 || len(ssnOut) != len("SSN 241-58-9134") || ssnOut == "SSN 241-58-9134" {
		t.Fatalf("unexpected FPE SSN output: %q (cnt=%d)", ssnOut, cnt)
	}

	// 4. Phone JOIN-safety across local, E.164, and Eastern Arabic formats.
	p1, _ := m.MaskString("01012345678")
	p2, _ := m.MaskString("+20 10-1234-5678")
	p3, _ := m.MaskString("٠١٠١٢٣٤٥٦٧٨")
	if p1 != p2 || p1 != p3 || !strings.HasPrefix(p1, "+") || len(p1) != 13 {
		t.Fatalf("expected identical +<12 digits> FPE phone across variants, got %q, %q, %q", p1, p2, p3)
	}

	// 5. NIST minimum domain (< 6 digits -> < 1,000,000) MUST NOT use FF1; falls back to HMAC FIELD_.
	cfg, err := config.Parse([]byte("force_mask_columns:\n  - short_pin\n  - account_no\n  - customer_name\n"))
	if err != nil {
		t.Fatal(err)
	}
	m.WithPolicy(cfg)

	shortOut, _ := m.MaskField("short_pin", "12345") // 5 digits < 6 -> MUST fall back to FIELD_ HMAC!
	if !strings.HasPrefix(shortOut, "FIELD_") {
		t.Errorf("expected <6 digit numeric field to refuse FF1 and fall back to FIELD_ HMAC, got %q", shortOut)
	}

	acctOut, _ := m.MaskField("account_no", "30105150101234") // 14 digits >= 6 -> FF1 under FORCE domain
	if len(acctOut) != 14 || acctOut == "30105150101234" {
		t.Errorf("expected 14-digit FF1 for numeric force_mask_column, got %q", acctOut)
	}
	// Domain separation: FORCE domain must produce a different ciphertext than PII004 for the same 14 digits.
	if acctOut == nidASCII {
		t.Errorf("expected domain separation between PII004 and FORCE FPE tweaks, both produced %q", acctOut)
	}

	// 6. Non-numeric PII (email & customer_name) falls back safely to 128-bit HMAC.
	emailOut, _ := m.MaskString("ahmed@nbk.com")
	if !strings.HasSuffix(emailOut, "@anon.invalid") {
		t.Errorf("expected email HMAC fallback in fpe mode, got %q", emailOut)
	}
	nameOut, _ := m.MaskField("customer_name", "Ahmed Gomaa")
	if !strings.HasPrefix(nameOut, "FIELD_") {
		t.Errorf("expected text KYC HMAC fallback in fpe mode, got %q", nameOut)
	}

	// 7. Concurrency safety under -race.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				got, _ := m.MaskString("30105150101234")
				if got != nidASCII {
					t.Errorf("concurrent FPE mismatch: %q != %q", got, nidASCII)
				}
			}
		}()
	}
	wg.Wait()
}
