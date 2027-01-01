package masker

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"strings"
	"sync"

	"github.com/Ahmed-Gomaa1/piism/internal/detector"
	"github.com/capitalone/fpe/ff1"
)

// minFPEDigits enforces NIST SP 800-38G minimum domain size (radix^len >= 1,000,000).
// For radix 10 (decimal digits), 10^6 = 1,000,000, so inputs with fewer than 6 digits
// are refused by FF1 and safely fall back to 128-bit HMAC-SHA256.
const minFPEDigits = 6

type fpeEngine struct {
	mu      sync.Mutex
	aesKey  []byte
	ciphers map[string]ff1.Cipher
	secret  []byte
}

func newFPEEngine(secretKey []byte) *fpeEngine {
	mac := hmac.New(sha256.New, secretKey)
	mac.Write([]byte("piism-fpe-ff1-aes256-v1"))
	return &fpeEngine{
		aesKey:  mac.Sum(nil), // 32 bytes -> AES-256
		ciphers: make(map[string]ff1.Cipher),
		secret:  append([]byte(nil), secretKey...),
	}
}

func (f *fpeEngine) cipherForDomain(domain string) (ff1.Cipher, error) {
	if c, ok := f.ciphers[domain]; ok {
		return c, nil
	}
	tMac := hmac.New(sha256.New, f.secret)
	tMac.Write([]byte("piism-fpe-tweak:"))
	tMac.Write([]byte(domain))
	tweak := tMac.Sum(nil)[:8] // 8-byte domain-separated tweak

	c, err := ff1.NewCipher(10, 8, f.aesKey, tweak)
	if err != nil {
		return ff1.Cipher{}, fmt.Errorf("initializing NIST FF1 cipher: %w", err)
	}
	f.ciphers[domain] = c
	return c, nil
}

// encryptDigits applies audited NIST SP 800-38G FF1 (radix 10) to an ASCII digit string.
// Returns ("", false) if len(digits) < 6 (NIST domain < 1,000,000) or non-digit bytes exist.
func (f *fpeEngine) encryptDigits(domain string, digits string) (string, bool) {
	if len(digits) < minFPEDigits {
		return "", false
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return "", false
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	c, err := f.cipherForDomain(domain)
	if err != nil {
		return "", false
	}
	enc, err := c.Encrypt(digits)
	if err != nil || len(enc) != len(digits) {
		return "", false
	}
	return enc, true
}

// extractPureDigits returns ASCII digits if raw contains ONLY digits (ASCII or Eastern Arabic/Persian)
// plus optional spaces/hyphens, along with whether any non-digit separators were present.
func extractPureDigits(raw string) (string, bool) {
	norm := detector.NormalizeArabicDigits(strings.TrimSpace(raw))
	var b strings.Builder
	b.Grow(len(norm))
	for i := 0; i < len(norm); i++ {
		c := norm[i]
		if c >= '0' && c <= '9' {
			b.WriteByte(c)
		} else if c == '-' || c == ' ' {
			continue
		} else {
			return "", false
		}
	}
	return b.String(), b.Len() > 0
}

// reapplySeparators maps encrypted digits back into the separator template of raw
// (e.g., "4532-0151-1283-0366" + "8190442211993300" -> "8190-4422-1199-3300").
func reapplySeparators(template string, encDigits string) string {
	norm := detector.NormalizeArabicDigits(strings.TrimSpace(template))
	var b strings.Builder
	b.Grow(len(norm))
	di := 0
	for i := 0; i < len(norm); i++ {
		c := norm[i]
		if c >= '0' && c <= '9' {
			if di < len(encDigits) {
				b.WriteByte(encDigits[di])
				di++
			}
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// transformFPE applies format-preserving NIST FF1 encryption to numeric PII rules
// (PAN, Egyptian NID, SSN, Phone) while falling back to 128-bit HMAC-SHA256 for
// non-numeric PII/secrets (emails, SWIFT, AWS keys, JWTs, DB URIs, free text).
func (m *Masker) transformFPE(f detector.Finding) string {
	if m.fpe != nil {
		switch f.RuleID {
		case "PII001": // Card PAN (13-19 digits): preserve exact digit count & separators
			digits := normalizeForJoin("PII001", f.Value)
			if enc, ok := m.fpe.encryptDigits("PII001", digits); ok {
				return reapplySeparators(f.Value, enc)
			}
		case "PII004": // Egyptian National ID (14 digits, incl. Arabic ٠-٩): exact 14 ASCII digits (CHAR(14) safe)
			digits := normalizeForJoin("PII004", f.Value)
			if enc, ok := m.fpe.encryptDigits("PII004", digits); ok {
				return enc
			}
		case "PII010": // US SSN (9 digits): preserve XXX-XX-XXXX separator template
			if digits, ok := extractPureDigits(f.Value); ok {
				if enc, ok2 := m.fpe.encryptDigits("PII010", digits); ok2 {
					return reapplySeparators(f.Value, enc)
				}
			}
		case "PII005": // Phone: canonicalize to E.164 digits so +20 10 / 010 / ٠١٠ encrypt identically (JOIN-safe)
			canon := normalizeForJoin("PII005", f.Value)
			hasPlus := strings.HasPrefix(canon, "+")
			digits := strings.TrimPrefix(canon, "+")
			if enc, ok := m.fpe.encryptDigits("PII005", digits); ok {
				if hasPlus {
					return "+" + enc
				}
				return enc
			}
		}
	}

	// Non-numeric PII / secrets (emails, IBANs, SWIFT, API keys, IPs) or domains < 1,000,000
	// fall back safely to deterministic 128-bit HMAC-SHA256.
	norm := normalizeForJoin(f.RuleID, f.Value)
	digest := m.hmacHex(f.RuleID, norm)
	if m.policy != nil {
		if customPrefix := m.policy.MaskPrefixFor(f.RuleID); customPrefix != "" {
			return customPrefix + digest
		}
	}
	return formatPreservingToken(f.RuleID, digest)
}
