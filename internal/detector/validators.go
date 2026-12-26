package detector

import (
	"math"
	"strings"
	"time"
	"unicode"
)

// ibanCountryLengths maps ISO 3166-1 alpha-2 country codes (EU + UK + MENA)
// to their exact official IBAN character lengths.
var ibanCountryLengths = map[string]int{
	// MENA / GCC
	"EG": 29, // Egypt
	"SA": 24, // Saudi Arabia
	"AE": 23, // UAE
	"KW": 30, // Kuwait
	"QA": 29, // Qatar
	"BH": 22, // Bahrain
	"JO": 30, // Jordan
	"LB": 28, // Lebanon
	"TN": 24, // Tunisia
	// Europe / UK
	"DE": 22, // Germany
	"GB": 22, // United Kingdom
	"FR": 27, // France
	"NL": 18, // Netherlands
	"ES": 24, // Spain
	"IT": 27, // Italy
	"CH": 21, // Switzerland
	"IE": 22, // Ireland
	"BE": 16, // Belgium
	"AT": 20, // Austria
	"SE": 24, // Sweden
	"PL": 28, // Poland
	"PT": 25, // Portugal
	"LU": 20, // Luxembourg
	"DK": 18, // Denmark
	"NO": 15, // Norway
	"FI": 18, // Finland
}

// validEgyptianGovCodes lists official Egyptian civil registry governorate codes.
var validEgyptianGovCodes = map[string]bool{
	"01": true, "02": true, "03": true, "04": true,
	"11": true, "12": true, "13": true, "14": true,
	"15": true, "16": true, "17": true, "18": true,
	"19": true, "21": true, "22": true, "23": true,
	"24": true, "25": true, "26": true, "27": true,
	"28": true, "29": true, "31": true, "32": true,
	"33": true, "34": true, "35": true, "88": true, // 88 = born abroad
}

// IsValidLuhn verifies a credit/debit card PAN using the Luhn (mod-10) algorithm.
// Spaces and hyphens are stripped before verification.
func IsValidLuhn(raw string) bool {
	var digits []int
	for _, r := range raw {
		if r == ' ' || r == '-' {
			continue
		}
		if r < '0' || r > '9' {
			return false
		}
		digits = append(digits, int(r-'0'))
	}

	// ISO/IEC 7812 card numbers are between 13 and 19 digits.
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}

	// Reject all-same digits like 0000-0000-0000-0000 (passes Luhn mathematically, never a real card).
	allSame := true
	for i := 1; i < len(digits); i++ {
		if digits[i] != digits[0] {
			allSame = false
			break
		}
	}
	if allSame {
		return false
	}

	sum := 0
	doubleNext := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := digits[i]
		if doubleNext {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		doubleNext = !doubleNext
	}
	return sum%10 == 0
}

// IsValidIBAN verifies an International Bank Account Number using:
//  1. Official country length check (EU + UK + MENA).
//  2. ISO 7064 MOD-97 checksum computed in O(N) time with O(1) memory (no big.Int needed).
func IsValidIBAN(raw string) bool {
	cleaned := strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(raw, " ", ""), "-", ""))
	if len(cleaned) < 15 || len(cleaned) > 34 {
		return false
	}

	country := cleaned[:2]
	expectedLen, knownCountry := ibanCountryLengths[country]
	if !knownCountry || len(cleaned) != expectedLen {
		return false
	}

	// Check digits (positions 2..3) must be numeric.
	if cleaned[2] < '0' || cleaned[2] > '9' || cleaned[3] < '0' || cleaned[3] > '9' {
		return false
	}

	// ISO 7064 step: move first 4 chars to the end, expand letters A=10..Z=35, compute mod 97.
	rearranged := cleaned[4:] + cleaned[:4]
	remainder := 0
	for _, r := range rearranged {
		switch {
		case r >= '0' && r <= '9':
			remainder = (remainder*10 + int(r-'0')) % 97
		case r >= 'A' && r <= 'Z':
			val := int(r-'A') + 10 // 10..35 (always 2 decimal digits)
			remainder = (remainder*100 + val) % 97
		default:
			return false
		}
	}
	return remainder == 1
}

// IsValidEgyptianNID validates a 14-digit Egyptian National ID:
//   - Digit 1: century ('2' = 1900s, '3' = 2000s)
//   - Digits 2..7: real calendar birth date (YYMMDD)
//   - Digits 8..9: valid Egyptian civil registry governorate code
func IsValidEgyptianNID(raw string) bool {
	if len(raw) != 14 {
		return false
	}
	for _, r := range raw {
		if r < '0' || r > '9' {
			return false
		}
	}

	centuryBase := 0
	switch raw[0] {
	case '2':
		centuryBase = 1900
	case '3':
		centuryBase = 2000
	default:
		return false
	}

	yy := int(raw[1]-'0')*10 + int(raw[2]-'0')
	mm := int(raw[3]-'0')*10 + int(raw[4]-'0')
	dd := int(raw[5]-'0')*10 + int(raw[6]-'0')
	year := centuryBase + yy

	// Reject impossible calendar dates (e.g. Feb 30 or month 15) and future birth years.
	if mm < 1 || mm > 12 || dd < 1 || dd > 31 {
		return false
	}
	birthDate := time.Date(year, time.Month(mm), dd, 0, 0, 0, 0, time.UTC)
	if birthDate.Year() != year || int(birthDate.Month()) != mm || birthDate.Day() != dd {
		return false
	}
	if birthDate.After(time.Now().UTC()) {
		return false
	}

	govCode := raw[7:9]
	return validEgyptianGovCodes[govCode]
}

// ShannonEntropy computes the information entropy (bits per character) of s:
// H(X) = -sum(p(x) * log2(p(x))).
// Higher values (>= 3.5..4.2) indicate cryptographically random tokens/secrets
// rather than ordinary English words or repeated placeholder characters.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	counts := make(map[rune]int)
	total := 0
	for _, r := range s {
		counts[r]++
		total++
	}

	entropy := 0.0
	fTotal := float64(total)
	for _, c := range counts {
		p := float64(c) / fTotal
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// IsLikelyRealSecret filters out low-entropy placeholders (e.g., "00000000", "EXAMPLE", "xxxxxxxx").
func IsLikelyRealSecret(token string, minEntropy float64) bool {
	upper := strings.ToUpper(token)
	if strings.Contains(upper, "EXAMPLE") || strings.Contains(upper, "DUMMY") || strings.Contains(upper, "PLACEHOLDER") {
		return false
	}
	// Require a mix of letters and digits (or punctuation) so plain words don't trigger.
	hasLetter, hasDigit := false, false
	for _, r := range token {
		if unicode.IsLetter(r) {
			hasLetter = true
		} else if unicode.IsDigit(r) {
			hasDigit = true
		}
	}
	if !hasLetter || !hasDigit {
		return false
	}
	return ShannonEntropy(token) >= minEntropy
}
