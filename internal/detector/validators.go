package detector

import (
	"math"
	"net"
	"strconv"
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

// IsValidCardPAN verifies a payment card PAN using both:
//  1. Official ISO/IEC 7812 IIN/BIN network prefix & length rules (Visa, Mastercard, Amex,
//     Discover, UnionPay, JCB, Diners Club, Maestro, Egypt Meeza 5078, and Saudi Mada 9682).
//  2. Luhn (mod-10) checksum validation (0 heap allocations).
//
// Proprietary domestic card ranges outside these prefixes can be added via extra_card_bins in piism.yaml.
func IsValidCardPAN(raw string) bool {
	return IsValidCardPANWithExtraBINs(raw, nil)
}

// IsValidCardPANWithExtraBINs validates payment card PANs against built-in networks plus
// any organization-configured proprietary BIN prefixes (e.g. extra_card_bins in piism.yaml),
// still enforcing standard card grouping and Luhn mod-10 checksum validation.
func IsValidCardPANWithExtraBINs(raw string, extraBINs []string) bool {
	if !hasValidCardGrouping(raw) {
		return false
	}
	var digits [19]byte
	n := 0
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == ' ' || c == '-' {
			continue
		}
		if c < '0' || c > '9' || n >= 19 {
			return false
		}
		digits[n] = c
		n++
	}
	if n < 13 {
		return false
	}
	if !matchesCardNetwork(digits[:n]) && !matchesExtraCardBIN(digits[:n], extraBINs) {
		return false
	}
	return IsValidLuhn(raw)
}

func matchesExtraCardBIN(d []byte, extraBINs []string) bool {
	if len(extraBINs) == 0 {
		return false
	}
	s := string(d)
	for _, prefix := range extraBINs {
		if prefix != "" && strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

// hasValidCardGrouping accepts ungrouped digits or standard payment card groupings
// (4-4-4-4, 4-4-4-1..4, 4-4-4-4-1..3, Amex 4-6-5, Diners 4-6-4), rejecting unrelated
// space-separated numeric table cells like "2692 1577 1040 55 20".
func hasValidCardGrouping(raw string) bool {
	var groups [8]int
	g := 0
	cur := 0
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == ' ' || c == '-' {
			if cur == 0 || g >= len(groups)-1 {
				return false
			}
			groups[g] = cur
			g++
			cur = 0
		} else {
			cur++
		}
	}
	if cur == 0 {
		return false
	}
	groups[g] = cur
	g++
	if g == 1 {
		return true // Continuous ungrouped PAN
	}
	// Standard 4-digit card blocks: 4-4-4-4, 4-4-4-1..4, 4-4-4-4-1..3
	if g == 4 && groups[0] == 4 && groups[1] == 4 && groups[2] == 4 && groups[3] >= 1 && groups[3] <= 4 {
		return true
	}
	if g == 5 && groups[0] == 4 && groups[1] == 4 && groups[2] == 4 && groups[3] == 4 && groups[4] >= 1 && groups[4] <= 3 {
		return true
	}
	// Amex (4-6-5) or Diners Club (4-6-4)
	if g == 3 && groups[0] == 4 && groups[1] == 6 && (groups[2] == 5 || groups[2] == 4) {
		return true
	}
	return false
}

func matchesCardNetwork(d []byte) bool {
	n := len(d)
	p2 := int(d[0]-'0')*10 + int(d[1]-'0')
	p3 := p2*10 + int(d[2]-'0')
	p4 := p3*10 + int(d[3]-'0')

	switch {
	case d[0] == '4': // Visa
		return n == 13 || n == 16 || n == 19
	case (p2 >= 51 && p2 <= 55) || (p4 >= 2221 && p4 <= 2720): // Mastercard
		return n == 16
	case p2 == 34 || p2 == 37: // American Express
		return n == 15
	case p4 == 6011 || p2 == 62 || p2 == 65 || (p3 >= 644 && p3 <= 649): // Discover / UnionPay
		return n >= 16 && n <= 19
	case p4 >= 3528 && p4 <= 3589: // JCB
		return n >= 16 && n <= 19
	case p2 == 50 || (p2 >= 56 && p2 <= 58) || p2 == 63 || p2 == 67: // Maestro / Egypt Meeza (5078xx)
		return n >= 16 && n <= 19
	case p4 == 9682: // Saudi Mada domestic proprietary BINs (9682xx)
		return n == 16
	case (p3 >= 300 && p3 <= 305) || p2 == 36 || p2 == 38: // Diners Club
		return n == 14
	default:
		return false
	}
}

// IsValidLuhn verifies a credit/debit card PAN using the Luhn (mod-10) algorithm.
// Spaces and hyphens are stripped before verification using a stack buffer (0 heap allocations).
func IsValidLuhn(raw string) bool {
	var digits [19]int
	count := 0
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == ' ' || c == '-' {
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
		if count >= 19 {
			return false
		}
		digits[count] = int(c - '0')
		count++
	}

	// ISO/IEC 7812 card numbers are between 13 and 19 digits.
	if count < 13 {
		return false
	}

	// Reject all-same digits like 0000-0000-0000-0000 (passes Luhn mathematically, never a real card).
	allSame := true
	for i := 1; i < count; i++ {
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
	for i := count - 1; i >= 0; i-- {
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

// TrimIBANSpan trims a grouped IBAN regex candidate down to its exact official ISO 13616
// country length when a trailing word/amount (e.g. " 500" or " PAID") was greedily attached.
func TrimIBANSpan(raw string) string {
	if len(raw) < 15 {
		return raw
	}
	country := strings.ToUpper(raw[:2])
	expectedLen, ok := ibanCountryLengths[country]
	if !ok {
		return raw
	}
	alnum := 0
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == ' ' || c == '-' {
			continue
		}
		alnum++
		if alnum == expectedLen {
			end := i + 1
			// Only trim at the exact end of a group/token (not mid-word like "...7519XYZ").
			if end == len(raw) || raw[end] == ' ' || raw[end] == '-' {
				return raw[:end]
			}
			return raw
		}
	}
	return raw
}

// IsValidIBAN verifies an International Bank Account Number using:
//  1. Official country length check (EU + UK + MENA).
//  2. ISO 7064 MOD-97 checksum computed in O(N) time with 0 heap allocations.
func IsValidIBAN(raw string) bool {
	var cleaned [34]byte
	n := 0
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == ' ' || c == '-' {
			continue
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if n >= 34 {
			return false
		}
		cleaned[n] = c
		n++
	}
	if n < 15 {
		return false
	}

	country := string(cleaned[:2])
	expectedLen, knownCountry := ibanCountryLengths[country]
	if !knownCountry || n != expectedLen {
		return false
	}

	// Check digits (positions 2..3) must be numeric.
	if cleaned[2] < '0' || cleaned[2] > '9' || cleaned[3] < '0' || cleaned[3] > '9' {
		return false
	}

	// ISO 7064 step: evaluate positions 4..n-1 followed by 0..3 mod 97 without string concatenation.
	remainder := 0
	for idx := 0; idx < n; idx++ {
		pos := idx + 4
		if pos >= n {
			pos -= n
		}
		c := cleaned[pos]
		switch {
		case c >= '0' && c <= '9':
			remainder = (remainder*10 + int(c-'0')) % 97
		case c >= 'A' && c <= 'Z':
			val := int(c-'A') + 10 // 10..35 (always 2 decimal digits)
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

	// Reject 14-digit YYYYMMDDHHMMSS timestamps (e.g. "20211012113022" = 2021-10-12 11:30:22)
	// which otherwise mimic a 1900s Egyptian National ID born in 1900..1903.
	if isCompactTimestamp14(raw) {
		return false
	}

	govCode := raw[7:9]
	return validEgyptianGovCodes[govCode]
}

func isCompactTimestamp14(raw string) bool {
	if len(raw) != 14 {
		return false
	}
	yyyy := int(raw[0]-'0')*1000 + int(raw[1]-'0')*100 + int(raw[2]-'0')*10 + int(raw[3]-'0')
	mo := int(raw[4]-'0')*10 + int(raw[5]-'0')
	dy := int(raw[6]-'0')*10 + int(raw[7]-'0')
	hh := int(raw[8]-'0')*10 + int(raw[9]-'0')
	mi := int(raw[10]-'0')*10 + int(raw[11]-'0')
	ss := int(raw[12]-'0')*10 + int(raw[13]-'0')
	if yyyy < 2000 || yyyy > 2039 || mo < 1 || mo > 12 || dy < 1 || dy > 31 || hh > 23 || mi > 59 || ss > 59 {
		return false
	}
	dt := time.Date(yyyy, time.Month(mo), dy, 0, 0, 0, 0, time.UTC)
	return dt.Year() == yyyy && int(dt.Month()) == mo && dt.Day() == dy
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

// IsValidUKNINO validates a UK National Insurance Number (HMRC specification):
// 2 letters + 6 digits + 1 suffix letter (A, B, C, or D), uniform case & spacing.
func IsValidUKNINO(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	// Require uniform ASCII case (rejects mixed-case genetics SNP IDs like "rs123456 A").
	if !isUniformASCIICase(trimmed) {
		return false
	}
	// Reject inconsistent single-dash formats like "mb123456-a" (valid forms are continuous 9-char or 5-part spaced/hyphenated).
	if strings.ContainsAny(trimmed, " -") && len(trimmed) != 13 {
		return false
	}
	s := strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(trimmed, " ", ""), "-", ""))
	if len(s) != 9 {
		return false
	}
	// Suffix must be A, B, C, or D
	suffix := s[8]
	if suffix != 'A' && suffix != 'B' && suffix != 'C' && suffix != 'D' {
		return false
	}
	// Digits 2..7 must be numeric
	for i := 2; i < 8; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	first, second := s[0], s[1]
	// Forbidden first letters: D, F, I, Q, U, V
	if strings.ContainsRune("DFIQUV", rune(first)) || first < 'A' || first > 'Z' {
		return false
	}
	// Forbidden second letters: D, F, I, O, Q, U, V
	if strings.ContainsRune("DFIOQUV", rune(second)) || second < 'A' || second > 'Z' {
		return false
	}
	// Forbidden two-letter HMRC prefixes
	prefix := s[:2]
	switch prefix {
	case "BG", "GB", "NK", "KN", "TN", "NT", "ZZ":
		return false
	}
	return true
}

// IsValidUSSSN validates a hyphenated US Social Security Number (AAA-GG-SSSS)
// against official Social Security Administration allocation rules.
func IsValidUSSSN(raw string) bool {
	parts := strings.Split(raw, "-")
	if len(parts) != 3 || len(parts[0]) != 3 || len(parts[1]) != 2 || len(parts[2]) != 4 {
		return false
	}
	area, err1 := strconv.Atoi(parts[0])
	group, err2 := strconv.Atoi(parts[1])
	serial, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return false
	}
	// SSA never assigns area 000, 666, or 900-999; group 00; or serial 0000.
	if area == 0 || area == 666 || area >= 900 {
		return false
	}
	if group == 0 || serial == 0 {
		return false
	}
	// Reject well-known advertising/dummy SSNs (e.g. 123-45-6789, Woolworth wallet ad 219-09-9999, SSA test 078-05-1120).
	switch raw {
	case "123-45-6789", "219-09-9999", "078-05-1120", "987-65-4320":
		return false
	}
	return true
}

// IsValidPhoneNumber verifies matched phone candidates (E.164, 00-prefix, and Egyptian mobile),
// rejecting obvious dummy/sequential numbers while accepting realistic MENA/EU/US phones.
func IsValidPhoneNumber(raw string) bool {
	var digits [20]byte
	n := 0
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c >= '0' && c <= '9' {
			if n >= len(digits) {
				return false
			}
			digits[n] = c
			n++
		}
	}
	if n < 10 || n > 16 {
		return false
	}
	s := string(digits[:n])
	// Reject exact sequential dummy string "01234567890" / "0123456789".
	if s == "01234567890" || s == "0123456789" {
		return false
	}
	// Reject numbers whose trailing 8 subscriber digits are all identical (e.g. 01000000000, +201111111111).
	tail := s[n-8:]
	allSame := true
	for i := 1; i < len(tail); i++ {
		if tail[i] != tail[0] {
			allSame = false
			break
		}
	}
	return !allSame
}

// swiftCountries holds valid ISO 3166-1 alpha-2 country codes used in SWIFT/BIC codes.
var swiftCountries = map[string]bool{
	"EG": true, "SA": true, "AE": true, "KW": true, "QA": true, "BH": true, "JO": true, "LB": true,
	"MA": true, "TN": true, "OM": true,
	"DE": true, "GB": true, "FR": true, "NL": true, "ES": true, "IT": true, "CH": true, "IE": true,
	"BE": true, "AT": true, "SE": true, "PL": true, "PT": true, "LU": true, "DK": true, "NO": true,
	"FI": true, "US": true, "CA": true, "SG": true, "HK": true, "JP": true, "AU": true, "TR": true,
	"CN": true, "IN": true, "BR": true,
}

// swiftAllAlphaHubs maps valid Country+Location (positions 4..7) financial center suffixes for
// 8-character all-alphabetic SWIFT/BIC codes (e.g. NBEGEGCX, CIBEEGCX, RJHISARI, EBILAEAD, QNBAQAQA, DEUTDEFF).
// Matching known financial hub codes avoids false positives on ordinary 8-letter English words.
var swiftAllAlphaHubs = map[string]bool{
	// Egypt & MENA / GCC
	"EGCX": true, "EGCA": true, "EGAL": true, // Cairo, Alexandria (NBEGEGCX, CIBEEGCX, BMISEGCX, ARABEGCA)
	"SARI": true, "SAJE": true, "SAKH": true, // Riyadh, Jeddah, Khobar (RJHISARI, NCBKSAJE, SABBSAJE)
	"AEAD": true, "AEAA": true, "AEDX": true, "AEDB": true, "AEAK": true, "AEAS": true, // UAE (Abu Dhabi, Dubai, RAK, Sharjah)
	"QAQA": true, "QADO": true, // Doha (QNBAQAQA)
	"KWKW": true, // Kuwait (NBOKKWKW)
	"BHBM": true, // Manama (BBKUBHBM)
	"OMRU": true, // Muscat/Ruwi (BMUSOMRU)
	"JOAM": true, "JOAX": true, // Amman (ARABJOAX)
	"LBBE": true, "LBBX": true, // Beirut
	"MAMC": true, "TNTT": true, // Casablanca, Tunis
	// Europe, UK, US & Global Financial Centers
	"DEFF": true, "DEMM": true, "DEBB": true, "DEHH": true, "DEDD": true, "DEBE": true, "DEST": true,
	"FRPP": true, "FRLY": true, // Paris, Lyon (BNPAFRPP, SOGEFRPP)
	"CHZH": true, "CHZZ": true, "CHGG": true, "CHBB": true, // Zurich, Geneva, Basel (UBSWCHZH, CRESCHZZ)
	"ESMM": true, "ESBB": true, // Madrid, Barcelona (BBVAESMM, BSCHESMM)
	"ITMM": true, "ITRR": true, // Milan, Rome (BCITITMM, UNCRITMM)
	"GBLO": true, "GBLL": true, // London all-alpha
	"BEBB": true, "ATWW": true, "LULL": true, "PTPL": true,
	"DKCC": true, "DKHH": true, "SESS": true, "NOKK": true, "FIHH": true, "PLPW": true,
	"JPJT": true, "SGSS": true, "SGSG": true, "HKHH": true, "CNBJ": true, "CNSH": true,
	"AUSY": true, "CATT": true, "CAMM": true, "TRIS": true, "INBB": true, "BRRJ": true, "BRSP": true,
}

// swiftLowercaseSafeHubs lists unambiguous MENA/GCC financial center suffixes safe to accept
// even in lowercase 8-char all-alpha form (never colliding with English words or European surnames
// like "broadest", "grandest", "immodest", "dimitris", "lebedeff", "reassess", "nonlegal").
var swiftLowercaseSafeHubs = map[string]bool{
	"EGCX": true, "EGCA": true, "SARI": true, "SAJE": true, "SAKH": true,
	"AEAD": true, "AEAA": true, "AEDX": true, "QAQA": true, "KWKW": true, "BHBM": true,
}

// swiftNonBankPrefixes rejects common English/technical 4-letter prefixes that collide with
// country + digit patterns (e.g. PRODUS20, TESTDE21, PROCESS2026, BRANCH20, CREDIT24).
var swiftNonBankPrefixes = map[string]bool{
	"TEST": true, "PROD": true, "STAG": true, "DEMO": true, "FAKE": true, "MOCK": true, "TEMP": true,
	"NULL": true, "NONE": true, "VOID": true, "USER": true, "AUTH": true, "DATA": true, "FILE": true,
	"PATH": true, "HTTP": true, "JSON": true, "YAML": true, "HTML": true, "TEXT": true, "CODE": true,
	"RULE": true, "TYPE": true, "NAME": true, "DATE": true, "TIME": true, "YEAR": true, "HOST": true,
	"PORT": true, "PASS": true, "FAIL": true, "WARN": true, "INFO": true, "LOGS": true, "TASK": true,
	"JOBS": true, "WORK": true, "NODE": true, "EDGE": true, "SYNC": true, "MAIN": true, "BASE": true,
	"CORE": true, "UNIT": true, "SPEC": true, "FUNC": true, "PROC": true, "ADDR": true, "SUCC": true,
	"REQU": true, "ITEM": true, "LIST": true, "ROWS": true, "COLS": true, "KEYS": true, "HASH": true,
	"SALT": true, "MASK": true, "SCAN": true, "LOAD": true, "SAVE": true, "READ": true, "EDIT": true,
	"DROP": true, "JOIN": true, "SORT": true, "FIND": true, "SHOW": true, "HELP": true, "EXIT": true,
	"INIT": true, "PING": true, "OPEN": true, "STOP": true, "WAIT": true, "SEND": true, "RECV": true,
	"CALL": true, "PUSH": true, "PULL": true, "FORK": true, "DIFF": true, "HEAD": true, "TAIL": true,
	"ROOT": true, "HOME": true, "DOCS": true, "REPO": true, "APPS": true, "LIBS": true, "BINS": true,
	"DIST": true, "CONF": true, "VARS": true, "ARGS": true, "OPTS": true, "FLAG": true, "ERRS": true,
	"BUGS": true, "VERS": true, "RELS": true, "TAGS": true, "DEVS": true, "SERV": true, "CLNT": true,
	"SYST": true, "STAT": true, "EXEC": true, "VIEW": true, "FORM": true, "PAGE": true, "MENU": true,
	"CARD": true, "PLAN": true, "TIER": true, "STEP": true, "PART": true, "CASE": true, "MODE": true,
	"BRAN": true, "CRED": true, "PROF": true, "COMM": true, "SUBM": true, "SEAR": true, "LAUN": true,
	"SWIT": true, "ENCO": true, "DECO": true, "INSI": true, "CAMP": true, "TRAN": true, "BENE": true,
	"EXPR": true,
}

func isUniformASCIICase(s string) bool {
	hasUpper, hasLower := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			hasUpper = true
		} else if c >= 'a' && c <= 'z' {
			hasLower = true
		}
		if hasUpper && hasLower {
			return false
		}
	}
	return hasUpper || hasLower
}

// IsValidSWIFTBIC validates an 8- or 11-character ISO 9362 SWIFT/BIC banking code (uppercase or lowercase).
// Accepts real 8-char alphabetic bank BICs (NBEGEGCX, CIBEEGCX, RJHISARI, EBILAEAD, QNBAQAQA, DEUTDEFF)
// while rejecting non-bank identifiers like PROCESS2026, ADDRESS2026, PRODUS20, and TESTDE21.
func IsValidSWIFTBIC(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) != 8 && len(trimmed) != 11 {
		return false
	}
	// Reject mixed case (e.g. "Address2026" or "Customer123").
	if !isUniformASCIICase(trimmed) {
		return false
	}
	s := strings.ToUpper(trimmed)
	// Positions 0..3: bank code (letters only)
	for i := 0; i < 4; i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	if swiftNonBankPrefixes[s[:4]] {
		return false
	}
	// Positions 4..5: valid ISO country code
	if !swiftCountries[s[4:6]] {
		return false
	}
	// Positions 6..7: location code (alphanumeric, first char cannot be 0 or 1, second cannot be O)
	if s[6] == '0' || s[6] == '1' || s[7] == 'O' {
		return false
	}
	hasLocDigit := false
	hasBranchDigit := false
	for i := 6; i < len(s); i++ {
		c := s[i]
		isAlpha := c >= 'A' && c <= 'Z'
		isNum := c >= '0' && c <= '9'
		if !isAlpha && !isNum {
			return false
		}
		if isNum {
			if i < 8 {
				hasLocDigit = true
			} else {
				hasBranchDigit = true
			}
		}
	}

	isLower := trimmed != s

	if len(s) == 8 {
		if isLower {
			// Lowercase 8-char alphanumeric words ("welcome3", "oxalate1", "proxies4", "margins4") are almost
			// always code identifiers or prose; allow lowercase ONLY for unambiguous MENA/GCC banking hubs.
			if hasLocDigit {
				return false
			}
			return swiftLowercaseSafeHubs[s[4:8]]
		}
		if hasLocDigit {
			return true
		}
		return swiftAllAlphaHubs[s[4:8]]
	}

	// 11-char BIC: reject WORD+YYYY identifiers like PROCESS2026, ADDRESS2026, SUCCESS2026, REQUEST2026.
	if s[6] >= 'A' && s[6] <= 'Z' &&
		s[7] >= '1' && s[7] <= '2' &&
		s[8] >= '0' && s[8] <= '9' &&
		s[9] >= '0' && s[9] <= '9' &&
		s[10] >= '0' && s[10] <= '9' {
		if year, err := strconv.Atoi(s[7:11]); err == nil && year >= 1900 && year <= 2099 {
			return false
		}
	}

	if isLower {
		// Lowercase 11-char BICs (e.g. "deutdeff500", "nbegegcxxxx"): require explicit "XXX" primary office,
		// a known hub with numeric branch digits, or an unambiguous MENA/GCC hub so 11-letter lowercase English
		// words like "clandestine" (DEST) and "reassessing" (SESS) never false-positive.
		return strings.HasSuffix(s, "XXX") || (swiftAllAlphaHubs[s[4:8]] && (hasBranchDigit || swiftLowercaseSafeHubs[s[4:8]]))
	}

	// 11-char uppercase BIC: accept primary office "XXX", known hub + branch, or alphanumeric location/branch.
	return strings.HasSuffix(s, "XXX") || hasLocDigit || hasBranchDigit
}

var dummyDBPasswords = map[string]bool{
	"password": true, "passwd": true, "pass": true,
	"changeme": true, "secret": true, "example": true, "your_pass": true, "your_password": true,
	"dummy": true, "placeholder": true, "xxxx": true, "xxxxx": true, "test": true, "1234": true,
}

// IsLikelyDBSecretURI checks that a database connection URI contains a real-looking password
// rather than an obvious placeholder like "password" or "${DB_PASS}".
func IsLikelyDBSecretURI(raw string) bool {
	schemeIdx := strings.Index(raw, "://")
	if schemeIdx < 0 {
		return false
	}
	rest := raw[schemeIdx+3:]
	atIdx := strings.LastIndex(rest, "@")
	if atIdx < 0 {
		return false
	}
	creds := rest[:atIdx]
	if strings.Contains(creds, "@") || strings.Contains(creds, "?") || strings.Contains(creds, "://") {
		return false
	}
	colonIdx := strings.Index(creds, ":")
	if colonIdx < 0 {
		return false
	}
	pass := strings.TrimSpace(creds[colonIdx+1:])
	if len(pass) < 3 {
		return false
	}
	// Reject host:port/path?... misparsed as user:pass (e.g. "postgres://db.internal:5432/app?contact=alice@corp.com").
	if slashIdx := strings.Index(pass, "/"); slashIdx >= 2 && slashIdx <= 5 {
		allDigits := true
		for i := 0; i < slashIdx; i++ {
			if pass[i] < '0' || pass[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return false
		}
	}
	low := strings.ToLower(pass)
	if dummyDBPasswords[low] {
		return false
	}
	// Skip already-pseudonymized placeholder domains or HMAC tokens for idempotent rescans.
	hostPart := strings.ToLower(rest[atIdx+1:])
	if strings.HasPrefix(hostPart, "anon.invalid") || strings.Contains(hostPart, ".invalid/") {
		return false
	}
	if strings.Contains(pass, "${") || strings.Contains(pass, "{{") || (strings.HasPrefix(pass, "<") && strings.HasSuffix(pass, ">")) {
		return false
	}
	return true
}

// IsPublicIPv4 returns true only for valid public IPv4 addresses (considered PII under GDPR),
// skipping private LANs, loopback, link-local, CGNAT (100.64.0.0/10), benchmark (198.18.0.0/15),
// Class E reserved (>=240.0.0.0), documentation ranges, and leading-zero octets.
func IsPublicIPv4(raw string) bool {
	// Reject leading-zero octets (e.g. "01.02.03.04").
	parts := strings.Split(raw, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if len(p) > 1 && p[0] == '0' {
			return false
		}
	}
	ip := net.ParseIP(raw)
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	if v4.IsLoopback() || v4.IsPrivate() || v4.IsLinkLocalUnicast() || v4.IsLinkLocalMulticast() || v4.IsMulticast() || v4.IsUnspecified() {
		return false
	}
	// Reject 0.0.0.0/8, Class E reserved (240.0.0.0/4) & broadcast (255.255.255.255).
	if v4[0] == 0 || v4[0] >= 240 {
		return false
	}
	// Reject RFC 6598 Shared Address Space / CGNAT (100.64.0.0/10, e.g. Tailscale / ISP NAT).
	if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
		return false
	}
	// Reject RFC 2544 benchmarking (198.18.0.0/15) and RFC 6890 IETF protocol assignments (192.0.0.0/24).
	if (v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)) ||
		(v4[0] == 192 && v4[1] == 0 && v4[2] == 0) {
		return false
	}
	// Reject RFC 5737 documentation/test ranges (192.0.2.x, 198.51.100.x, 203.0.113.x).
	if (v4[0] == 192 && v4[1] == 0 && v4[2] == 2) ||
		(v4[0] == 198 && v4[1] == 51 && v4[2] == 100) ||
		(v4[0] == 203 && v4[1] == 0 && v4[2] == 113) {
		return false
	}
	// Reject 4-part small-integer dotted sequences (all 4 octets <= 15, e.g. clause numbers "7.8.9.10",
	// software versions "2.0.0.1", medical indices "6.3.4.5") except famous public DNS servers.
	if v4[0] <= 15 && v4[1] <= 15 && v4[2] <= 15 && v4[3] <= 15 {
		if raw != "1.1.1.1" && raw != "8.8.8.8" && raw != "8.8.4.4" && raw != "9.9.9.9" {
			return false
		}
	}
	return true
}

var versionContextTokens = map[string]bool{
	"v": true, "ver": true, "version": true, "release": true, "rel": true, "build": true, "rev": true,
	"oid": true, "mib": true, "rfc": true, "sdk": true, "cli": true, "pkg": true, "tag": true,
	"apache": true, "httpd": true, "nginx": true, "java": true, "jdk": true, "jre": true, "jvm": true,
	"python": true, "go": true, "golang": true, "node": true, "nodejs": true, "npm": true, "rust": true,
	"openssl": true, "postgres": true, "postgresql": true, "mysql": true, "mariadb": true, "redis": true,
	"mongo": true, "mongodb": true, "chrome": true, "firefox": true, "safari": true, "webkit": true,
	"linux": true, "kernel": true, "windows": true, "macos": true, "android": true, "ios": true,
	"docker": true, "alpine": true, "ubuntu": true, "debian": true, "spark": true, "hadoop": true,
	"parquet": true, "arrow": true, "dbt": true, "airflow": true, "kafka": true, "kubernetes": true,
}

// IsLikelyPublicIPv4InContext rejects dotted software version strings (e.g. "Apache 2.4.58.1",
// "Java 17.0.8.1", "v2.4.58.1") and SNMP/ASN.1 OIDs (e.g. "1.3.6.1.4.1") while keeping real IPs
// (including sentence-final IPs like "185.199.108.153." and syslog prefixes like "nginx: 185.199.108.153").
func IsLikelyPublicIPv4InContext(text string, start, end int, match string) bool {
	// Reject part of a longer dotted numeric chain (OID like 1.3.6.1.4.1 or 5-part version),
	// and Windows CBS package version strings preceded by '~' (e.g. "~amd64~~6.1.1.0"),
	// while allowing a trailing sentence-ending period (e.g. "from 185.199.108.153.").
	if start > 0 && (text[start-1] == '.' || text[start-1] == '~') {
		return false
	}
	if end < len(text) && text[end] == '.' && end+1 < len(text) && text[end+1] >= '0' && text[end+1] <= '9' {
		return false
	}
	// Reject "v1.2.3.4" / "V2.4.58.1".
	if start > 0 && (text[start-1] == 'v' || text[start-1] == 'V') {
		if start == 1 || !unicode.IsLetter(rune(text[start-2])) {
			return false
		}
	}
	// Reject known ASN.1 OID prefix 1.3.6.1.
	if match == "1.3.6.1" {
		return false
	}
	// Inspect the immediately preceding word token for software/version labels.
	// A ':' separator (e.g. "nginx: 185.199.108.153") is treated as a log prefix unless the label is explicitly version/oid/mib/rfc.
	i := start - 1
	hasColonSep := false
	for i >= 0 && (text[i] == ' ' || text[i] == '\t' || text[i] == '/' || text[i] == '=' || text[i] == ':' || text[i] == '-') {
		if text[i] == ':' {
			hasColonSep = true
		}
		i--
	}
	wordEnd := i + 1
	for i >= 0 && ((text[i] >= 'a' && text[i] <= 'z') || (text[i] >= 'A' && text[i] <= 'Z')) {
		i--
	}
	if wordEnd > i+1 {
		prevWord := strings.ToLower(text[i+1 : wordEnd])
		if versionContextTokens[prevWord] {
			if hasColonSep && prevWord != "version" && prevWord != "ver" && prevWord != "oid" && prevWord != "mib" && prevWord != "rfc" {
				return true
			}
			return false
		}
	}
	return true
}
