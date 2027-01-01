package detector

import (
	"regexp"
	"sort"
	"strings"
)

// Category classifies detected sensitive data for GDPR / PCI-DSS / Security reporting.
type Category string

const (
	CategoryFinancial Category = "FINANCIAL" // Credit cards (PCI-DSS), IBANs
	CategoryPII       Category = "PII"       // Emails, National IDs, Phones
	CategorySecret    Category = "SECRET"    // API keys, JWTs, Cloud credentials
)

// Finding represents one verified sensitive token located at exact byte offsets [Start:End].
type Finding struct {
	RuleID     string   `json:"rule_id"`
	RuleName   string   `json:"rule_name"`
	Category   Category `json:"category"`
	Value      string   `json:"value"`
	Start      int      `json:"start"`      // 0-based byte offset in scanned string
	End        int      `json:"end"`        // exclusive byte offset
	Confidence string   `json:"confidence"` // "high" | "medium"
}

// textStats holds single-pass ASCII byte statistics used by rule pre-filters to skip
// unnecessary regex evaluations without sacrificing recall.
type textStats struct {
	length   int
	digits   int
	uppers   int
	letters  int
	hasAt    bool
	hasDot   bool
	hasDash  bool
	hasColon bool
	hasPlus  bool
	hasZero  bool
	has2or3  bool
}

func analyzeText(s string) textStats {
	st := textStats{length: len(s)}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			st.digits++
			if c == '0' {
				st.hasZero = true
			} else if c == '2' || c == '3' {
				st.has2or3 = true
			}
		case c >= 'A' && c <= 'Z':
			st.uppers++
			st.letters++
		case c >= 'a' && c <= 'z':
			st.letters++
		case c == '@':
			st.hasAt = true
		case c == '.':
			st.hasDot = true
		case c == '-':
			st.hasDash = true
		case c == ':':
			st.hasColon = true
		case c == '+':
			st.hasPlus = true
		}
	}
	return st
}

// Rule defines a 3-stage detector:
//  1. Optional O(1) lossless pre-check to skip impossible cells before running regex.
//  2. Pre-compiled regex to extract candidates.
//  3. Optional mathematical/domain validator (and optional surrounding-context validator) to eliminate false positives.
type Rule struct {
	ID              string
	Name            string
	Category        Category
	Confidence      string
	Priority        int // Higher priority wins when two rules match overlapping byte spans
	Pattern         *regexp.Regexp
	TrimMatch       func(match string) string // Optional span trimmer (e.g. exact IBAN country length)
	Validate        func(match string) bool
	ValidateContext func(text string, start, end int, match string) bool
	preCheck        func(text string, st *textStats) bool
}

// Engine holds a compiled set of detection rules and is safe for concurrent use across goroutines.
type Engine struct {
	rules []Rule
}

// DefaultEngine constructs the built-in PII & Secret detection engine (14 high-precision rules).
func DefaultEngine() *Engine {
	return NewEngine(nil, nil)
}

// NewEngine constructs the detection engine with optional rule allow-list (onlyIDs) or deny-list (excludeIDs).
func NewEngine(onlyIDs []string, excludeIDs []string) *Engine {
	return NewEngineWithCustom(onlyIDs, excludeIDs, nil)
}

// NewEngineWithCustom constructs the detection engine with built-in rules plus optional custom org rules.
func NewEngineWithCustom(onlyIDs []string, excludeIDs []string, customRules []Rule) *Engine {
	return NewEngineWithOptions(onlyIDs, excludeIDs, customRules, nil)
}

// NewEngineWithOptions constructs the detection engine with built-in rules, custom org rules,
// and optional organization-specific card BIN prefixes (extra_card_bins in piism.yaml).
func NewEngineWithOptions(onlyIDs []string, excludeIDs []string, customRules []Rule, extraCardBINs []string) *Engine {
	var extraBINsCopy []string
	if len(extraCardBINs) > 0 {
		extraBINsCopy = make([]string, len(extraCardBINs))
		copy(extraBINsCopy, extraCardBINs)
	}
	cardValidator := IsValidCardPAN
	if len(extraBINsCopy) > 0 {
		cardValidator = func(raw string) bool {
			return IsValidCardPANWithExtraBINs(raw, extraBINsCopy)
		}
	}
	rules := []Rule{
		{
			ID:       "PII001",
			Name:     "credit-card-pan",
			Category: CategoryFinancial,
			Confidence: "high",
			Priority:   99,
			// Matches 13-19 digit card numbers optionally grouped by spaces or hyphens (always ends on a digit).
			Pattern:  regexp.MustCompile(`\b\d(?:[ -]?\d){12,18}\b`),
			Validate: cardValidator,
			ValidateContext: func(text string, start, end int, _ string) bool {
				return !isFloatOrSignedIDContext(text, start, end)
			},
			preCheck: func(_ string, st *textStats) bool { return st.digits >= 13 },
		},
		{
			ID:         "PII002",
			Name:       "iban-account",
			Category:   CategoryFinancial,
			Confidence: "high",
			Priority:   95,
			// Matches continuous or grouped EU/UK/MENA IBANs (upper/lower, incl. alphanumeric endings);
			// TrimIBANSpan trims to exact ISO 13616 country length so trailing words/amounts ("500", "PAID") are never swallowed.
			Pattern:   regexp.MustCompile(`\b(?:[A-Za-z]{2}\d{2}[A-Za-z0-9]{11,30}|[A-Za-z]{2}\d{2}(?:[ -][A-Za-z0-9]{1,4}){2,8})\b`),
			TrimMatch: TrimIBANSpan,
			Validate:  IsValidIBAN,
			preCheck:  func(_ string, st *textStats) bool { return st.length >= 15 && st.letters >= 2 && st.digits >= 2 },
		},
		{
			ID:         "PII003",
			Name:       "email-address",
			Category:   CategoryPII,
			Confidence: "high",
			Priority:   90,
			Pattern:    regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`),
			Validate: func(m string) bool {
				low := strings.ToLower(m)
				// Skip already-pseudonymized placeholder domains so re-scanning is idempotent.
				return !strings.HasSuffix(low, ".invalid") && !strings.HasSuffix(low, "@example.com")
			},
			ValidateContext: func(text string, start int, end int, match string) bool {
				// Skip Git SSH remote syntax like "git@github.com:org/repo.git".
				if end < len(text) && text[end] == ':' && strings.HasPrefix(strings.ToLower(match), "git@") {
					return false
				}
				// Skip credentials inside a DB/URL authority like "mongodb+srv://user:password@host/db"
				// so dummy DB passwords aren't masked as emails and turned into non-dummy PII013 leaks.
				if start > 0 && text[start-1] == ':' {
					winStart := start - 64
					if winStart < 0 {
						winStart = 0
					}
					prefix := text[winStart:start]
					if idx := strings.LastIndex(prefix, "://"); idx >= 0 && !strings.ContainsAny(prefix[idx+3:], " \t\r\n\"'<>") {
						return false
					}
				}
				return true
			},
			preCheck: func(_ string, st *textStats) bool { return st.hasAt && st.hasDot },
		},
		{
			ID:         "PII004",
			Name:       "egyptian-national-id",
			Category:   CategoryPII,
			Confidence: "high",
			Priority:   100, // Beats 14-digit Diners Club PAN when DOB + governorate code are valid
			Pattern:    regexp.MustCompile(`\b[23]\d{13}\b`),
			Validate:   IsValidEgyptianNID,
			ValidateContext: func(text string, start, end int, _ string) bool {
				return !isFloatOrSignedIDContext(text, start, end)
			},
			preCheck: func(_ string, st *textStats) bool { return st.digits >= 14 && st.has2or3 },
		},
		{
			ID:         "PII005",
			Name:       "phone-number",
			Category:   CategoryPII,
			Confidence: "medium",
			Priority:   60,
			// International E.164 (+20/+44/+965/+974/+1/... or 00..., incl. +20 (0)10 and +1 (555) 234-5678) OR local Egyptian mobile.
			Pattern:  regexp.MustCompile(`(?:\B\+(?:20|44|49|33|31|34|39|966|971|965|974|1)[ -]?(?:\(0\)[ -]?|\(\d{3}\)[ -]?)?(?:\d[ -]?){6,12}\d|\b00(?:20|44|49|33|31|34|39|966|971|965|974|1)[ -]?(?:\(0\)[ -]?)?[1-9](?:[ -]?\d){7,11}|\b01[0125](?:[ -]?\d{4}[ -]?\d{4}|\d[ -]?\d{3}[ -]?\d{4}|\d{8}))\b`),
			Validate: IsValidPhoneNumber,
			ValidateContext: func(text string, start, end int, match string) bool {
				// Reject fractional decimal numbers (e.g. "0.01176470588" from 1/85).
				if start > 0 && text[start-1] == '.' {
					return false
				}
				// Avoid matching "00xx-..." substrings inside UUIDs (e.g. "a1b2-0034-4303-8417-...") or grouped invalid IBANs.
				if strings.HasPrefix(match, "00") {
					if start >= 2 && (text[start-1] == ' ' || text[start-1] == '-') {
						prev := text[start-2]
						if (prev >= '0' && prev <= '9') || (prev >= 'a' && prev <= 'f') || (prev >= 'A' && prev <= 'F') {
							return false
						}
					}
					if end+1 < len(text) && text[end] == '-' {
						next := text[end+1]
						if (next >= '0' && next <= '9') || (next >= 'a' && next <= 'f') || (next >= 'A' && next <= 'F') {
							return false
						}
					}
				}
				return true
			},
			preCheck: func(_ string, st *textStats) bool { return st.digits >= 10 && (st.hasPlus || st.hasZero) },
		},
		{
			ID:         "PII006",
			Name:       "aws-access-key",
			Category:   CategorySecret,
			Confidence: "high",
			Priority:   95,
			Pattern:    regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
			Validate: func(m string) bool {
				return IsLikelyRealSecret(m, 3.2)
			},
			preCheck: func(text string, st *textStats) bool {
				return st.length >= 20 && st.uppers >= 4 && (strings.Contains(text, "AKIA") || strings.Contains(text, "ASIA"))
			},
		},
		{
			ID:         "PII007",
			Name:       "jwt-token",
			Category:   CategorySecret,
			Confidence: "high",
			Priority:   98,
			Pattern:    regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,}\b`),
			Validate:   nil,
			preCheck: func(text string, st *textStats) bool {
				return st.length >= 30 && st.hasDot && strings.Contains(text, "eyJ")
			},
		},
		{
			ID:         "PII008",
			Name:       "api-secret-token",
			Category:   CategorySecret,
			Confidence: "high",
			Priority:   92,
			// Stripe live keys, GitHub PATs, Google API keys.
			Pattern: regexp.MustCompile(`\b(?:sk_live_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AIza[0-9A-Za-z\-_]{35})\b`),
			Validate: func(m string) bool {
				return IsLikelyRealSecret(m, 3.5)
			},
			preCheck: func(text string, st *textStats) bool {
				return st.length >= 24 && (strings.Contains(text, "sk_live_") || strings.Contains(text, "ghp_") || strings.Contains(text, "github_pat_") || strings.Contains(text, "AIza"))
			},
		},
		{
			ID:         "PII009",
			Name:       "uk-national-insurance",
			Category:   CategoryPII,
			Confidence: "high",
			Priority:   86,
			Pattern:    regexp.MustCompile(`\b[A-Za-z]{2}[ -]?\d{2}[ -]?\d{2}[ -]?\d{2}[ -]?[A-Da-d]\b`),
			Validate:   IsValidUKNINO,
			preCheck:   func(_ string, st *textStats) bool { return st.length >= 9 && st.letters >= 3 && st.digits >= 6 },
		},
		{
			ID:         "PII010",
			Name:       "us-ssn",
			Category:   CategoryPII,
			Confidence: "high",
			Priority:   86,
			Pattern:    regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`),
			Validate:   IsValidUSSSN,
			preCheck:   func(_ string, st *textStats) bool { return st.length >= 11 && st.hasDash && st.digits >= 9 },
		},
		{
			ID:         "PII011",
			Name:       "swift-bic-code",
			Category:   CategoryFinancial,
			Confidence: "medium",
			Priority:   75,
			Pattern:    regexp.MustCompile(`\b[A-Za-z]{4}[A-Za-z]{2}[A-Za-z2-9][A-NP-Za-np-z0-9](?:[A-Za-z0-9]{3})?\b`),
			Validate:   IsValidSWIFTBIC,
			preCheck:   func(_ string, st *textStats) bool { return st.length >= 8 && st.letters >= 6 },
		},
		{
			ID:         "PII012",
			Name:       "private-key-block",
			Category:   CategorySecret,
			Confidence: "high",
			Priority:   100,
			// Matches full PEM/PGP private key blocks (header + Base64 body + footer) when present,
			// or standalone header lines in line-by-line streams (incl. ENCRYPTED PRIVATE KEY and PGP PRIVATE KEY BLOCK).
			Pattern:  regexp.MustCompile(`(?s)-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----(?:.*?-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)?`),
			Validate: nil,
			preCheck: func(text string, st *textStats) bool {
				return st.hasDash && strings.Contains(text, "PRIVATE KEY")
			},
		},
		{
			ID:         "PII013",
			Name:       "db-connection-uri",
			Category:   CategorySecret,
			Confidence: "high",
			Priority:   99, // Higher than email so user:pass@host isn't split by PII003
			// Excludes '@' from username to prevent spanning across passwordless URIs; allows optional username (redis://:pass@host) and '/' in base64 passwords.
			Pattern:  regexp.MustCompile(`\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|sqlserver|mssql|amqp|amqps)://[^:\s/"'@]*:[^@\s"'<>?,]+@[^\s"'<>]+`),
			Validate: IsLikelyDBSecretURI,
			preCheck: func(text string, st *textStats) bool {
				return st.hasColon && st.hasAt && strings.Contains(text, "://")
			},
		},
		{
			ID:              "PII014",
			Name:            "public-ipv4",
			Category:        CategoryPII,
			Confidence:      "medium",
			Priority:        55,
			Pattern:         regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`),
			Validate:        IsPublicIPv4,
			ValidateContext: IsLikelyPublicIPv4InContext,
			preCheck:        func(_ string, st *textStats) bool { return st.length >= 7 && st.hasDot && st.digits >= 4 },
		},
	}

	if len(customRules) > 0 {
		rules = append(rules, customRules...)
	}

	onlySet := toUpperSet(onlyIDs)
	excludeSet := toUpperSet(excludeIDs)
	if len(onlySet) == 0 && len(excludeSet) == 0 {
		return &Engine{rules: rules}
	}

	filtered := make([]Rule, 0, len(rules))
	for _, r := range rules {
		if len(onlySet) > 0 && !onlySet[r.ID] {
			continue
		}
		if excludeSet[r.ID] {
			continue
		}
		filtered = append(filtered, r)
	}
	return &Engine{rules: filtered}
}

func toUpperSet(items []string) map[string]bool {
	set := make(map[string]bool)
	for _, item := range items {
		clean := strings.ToUpper(strings.TrimSpace(item))
		if clean != "" {
			set[clean] = true
		}
	}
	return set
}

// Rules returns a read-only copy of registered rules (useful for `piism rules` CLI output).
func (e *Engine) Rules() []Rule {
	out := make([]Rule, len(e.rules))
	copy(out, e.rules)
	return out
}

// hasArabicIndicDigits performs a zero-allocation UTF-8 byte check for Eastern Arabic (٠-٩, U+0660..U+0669)
// or Extended Arabic-Indic (۰-۹, U+06F0..U+06F9) digits.
func hasArabicIndicDigits(s string) bool {
	for i := 0; i+1 < len(s); i++ {
		b0 := s[i]
		if b0 == 0xD9 && s[i+1] >= 0xA0 && s[i+1] <= 0xA9 {
			return true
		}
		if b0 == 0xDB && s[i+1] >= 0xB0 && s[i+1] <= 0xB9 {
			return true
		}
	}
	return false
}

// NormalizeArabicDigits converts Eastern Arabic (٠-٩) and Extended Arabic-Indic (۰-۹)
// digits into ASCII '0'-'9', leaving all other UTF-8 characters intact.
func NormalizeArabicDigits(s string) string {
	if !hasArabicIndicDigits(s) {
		return s
	}
	norm, _ := normalizeArabicDigitsWithMap(s)
	return norm
}

func normalizeArabicDigitsWithMap(s string) (string, []int) {
	var b strings.Builder
	b.Grow(len(s))
	offsets := make([]int, 0, len(s)+1)
	for i := 0; i < len(s); {
		if i+1 < len(s) {
			b0, b1 := s[i], s[i+1]
			if b0 == 0xD9 && b1 >= 0xA0 && b1 <= 0xA9 {
				offsets = append(offsets, i)
				b.WriteByte('0' + (b1 - 0xA0))
				i += 2
				continue
			}
			if b0 == 0xDB && b1 >= 0xB0 && b1 <= 0xB9 {
				offsets = append(offsets, i)
				b.WriteByte('0' + (b1 - 0xB0))
				i += 2
				continue
			}
		}
		offsets = append(offsets, i)
		b.WriteByte(s[i])
		i++
	}
	offsets = append(offsets, len(s))
	return b.String(), offsets
}

// Scan inspects a single text chunk (cell, JSON string, or log line) and returns
// non-overlapping, verified Findings sorted by Start offset.
func (e *Engine) Scan(text string) []Finding {
	return e.scan(text, true)
}

func (e *Engine) scan(text string, usePreCheck bool) []Finding {
	if len(text) == 0 {
		return nil
	}

	scanText := text
	var origOffsets []int
	if hasArabicIndicDigits(text) {
		scanText, origOffsets = normalizeArabicDigitsWithMap(text)
	}

	var st textStats
	if usePreCheck {
		st = analyzeText(scanText)
	}

	type candidate struct {
		finding  Finding
		priority int
	}

	var candidates []candidate

	for i := range e.rules {
		rule := &e.rules[i]
		if usePreCheck && rule.preCheck != nil && !rule.preCheck(scanText, &st) {
			continue
		}
		matches := rule.Pattern.FindAllStringIndex(scanText, -1)
		for _, loc := range matches {
			start, end := loc[0], loc[1]
			normVal := scanText[start:end]
			if rule.TrimMatch != nil {
				if trimmed := rule.TrimMatch(normVal); trimmed != "" && len(trimmed) < len(normVal) {
					normVal = trimmed
					end = start + len(trimmed)
				}
			}
			if rule.Validate != nil && !rule.Validate(normVal) {
				continue
			}
			if rule.ValidateContext != nil && !rule.ValidateContext(scanText, start, end, normVal) {
				continue
			}
			origStart, origEnd := start, end
			rawVal := normVal
			if origOffsets != nil {
				origStart = origOffsets[start]
				origEnd = origOffsets[end]
				rawVal = text[origStart:origEnd]
			}
			candidates = append(candidates, candidate{
				finding: Finding{
					RuleID:     rule.ID,
					RuleName:   rule.Name,
					Category:   rule.Category,
					Value:      rawVal,
					Start:      origStart,
					End:        origEnd,
					Confidence: rule.Confidence,
				},
				priority: rule.Priority,
			})
		}
	}

	if len(candidates) == 0 {
		return nil
	}

	// Resolve overlapping matches: prefer higher priority, then longer span.
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].priority != candidates[j].priority {
			return candidates[i].priority > candidates[j].priority
		}
		lenI := candidates[i].finding.End - candidates[i].finding.Start
		lenJ := candidates[j].finding.End - candidates[j].finding.Start
		if lenI != lenJ {
			return lenI > lenJ
		}
		return candidates[i].finding.Start < candidates[j].finding.Start
	})

	var accepted []Finding
	for _, c := range candidates {
		overlaps := false
		for _, a := range accepted {
			if c.finding.Start < a.End && c.finding.End > a.Start {
				overlaps = true
				break
			}
		}
		if !overlaps {
			accepted = append(accepted, c.finding)
		}
	}

	// Sort final output left-to-right by Start offset (crucial for surgical replacement in Session 4).
	sort.Slice(accepted, func(i, j int) bool {
		return accepted[i].Start < accepted[j].Start
	})
	return accepted
}

// isFloatOrSignedIDContext reports whether a numeric candidate at text[start:end] is actually
// part of a negative signed integer ID (e.g. "blk_-4980916519894289629"), an underscore-prefixed
// identifier, or an IEEE-754 floating-point number (e.g. "2.2447565680208807", "-14.27602052598771",
// "0.5024955868721008", "2447565680208807e-05"), while preserving sentence-final punctuation.
func isFloatOrSignedIDContext(text string, start, end int) bool {
	if start > 0 {
		prev := text[start-1]
		if prev == '-' || prev == '_' {
			return true
		}
		// Reject fractional digits immediately after a decimal point ("2.2447...", "0.5024...", ".4140..."),
		// while still allowing a missing-space sentence boundary like "Card.4532-0151-1283-0366".
		if prev == '.' {
			if start == 1 {
				return true
			}
			p2 := text[start-2]
			if (p2 >= '0' && p2 <= '9') || p2 == '-' || p2 == '+' || p2 == ' ' || p2 == '\t' || p2 == '(' || p2 == '[' || p2 == ':' || p2 == '=' || p2 == ',' {
				return true
			}
		}
	}
	if end < len(text) {
		next := text[end]
		// Reject integer part of a decimal float ("4532015112830366.75"), while allowing sentence-final "4532-0151-1283-0366."
		if next == '.' && end+1 < len(text) && text[end+1] >= '0' && text[end+1] <= '9' {
			return true
		}
		// Reject scientific notation ("2447565680208807e-05" or "2447565680208807E+12")
		if (next == 'e' || next == 'E') && end+1 < len(text) {
			n2 := text[end+1]
			if n2 == '+' || n2 == '-' || (n2 >= '0' && n2 <= '9') {
				return true
			}
		}
	}
	return false
}
