package config

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/Ahmed-Gomaa1/piism/internal/detector"
	"gopkg.in/yaml.v3"
)

// CustomRuleSpec defines a user-supplied regex rule in piism.yaml (e.g., bank CIF IDs).
type CustomRuleSpec struct {
	ID         string `yaml:"id"`
	Name       string `yaml:"name"`
	Category   string `yaml:"category"`    // FINANCIAL | PII | SECRET
	Confidence string `yaml:"confidence"`  // high | medium
	Pattern    string `yaml:"pattern"`     // Go RE2 regular expression
	MaskPrefix string `yaml:"mask_prefix"` // Optional HMAC token prefix (e.g. "CIF_")
}

// Config holds the full governance policy loaded from piism.yaml / .piism.yaml.
type Config struct {
	OnlyRules           []string         `yaml:"only_rules"`
	ExcludeRules        []string         `yaml:"exclude_rules"`
	FailOnCategories    []string         `yaml:"fail_on_categories"`
	IgnoreColumns       []string         `yaml:"ignore_columns"`
	IgnorePatterns      []string         `yaml:"ignore_patterns"`
	ForceMaskColumns    []string         `yaml:"force_mask_columns"`
	AutoForceKYCColumns bool             `yaml:"auto_force_kyc_columns"`
	ExtraCardBINs       []string         `yaml:"extra_card_bins"`
	CustomRules         []CustomRuleSpec `yaml:"custom_rules"`

	// Precomputed lookup helpers populated during Load / Parse.
	failCatSet   map[detector.Category]bool
	maskPrefixes map[string]string
}

// Default returns a permissive default policy with no overrides.
func Default() *Config {
	return &Config{
		failCatSet:   map[detector.Category]bool{},
		maskPrefixes: map[string]string{},
	}
}

// Load discovers and parses piism.yaml (or an explicit path).
// If explicitPath is empty and no default file exists, returns Default(), "", nil.
func Load(explicitPath string) (*Config, string, error) {
	chosen := strings.TrimSpace(explicitPath)
	if chosen == "" {
		for _, candidate := range []string{"piism.yaml", ".piism.yaml"} {
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
				chosen = candidate
				break
			}
		}
	}
	if chosen == "" {
		return Default(), "", nil
	}

	raw, err := os.ReadFile(chosen)
	if err != nil {
		return nil, chosen, fmt.Errorf("reading config %s: %w", chosen, err)
	}
	cfg, err := Parse(raw)
	if err != nil {
		return nil, chosen, fmt.Errorf("parsing config %s: %w", chosen, err)
	}
	return cfg, chosen, nil
}

// Parse parses YAML bytes into a validated Config.
func Parse(raw []byte) (*Config, error) {
	cfg := Default()
	if len(strings.TrimSpace(string(raw))) == 0 {
		return cfg, nil
	}
	if err := yaml.Unmarshal(raw, cfg); err != nil {
		return nil, err
	}
	if err := cfg.prepare(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) prepare() error {
	c.failCatSet = make(map[detector.Category]bool)
	for _, rawCat := range c.FailOnCategories {
		cat := detector.Category(strings.ToUpper(strings.TrimSpace(rawCat)))
		switch cat {
		case detector.CategoryFinancial, detector.CategoryPII, detector.CategorySecret:
			c.failCatSet[cat] = true
		case "":
			continue
		default:
			return fmt.Errorf("invalid fail_on_categories entry %q (use FINANCIAL, PII, or SECRET)", rawCat)
		}
	}

	c.maskPrefixes = make(map[string]string)
	for idx, cr := range c.CustomRules {
		id := strings.ToUpper(strings.TrimSpace(cr.ID))
		if id == "" {
			return fmt.Errorf("custom_rules[%d] missing required 'id'", idx)
		}
		if strings.TrimSpace(cr.Pattern) == "" {
			return fmt.Errorf("custom_rules[%d] (%s) missing required 'pattern'", idx, id)
		}
		if _, err := regexp.Compile(cr.Pattern); err != nil {
			return fmt.Errorf("custom_rules[%d] (%s) invalid regex %q: %w", idx, id, cr.Pattern, err)
		}
		if cr.MaskPrefix != "" {
			c.maskPrefixes[id] = cr.MaskPrefix
		}
	}
	cleanBINs := make([]string, 0, len(c.ExtraCardBINs))
	for idx, rawBIN := range c.ExtraCardBINs {
		bin := strings.TrimSpace(rawBIN)
		if bin == "" {
			continue
		}
		if len(bin) < 2 || len(bin) > 8 {
			return fmt.Errorf("extra_card_bins[%d] %q must be 2 to 8 digits", idx, rawBIN)
		}
		for i := 0; i < len(bin); i++ {
			if bin[i] < '0' || bin[i] > '9' {
				return fmt.Errorf("extra_card_bins[%d] %q must contain ASCII digits only", idx, rawBIN)
			}
		}
		cleanBINs = append(cleanBINs, bin)
	}
	c.ExtraCardBINs = cleanBINs

	return nil
}

// CompileCustomRules converts validated CustomRuleSpec entries into detector.Rule structs.
func (c *Config) CompileCustomRules() ([]detector.Rule, error) {
	if c == nil || len(c.CustomRules) == 0 {
		return nil, nil
	}
	out := make([]detector.Rule, 0, len(c.CustomRules))
	for _, cr := range c.CustomRules {
		re, err := regexp.Compile(cr.Pattern)
		if err != nil {
			return nil, fmt.Errorf("compiling custom rule %s: %w", cr.ID, err)
		}
		id := strings.ToUpper(strings.TrimSpace(cr.ID))
		name := strings.TrimSpace(cr.Name)
		if name == "" {
			name = strings.ToLower(id)
		}
		cat := detector.Category(strings.ToUpper(strings.TrimSpace(cr.Category)))
		if cat == "" {
			cat = detector.CategoryPII
		}
		conf := strings.ToLower(strings.TrimSpace(cr.Confidence))
		if conf == "" {
			conf = "high"
		}
		out = append(out, detector.Rule{
			ID:         id,
			Name:       name,
			Category:   cat,
			Confidence: conf,
			Priority:   96, // Custom org rules take precedence over generic patterns
			Pattern:    re,
			Validate:   nil,
		})
	}
	return out, nil
}

// MaskPrefixFor returns a custom HMAC prefix configured for ruleID, if any.
func (c *Config) MaskPrefixFor(ruleID string) string {
	if c == nil {
		return ""
	}
	return c.maskPrefixes[strings.ToUpper(ruleID)]
}

// ShouldIgnoreColumn checks if a CSV/Parquet/JSON column matches ignore_columns (supports '*' globs).
func (c *Config) ShouldIgnoreColumn(col string) bool {
	if c == nil || len(c.IgnoreColumns) == 0 {
		return false
	}
	return matchColumnList(col, c.IgnoreColumns)
}

// IsForceMaskColumn checks if a column should always be pseudonymized even without a regex PII match.
// Honors both explicit force_mask_columns globs and auto_force_kyc_columns English/Arabic column-name heuristics.
func (c *Config) IsForceMaskColumn(col string) bool {
	if c == nil {
		return false
	}
	if len(c.ForceMaskColumns) > 0 && matchColumnList(col, c.ForceMaskColumns) {
		return true
	}
	if c.AutoForceKYCColumns && IsLikelyKYCColumn(col) {
		return true
	}
	return false
}

// stripArrayIndices removes JSON array index brackets (e.g. "customers[0].name" -> "customers.name")
// so policy globs and init --from-scan suggestions match identically across scan and mask.
func stripArrayIndices(s string) string {
	if !strings.Contains(s, "[") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	inBracket := false
	for i := 0; i < len(s); i++ {
		if s[i] == '[' {
			inBracket = true
			continue
		}
		if s[i] == ']' {
			inBracket = false
			continue
		}
		if !inBracket {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// normalizeParquetLogicalPath strips Parquet LIST/MAP internal wrapper suffixes and JSON array indices
// (e.g. "tags.list.element" -> "tags", "customers[0].name" -> "customers.name") so column policies match naturally.
func normalizeParquetLogicalPath(col string) string {
	s := stripArrayIndices(strings.ToLower(strings.TrimSpace(col)))
	for {
		switch {
		case strings.HasSuffix(s, ".list.element"):
			s = strings.TrimSuffix(s, ".list.element")
		case strings.HasSuffix(s, ".list.item"):
			s = strings.TrimSuffix(s, ".list.item")
		case strings.HasSuffix(s, ".key_value.value"):
			s = strings.TrimSuffix(s, ".key_value.value")
		case strings.HasSuffix(s, ".key_value.key"):
			s = strings.TrimSuffix(s, ".key_value.key")
		default:
			return s
		}
	}
}

// wildcardMatch matches '*' (any sequence including '/') and '?' (any single rune) in O(N*M) time.
func wildcardMatch(pattern, s string) bool {
	p := []rune(pattern)
	t := []rune(s)
	pi, ti := 0, 0
	starIdx, matchIdx := -1, 0
	for ti < len(t) {
		if pi < len(p) && (p[pi] == '?' || p[pi] == t[ti]) {
			pi++
			ti++
		} else if pi < len(p) && p[pi] == '*' {
			starIdx = pi
			matchIdx = ti
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			ti = matchIdx
		} else {
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

func matchColumnList(col string, patterns []string) bool {
	lowCol := strings.ToLower(strings.TrimSpace(col))
	logicalCol := normalizeParquetLogicalPath(lowCol)
	// Also test the leaf segment of nested paths (e.g., "customer.full_name", "Customers!customer_name", "Node.@email").
	leaf := logicalCol
	if idx := strings.LastIndexAny(logicalCol, ".!"); idx >= 0 {
		leaf = logicalCol[idx+1:]
	}
	leaf = strings.TrimPrefix(leaf, "@")
	for _, pat := range patterns {
		lowPat := strings.ToLower(strings.TrimSpace(pat))
		if lowPat == "" {
			continue
		}
		if lowCol == lowPat || logicalCol == lowPat || leaf == lowPat {
			return true
		}
		if wildcardMatch(lowPat, lowCol) || wildcardMatch(lowPat, logicalCol) || wildcardMatch(lowPat, leaf) {
			return true
		}
	}
	return false
}

// ShouldIgnoreValue checks if a detected token value matches any ignore_patterns entry
// (supports '*' wildcards across '/' so DB URIs and URLs match cleanly).
func (c *Config) ShouldIgnoreValue(val string) bool {
	if c == nil || len(c.IgnorePatterns) == 0 {
		return false
	}
	lowVal := strings.ToLower(strings.TrimSpace(val))
	for _, pat := range c.IgnorePatterns {
		lowPat := strings.ToLower(strings.TrimSpace(pat))
		if lowPat == "" {
			continue
		}
		if lowVal == lowPat || wildcardMatch(lowPat, lowVal) {
			return true
		}
	}
	return false
}

// ShouldFailOnCategory returns true if a finding in cat should cause exit code 1.
func (c *Config) ShouldFailOnCategory(cat detector.Category) bool {
	if c == nil || len(c.failCatSet) == 0 {
		return true // Default: fail on all categories
	}
	return c.failCatSet[cat]
}

// StarterYAML returns a clean starter piism.yaml created by `piism init`.
func StarterYAML() string {
	return `# piism.yaml — GDPR / PCI-DSS Governance Policy
# Docs: https://github.com/Ahmed-Gomaa1/piism

# Optional: restrict to specific rule IDs, or exclude noisy ones
# only_rules: [PII001, PII002, PII003]
exclude_rules: []

# Exit with code 1 in CI only when findings belong to these categories (FINANCIAL, PII, SECRET)
fail_on_categories:
  - FINANCIAL
  - PII
  - SECRET

# Columns to skip during scanning (case-insensitive, supports * wildcards)
ignore_columns:
  - merchant_support_email
  - "*_hash"

# Allowlisted values (e.g., synthetic test domains)
ignore_patterns:
  - "*@company.internal"

# Columns to ALWAYS pseudonymize during 'piism mask' even if they contain plain names/addresses
force_mask_columns:
  - customer_name
  - full_name

# Organization-specific rules (example: banking CIF customer numbers)
custom_rules:
  - id: BANK001
    name: bank-cif-number
    category: FINANCIAL
    confidence: high
    pattern: '\bCIF-\d{8}\b'
    mask_prefix: "CIF_"
`
}
