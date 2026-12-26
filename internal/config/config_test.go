package config

import (
	"testing"

	"github.com/Ahmed-Gomaa1/piism/internal/detector"
)

func TestStarterYAMLValid(t *testing.T) {
	cfg, err := Parse([]byte(StarterYAML()))
	if err != nil {
		t.Fatalf("StarterYAML failed to parse: %v", err)
	}
	rules, err := cfg.CompileCustomRules()
	if err != nil || len(rules) != 1 || rules[0].ID != "BANK001" {
		t.Fatalf("expected BANK001 custom rule, got %+v (err=%v)", rules, err)
	}
	if cfg.MaskPrefixFor("BANK001") != "CIF_" {
		t.Errorf("expected mask prefix CIF_, got %q", cfg.MaskPrefixFor("BANK001"))
	}
	if !cfg.ShouldIgnoreColumn("merchant_support_email") || !cfg.ShouldIgnoreColumn("customer.email_hash") {
		t.Errorf("ignore_columns matching failed")
	}
	if !cfg.ShouldIgnoreValue("ops@company.internal") || cfg.ShouldIgnoreValue("ops@bank.de") {
		t.Errorf("ignore_patterns matching failed")
	}
	if !cfg.IsForceMaskColumn("customer_name") || !cfg.IsForceMaskColumn("payload.full_name") {
		t.Errorf("force_mask_columns matching failed")
	}
}

func TestConfigValidationErrors(t *testing.T) {
	badRegex := `
custom_rules:
  - id: BAD1
    pattern: "[unclosed"
`
	if _, err := Parse([]byte(badRegex)); err == nil {
		t.Errorf("expected error for invalid custom regex")
	}

	badCat := `
fail_on_categories:
  - UNKNOWN_CAT
`
	if _, err := Parse([]byte(badCat)); err == nil {
		t.Errorf("expected error for invalid fail_on_categories")
	}
}

func TestFailOnCategories(t *testing.T) {
	raw := `
fail_on_categories:
  - FINANCIAL
  - SECRET
`
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if !cfg.ShouldFailOnCategory(detector.CategoryFinancial) {
		t.Errorf("expected FINANCIAL to fail")
	}
	if !cfg.ShouldFailOnCategory(detector.CategorySecret) {
		t.Errorf("expected SECRET to fail")
	}
	if cfg.ShouldFailOnCategory(detector.CategoryPII) {
		t.Errorf("expected PII NOT to fail when excluded from fail_on_categories")
	}
}
