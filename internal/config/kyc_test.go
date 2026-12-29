package config

import (
	"strings"
	"testing"
)

func TestSmartKYCColumnHeuristicsAndAutoForce(t *testing.T) {
	positives := []string{
		"customer_name", "Full_Name", "buyer_name", "beneficiary_name",
		"customer.first_name", "street_address", "billing-address", "date_of_birth", "dob",
		"اسم_العميل", "الاسم", "العنوان", "تاريخ_الميلاد",
	}
	for _, col := range positives {
		if !IsLikelyKYCColumn(col) {
			t.Errorf("expected IsLikelyKYCColumn(%q) = true", col)
		}
	}

	negatives := []string{"", "tx_id", "amount", "currency", "status", "created_at", "iban_hash"}
	for _, col := range negatives {
		if IsLikelyKYCColumn(col) {
			t.Errorf("expected IsLikelyKYCColumn(%q) = false", col)
		}
	}

	suggested := SuggestKYCColumns([]string{"tx_id", "customer.full_name", "Full_Name", "اسم_العميل", "amount", "street_address"})
	if len(suggested) != 3 {
		t.Fatalf("expected 3 unique sorted KYC suggestions, got %v", suggested)
	}

	cfg, err := Parse([]byte("auto_force_kyc_columns: true\n"))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if !cfg.IsForceMaskColumn("اسم_العميل") || !cfg.IsForceMaskColumn("customer.home_address") || cfg.IsForceMaskColumn("amount") {
		t.Errorf("auto_force_kyc_columns behavior incorrect")
	}

	generated := GenerateYAMLFromScan(ScanPolicyHint{
		TargetLabel:      "customers.parquet",
		SourcesScanned:   1,
		RowsScanned:      500,
		TotalMatches:     12,
		FoundCategories:  []string{"FINANCIAL", "PII"},
		SuggestedKYCCols: suggested,
		SamplePIIColumns: []string{"email", "nid"},
	})
	if !strings.Contains(generated, "auto_force_kyc_columns: true") || !strings.Contains(generated, "اسم_العميل") {
		t.Errorf("generated YAML missing expected KYC fields:\n%s", generated)
	}
	if _, err := Parse([]byte(generated)); err != nil {
		t.Fatalf("GenerateYAMLFromScan produced invalid YAML: %v\n%s", err, generated)
	}
}
