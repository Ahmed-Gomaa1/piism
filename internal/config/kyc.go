package config

import (
	"fmt"
	"sort"
	"strings"
)

// kycColumnExactNames lists common English & Arabic banking/KYC personal-data column names
// that typically contain unstructured names, addresses, or dates of birth not matched by regex rules.
var kycColumnExactNames = map[string]bool{
	// English personal name columns
	"name": true, "full_name": true, "fullname": true,
	"customer_name": true, "client_name": true, "holder_name": true,
	"account_holder": true, "account_holder_name": true, "beneficiary_name": true,
	"buyer_name": true, "sender_name": true, "recipient_name": true,
	"first_name": true, "firstname": true, "last_name": true, "lastname": true,
	"middle_name": true, "surname": true, "given_name": true,
	"mother_name": true, "mothers_maiden_name": true, "guardian_name": true,
	// English address & DOB columns
	"address": true, "street_address": true, "home_address": true,
	"mailing_address": true, "billing_address": true, "residential_address": true,
	"residence": true, "dob": true, "date_of_birth": true, "birth_date": true, "birthdate": true,
	// Arabic banking/KYC column names
	"الاسم": true, "الاسم_الكامل": true, "اسم_العميل": true, "اسم_المستفيد": true,
	"الاسم_الاول": true, "الاسم_الأول": true, "اسم_العائلة": true, "اسم_الام": true, "اسم_الأم": true,
	"العنوان": true, "عنوان_العميل": true, "محل_الاقامة": true, "محل_الإقامة": true,
	"تاريخ_الميلاد": true,
}

var kycColumnSuffixes = []string{
	"_full_name", "_customer_name", "_client_name", "_holder_name",
	"_beneficiary_name", "_first_name", "_last_name", "_street_address",
	"_home_address", "_mailing_address", "_billing_address", "_date_of_birth",
}

// IsLikelyKYCColumn returns true if col (or its nested leaf name) matches common English or Arabic
// banking KYC columns (customer names, addresses, dates of birth) that benefit from force_mask_columns.
func IsLikelyKYCColumn(col string) bool {
	norm := strings.ToLower(strings.TrimSpace(col))
	if norm == "" {
		return false
	}
	if idx := strings.LastIndex(norm, "."); idx >= 0 {
		norm = norm[idx+1:]
	}
	norm = strings.ReplaceAll(norm, "-", "_")
	norm = strings.ReplaceAll(norm, " ", "_")
	if kycColumnExactNames[norm] {
		return true
	}
	for _, suf := range kycColumnSuffixes {
		if strings.HasSuffix(norm, suf) {
			return true
		}
	}
	return false
}

// SuggestKYCColumns returns a deterministic sorted list of unique column names from observedCols
// that match IsLikelyKYCColumn.
func SuggestKYCColumns(observedCols []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, col := range observedCols {
		clean := strings.TrimSpace(col)
		if clean == "" {
			continue
		}
		leaf := clean
		if idx := strings.LastIndex(clean, "."); idx >= 0 {
			leaf = clean[idx+1:]
		}
		low := strings.ToLower(leaf)
		if IsLikelyKYCColumn(low) && !seen[low] {
			seen[low] = true
			out = append(out, leaf)
		}
	}
	sort.Strings(out)
	return out
}

// ScanPolicyHint captures summarized findings used by `piism init --from-scan` to generate piism.yaml.
type ScanPolicyHint struct {
	TargetLabel      string
	SourcesScanned   int
	RowsScanned      int
	TotalMatches     int
	FoundCategories  []string
	SuggestedKYCCols []string
	SamplePIIColumns []string
}

// GenerateYAMLFromScan builds a ready-to-edit piism.yaml tailored to what a scan actually discovered.
func GenerateYAMLFromScan(h ScanPolicyHint) string {
	var b strings.Builder
	b.WriteString("# piism.yaml — Generated automatically by `piism init --from-scan`\n")
	fmt.Fprintf(&b, "# Source: %s (%d source(s), %d row(s), %d finding(s))\n",
		h.TargetLabel, h.SourcesScanned, h.RowsScanned, h.TotalMatches)
	if len(h.SamplePIIColumns) > 0 {
		fmt.Fprintf(&b, "# Columns with detected structured PII/secrets: %s\n", strings.Join(h.SamplePIIColumns, ", "))
	}
	b.WriteString("\nexclude_rules: []\n\n")

	cats := h.FoundCategories
	if len(cats) == 0 {
		cats = []string{"FINANCIAL", "PII", "SECRET"}
	}
	b.WriteString("# Fail CI (exit 1) when findings match these categories:\nfail_on_categories:\n")
	for _, c := range cats {
		fmt.Fprintf(&b, "  - %s\n", c)
	}

	b.WriteString("\n# Automatically pseudonymize common KYC name/address/DOB columns during `piism mask`:\n")
	b.WriteString("auto_force_kyc_columns: true\n\n")

	b.WriteString("# Explicitly force-masked columns (suggested from observed column headers):\n")
	if len(h.SuggestedKYCCols) == 0 {
		b.WriteString("force_mask_columns:\n  - customer_name\n  - full_name\n")
	} else {
		b.WriteString("force_mask_columns:\n")
		for _, col := range h.SuggestedKYCCols {
			fmt.Fprintf(&b, "  - %s\n", col)
		}
	}

	b.WriteString("\n# Allowlisted columns or synthetic test patterns:\nignore_columns:\n  - \"*_hash\"\nignore_patterns:\n  - \"*@company.internal\"\n")
	return b.String()
}
