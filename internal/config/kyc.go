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

// nonPersonParentSegments prevents generic nested fields like product.name, bank.name,
// or branch.name from being misclassified as personal KYC columns.
var nonPersonParentSegments = map[string]bool{
	"product": true, "products": true, "bank": true, "banks": true, "branch": true, "branches": true,
	"company": true, "companies": true, "merchant": true, "merchants": true, "vendor": true,
	"store": true, "org": true, "organization": true, "currency": true, "country": true,
	"region": true, "city": true, "table": true, "schema": true, "database": true, "db": true,
	"file": true, "bucket": true, "service": true, "app": true, "plan": true, "tier": true,
	"rule": true, "category": true, "status": true, "role": true, "channel": true, "device": true,
	"item": true, "items": true, "asset": true, "campaign": true, "project": true, "team": true,
}

// IsLikelyKYCColumn returns true if col (or its nested leaf name) matches common English or Arabic
// banking KYC columns (customer names, addresses, dates of birth) that benefit from force_mask_columns.
func IsLikelyKYCColumn(col string) bool {
	full := normalizeParquetLogicalPath(col)
	if full == "" {
		return false
	}
	parent := ""
	leaf := full
	if idx := strings.LastIndexAny(full, ".!"); idx >= 0 {
		parent = full[:idx]
		leaf = full[idx+1:]
		if pIdx := strings.LastIndexAny(parent, ".!"); pIdx >= 0 {
			parent = parent[pIdx+1:]
		}
		// Strip array index brackets like "items[0]" -> "items".
		if br := strings.Index(parent, "["); br >= 0 {
			parent = parent[:br]
		}
	}
	leaf = strings.TrimPrefix(leaf, "@")
	leaf = strings.ReplaceAll(leaf, "-", "_")
	leaf = strings.ReplaceAll(leaf, " ", "_")
	// Guard bare "name" / "address" under non-person parent entities (product.name, bank.name, branch.address).
	if (leaf == "name" || leaf == "address") && parent != "" && nonPersonParentSegments[parent] {
		return false
	}
	if kycColumnExactNames[leaf] {
		return true
	}
	for _, suf := range kycColumnSuffixes {
		if strings.HasSuffix(leaf, suf) {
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
		if !IsLikelyKYCColumn(clean) {
			continue
		}
		logical := normalizeParquetLogicalPath(clean)
		leaf := logical
		if idx := strings.LastIndexAny(logical, ".!"); idx >= 0 {
			leaf = logical[idx+1:]
		}
		leaf = strings.TrimPrefix(leaf, "@")
		// Keep full qualified path when bare "name" or "address" is nested (e.g. "customer.name" or "customers!name")
		// so force_mask_columns doesn't over-broadly match unrelated columns.
		suggestion := leaf
		if (leaf == "name" || leaf == "address") && strings.ContainsAny(logical, ".!") {
			suggestion = logical
		}
		if !seen[suggestion] {
			seen[suggestion] = true
			out = append(out, suggestion)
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
	cleanLine := func(s string) string {
		return strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ").Replace(s)
	}
	var b strings.Builder
	b.WriteString("# piism.yaml — Generated automatically by `piism init --from-scan`\n")
	fmt.Fprintf(&b, "# Source: %s (%d source(s), %d row(s), %d finding(s))\n",
		cleanLine(h.TargetLabel), h.SourcesScanned, h.RowsScanned, h.TotalMatches)
	if len(h.SamplePIIColumns) > 0 {
		cleanCols := make([]string, len(h.SamplePIIColumns))
		for i, c := range h.SamplePIIColumns {
			cleanCols[i] = cleanLine(c)
		}
		fmt.Fprintf(&b, "# Columns with detected structured PII/secrets: %s\n", strings.Join(cleanCols, ", "))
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
			fmt.Fprintf(&b, "  - %q\n", cleanLine(col))
		}
	}

	b.WriteString("\n# Allowlisted columns or synthetic test patterns:\nignore_columns:\n  - \"*_hash\"\nignore_patterns:\n  - \"*@company.internal\"\n")
	return b.String()
}
