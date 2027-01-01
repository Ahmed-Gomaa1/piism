package report

import (
	"fmt"
	"html/template"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/Ahmed-Gomaa1/piism/internal/config"
	"github.com/Ahmed-Gomaa1/piism/internal/detector"
	"github.com/Ahmed-Gomaa1/piism/internal/engine"
)

// InventoryRow aggregates findings by (Source, Column, RuleID) for governance/audit reporting.
type InventoryRow struct {
	Source         string
	Column         string
	RuleID         string
	RuleName       string
	Category       detector.Category
	HitCount       int
	Regulation     string
	Recommendation string
}

// BuildInventory summarizes raw scan matches into a deduplicated, sorted PII Inventory Matrix.
func BuildInventory(rep engine.Report) []InventoryRow {
	type invKey struct {
		src, col, rule string
	}
	agg := make(map[invKey]*InventoryRow)
	for _, m := range rep.Matches {
		k := invKey{src: m.File, col: m.Column, rule: m.RuleID}
		row, ok := agg[k]
		if !ok {
			row = &InventoryRow{
				Source:         m.File,
				Column:         m.Column,
				RuleID:         m.RuleID,
				RuleName:       m.RuleName,
				Category:       m.Category,
				Regulation:     regulationMapping(m.RuleID, m.Category),
				Recommendation: remediationAdvice(m.RuleID, m.Category),
			}
			agg[k] = row
		}
		row.HitCount++
	}

	out := make([]InventoryRow, 0, len(agg))
	for _, r := range agg {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		if out[i].HitCount != out[j].HitCount {
			return out[i].HitCount > out[j].HitCount
		}
		if out[i].Column != out[j].Column {
			return out[i].Column < out[j].Column
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
}

func regulationMapping(ruleID string, cat detector.Category) string {
	switch ruleID {
	case "PII001":
		return "PCI-DSS Req. 3 / Egypt Law 151"
	case "PII002", "PII011":
		return "GDPR Art. 4(5) / Banking Secrecy"
	case "PII004":
		return "Egypt PDPL (Law 151/2020) / KYC"
	case "PII003", "PII005", "PII009", "PII010", "PII014":
		return "GDPR Art. 4(5) & Art. 32 / Law 151"
	default:
		if cat == detector.CategorySecret {
			return "ISO 27001 / Secret Hygiene"
		}
		return "Internal Governance Policy"
	}
}

func remediationAdvice(ruleID string, cat detector.Category) string {
	if cat == detector.CategorySecret {
		return "Revoke & rotate credential; remove from dataset/logs"
	}
	return "Pseudonymize with --mode hmac (--key-env PIISM_KEY)"
}

// WriteComplianceMarkdown renders a clean Data Privacy & Compliance Audit Report in Markdown.
func WriteComplianceMarkdown(w io.Writer, version string, rep engine.Report, observedCols []string) error {
	inv := BuildInventory(rep)
	kycSuggestions := config.SuggestKYCColumns(observedCols)

	status := "PASS (0 leaks detected)"
	if rep.FailingMatches > 0 {
		status = fmt.Sprintf("FAIL (%d failing leak(s) detected)", rep.FailingMatches)
	} else if rep.TotalMatches > 0 {
		status = fmt.Sprintf("WARN (%d non-failing match(es))", rep.TotalMatches)
	}

	var b strings.Builder
	b.WriteString("# piism Data Privacy & Compliance Report\n\n")
	fmt.Fprintf(&b, "- **Tool Version:** `piism v%s`\n", version)
	fmt.Fprintf(&b, "- **Generated (UTC):** `%s`\n", time.Now().UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "- **Audit Status:** **%s**\n", status)
	fmt.Fprintf(&b, "- **Coverage:** `%d` source(s) · `%d` row(s) scanned in `%dms`\n", rep.FilesScanned, rep.RowsScanned, rep.DurationMs)
	fmt.Fprintf(&b, "- **Findings:** `%d` total (`%d` failing policy)\n", rep.TotalMatches, rep.FailingMatches)
	if rep.Truncated {
		fmt.Fprintf(&b, "- **Notice:** Detailed match list was capped at `%d` entries to bound memory; inventory counts below reflect the captured subset.\n", len(rep.Matches))
	}
	b.WriteString("\n")

	b.WriteString("## 1. Sensitive Data Inventory Matrix\n\n")
	if len(inv) == 0 {
		b.WriteString("No structured PII, financial identifiers, or hardcoded credentials were detected.\n\n")
	} else {
		b.WriteString("| Source | Column | Rule | Category | Hits | Regulatory Scope | Recommended Action |\n")
		b.WriteString("| :--- | :--- | :--- | :--- | ---: | :--- | :--- |\n")
		for _, r := range inv {
			fmt.Fprintf(&b, "| %s | %s | %s (%s) | %s | %d | %s | %s |\n",
				mdInlineCode(r.Source, true),
				mdInlineCode(r.Column, true),
				mdInlineCode(r.RuleID, true),
				sanitizeMDText(r.RuleName, true),
				mdInlineCode(string(r.Category), true),
				r.HitCount, r.Regulation, r.Recommendation)
		}
		b.WriteString("\n")
	}

	b.WriteString("## 2. Suggested KYC Columns (`force_mask_columns`)\n\n")
	if len(kycSuggestions) == 0 {
		b.WriteString("No additional unstructured name/address/DOB columns were inferred from scanned headers.\n\n")
	} else {
		b.WriteString("The following columns matched English/Arabic KYC naming heuristics and should be added to `force_mask_columns` (or masked via `--auto-kyc`):\n\n")
		for _, col := range kycSuggestions {
			fmt.Fprintf(&b, "- %s\n", mdInlineCode(col, false))
		}
		b.WriteString("\n")
	}

	b.WriteString("## 3. Compliance Notice\n\n")
	b.WriteString("- Keyed `HMAC-SHA256` output constitutes **pseudonymization** under GDPR Art. 4(5) and Egypt PDPL (Law 151/2020) while the secret key exists. Store keys separately from masked datasets.\n")
	b.WriteString("- Plain free-text names and addresses are not detected via NER; use `force_mask_columns` or `--auto-kyc` for structured tables.\n")

	_, err := io.WriteString(w, b.String())
	return err
}

func sanitizeMDText(s string, inTable bool) string {
	s = strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ").Replace(s)
	if inTable {
		s = strings.ReplaceAll(s, "|", "\\|")
	}
	return s
}

// mdInlineCode wraps untrusted text in a CommonMark/GFM inline code span with a fence
// strictly longer than any backtick run inside s, preventing Markdown/table/HTML injection.
func mdInlineCode(s string, inTable bool) string {
	clean := sanitizeMDText(s, inTable)
	maxRun, cur := 0, 0
	for i := 0; i < len(clean); i++ {
		if clean[i] == '`' {
			cur++
			if cur > maxRun {
				maxRun = cur
			}
		} else {
			cur = 0
		}
	}
	fence := strings.Repeat("`", maxRun+1)
	if strings.HasPrefix(clean, "`") || strings.HasSuffix(clean, "`") || strings.HasPrefix(clean, " ") || strings.HasSuffix(clean, " ") {
		return fence + " " + clean + " " + fence
	}
	return fence + clean + fence
}

const complianceHTMLTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>piism Compliance Audit Report</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 32px; color: #0f172a; background: #f8fafc; }
  .card { background: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 24px; max-width: 1100px; margin: 0 auto; box-shadow: 0 1px 3px rgba(0,0,0,0.05); }
  h1 { margin-top: 0; font-size: 1.5rem; }
  h2 { font-size: 1.1rem; margin-top: 28px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; }
  .meta { display: flex; flex-wrap: wrap; gap: 16px; margin: 16px 0; }
  .kpi { background: #f1f5f9; padding: 12px 16px; border-radius: 8px; min-width: 150px; }
  .kpi .label { font-size: 0.78rem; color: #475569; text-transform: uppercase; }
  .kpi .val { font-size: 1.2rem; font-weight: 700; margin-top: 4px; }
  .badge-pass { color: #065f46; background: #d1fae5; padding: 3px 10px; border-radius: 99px; font-weight: 600; font-size: 0.85rem; }
  .badge-warn { color: #92400e; background: #fef3c7; padding: 3px 10px; border-radius: 99px; font-weight: 600; font-size: 0.85rem; }
  .badge-fail { color: #991b1b; background: #fee2e2; padding: 3px 10px; border-radius: 99px; font-weight: 600; font-size: 0.85rem; }
  table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 0.9rem; }
  th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid #e2e8f0; }
  th { background: #f8fafc; color: #334155; font-weight: 600; }
  code { background: #f1f5f9; padding: 2px 5px; border-radius: 4px; font-size: 0.85em; }
  .note { font-size: 0.85rem; color: #475569; margin-top: 24px; }
</style>
</head>
<body>
<div class="card">
  <h1>piism Data Privacy &amp; Compliance Report
    {{if .Failed}}<span class="badge-fail">FAIL ({{.FailingMatches}} failing)</span>{{else if .Warned}}<span class="badge-warn">WARN ({{.TotalMatches}} non-failing)</span>{{else}}<span class="badge-pass">PASS</span>{{end}}
  </h1>
  <div class="meta">
    <div class="kpi"><div class="label">Version</div><div class="val">v{{.Version}}</div></div>
    <div class="kpi"><div class="label">Sources</div><div class="val">{{.FilesScanned}}</div></div>
    <div class="kpi"><div class="label">Rows Scanned</div><div class="val">{{.RowsScanned}}</div></div>
    <div class="kpi"><div class="label">Total Findings</div><div class="val">{{.TotalMatches}}</div></div>
    <div class="kpi"><div class="label">Duration</div><div class="val">{{.DurationMs}}ms</div></div>
  </div>
  {{if .Truncated}}<p class="note"><strong>Notice:</strong> Detailed match list was capped at {{.CapturedMatches}} entries to bound memory; inventory hit counts reflect the captured subset.</p>{{end}}

  <h2>1. Sensitive Data Inventory Matrix</h2>
  {{if .Inventory}}
  <table>
    <thead><tr><th>Source</th><th>Column</th><th>Rule</th><th>Category</th><th>Hits</th><th>Regulatory Scope</th><th>Recommended Action</th></tr></thead>
    <tbody>
    {{range .Inventory}}
      <tr>
        <td><code>{{.Source}}</code></td>
        <td><code>{{.Column}}</code></td>
        <td><code>{{.RuleID}}</code> ({{.RuleName}})</td>
        <td><code>{{.Category}}</code></td>
        <td>{{.HitCount}}</td>
        <td>{{.Regulation}}</td>
        <td>{{.Recommendation}}</td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{else}}
  <p>No structured PII, financial identifiers, or hardcoded credentials were detected.</p>
  {{end}}

  <h2>2. Suggested KYC Columns (<code>force_mask_columns</code>)</h2>
  {{if .KYCSuggestions}}
  <p>Inferred from scanned column headers (English &amp; Arabic heuristics):</p>
  <ul>{{range .KYCSuggestions}}<li><code>{{.}}</code></li>{{end}}</ul>
  {{else}}
  <p>No additional unstructured name/address/DOB columns were inferred from scanned headers.</p>
  {{end}}

  <p class="note">Generated UTC {{.GeneratedAt}}. Keyed HMAC-SHA256 output constitutes pseudonymization under GDPR Art. 4(5) and Egypt PDPL (Law 151/2020) while the secret key exists.</p>
</div>
</body>
</html>
`

var parsedComplianceTmpl = template.Must(template.New("compliance").Parse(complianceHTMLTemplate))

// WriteComplianceHTML renders a self-contained, offline, XSS-safe HTML Data Privacy Audit Report.
func WriteComplianceHTML(w io.Writer, version string, rep engine.Report, observedCols []string) error {
	data := struct {
		Version         string
		GeneratedAt     string
		Failed          bool
		Warned          bool
		Truncated       bool
		CapturedMatches int
		FilesScanned    int
		RowsScanned     int
		TotalMatches    int
		FailingMatches  int
		DurationMs      int64
		Inventory       []InventoryRow
		KYCSuggestions  []string
	}{
		Version:         version,
		GeneratedAt:     time.Now().UTC().Format(time.RFC3339),
		Failed:          rep.FailingMatches > 0,
		Warned:          rep.FailingMatches == 0 && rep.TotalMatches > 0,
		Truncated:       rep.Truncated,
		CapturedMatches: len(rep.Matches),
		FilesScanned:    rep.FilesScanned,
		RowsScanned:     rep.RowsScanned,
		TotalMatches:    rep.TotalMatches,
		FailingMatches:  rep.FailingMatches,
		DurationMs:      rep.DurationMs,
		Inventory:       BuildInventory(rep),
		KYCSuggestions:  config.SuggestKYCColumns(observedCols),
	}
	return parsedComplianceTmpl.Execute(w, data)
}
