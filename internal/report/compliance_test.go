package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Ahmed-Gomaa1/piism/internal/detector"
	"github.com/Ahmed-Gomaa1/piism/internal/engine"
)

func TestComplianceMarkdownAndHTMLReports(t *testing.T) {
	rep := engine.Report{
		FilesScanned:   2,
		RowsScanned:    500,
		TotalMatches:   3,
		FailingMatches: 3,
		DurationMs:     42,
		Matches: []engine.Match{
			{File: "postgres:public.customers", Row: 1, Column: "nid", RuleID: "PII004", RuleName: "egyptian-national-id", Category: detector.CategoryPII, Failing: true},
			{File: "postgres:public.customers", Row: 2, Column: "nid", RuleID: "PII004", RuleName: "egyptian-national-id", Category: detector.CategoryPII, Failing: true},
			{File: "bank.parquet", Row: 1, Column: "<script>alert(1)</script>", RuleID: "PII001", RuleName: "credit-card-pan", Category: detector.CategoryFinancial, Failing: true},
		},
	}
	observedCols := []string{"tx_id", "customer_name", "اسم_العميل", "nid"}

	var mdBuf bytes.Buffer
	if err := WriteComplianceMarkdown(&mdBuf, "0.8.0", rep, observedCols); err != nil {
		t.Fatalf("WriteComplianceMarkdown failed: %v", err)
	}
	md := mdBuf.String()
	if !strings.Contains(md, "Egypt PDPL (Law 151/2020)") || !strings.Contains(md, "PCI-DSS Req. 3") || !strings.Contains(md, "اسم_العميل") {
		t.Errorf("Markdown compliance report missing expected sections:\n%s", md)
	}

	var htmlBuf bytes.Buffer
	if err := WriteComplianceHTML(&htmlBuf, "0.8.0", rep, observedCols); err != nil {
		t.Fatalf("WriteComplianceHTML failed: %v", err)
	}
	htmlStr := htmlBuf.String()
	if !strings.Contains(htmlStr, "FAIL (3 failing)") || !strings.Contains(htmlStr, "اسم_العميل") {
		t.Errorf("HTML compliance report missing expected content")
	}
	// Verify html/template properly escapes untrusted column names (XSS safety).
	if strings.Contains(htmlStr, "<script>alert(1)</script>") || !strings.Contains(htmlStr, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Errorf("HTML compliance report did NOT escape script tag!")
	}

	// Verify clean 0-leak report renders PASS cleanly.
	var cleanMD, cleanHTML bytes.Buffer
	cleanRep := engine.Report{FilesScanned: 1, RowsScanned: 100}
	if err := WriteComplianceMarkdown(&cleanMD, "0.8.0", cleanRep, nil); err != nil || !strings.Contains(cleanMD.String(), "PASS") {
		t.Errorf("clean Markdown report failed: %v", err)
	}
	if err := WriteComplianceHTML(&cleanHTML, "0.8.0", cleanRep, nil); err != nil || !strings.Contains(cleanHTML.String(), "PASS") {
		t.Errorf("clean HTML report failed: %v", err)
	}
}
