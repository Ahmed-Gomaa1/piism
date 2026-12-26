package report

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/Ahmed-Gomaa1/piism/internal/detector"
	"github.com/Ahmed-Gomaa1/piism/internal/engine"
)

func TestWriteSARIFValidSchema(t *testing.T) {
	eng := detector.DefaultEngine()
	rep := engine.Report{
		FilesScanned: 1,
		RowsScanned:  2,
		TotalMatches: 1,
		Matches: []engine.Match{
			{
				File:       "examples/transactions.csv",
				Row:        2,
				Column:     "swift_notes",
				RuleID:     "PII002",
				RuleName:   "iban-account",
				Category:   detector.CategoryFinancial,
				Confidence: "high",
				Preview:    "EG3****002",
			},
		},
	}

	var buf bytes.Buffer
	if err := WriteSARIF(&buf, "0.1.0", eng.Rules(), rep); err != nil {
		t.Fatalf("WriteSARIF failed: %v", err)
	}

	var parsed map[string]any
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("SARIF JSON parse failed: %v", err)
	}
	if parsed["version"] != "2.1.0" {
		t.Errorf("expected version 2.1.0, got %v", parsed["version"])
	}
	runs := parsed["runs"].([]any)
	results := runs[0].(map[string]any)["results"].([]any)
	if len(results) != 1 {
		t.Fatalf("expected 1 SARIF result, got %d", len(results))
	}
}
