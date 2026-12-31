package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/Ahmed-Gomaa1/piism/internal/detector"
	"github.com/Ahmed-Gomaa1/piism/internal/engine"
)

// SARIF 2.1.0 minimal schema structs compatible with GitHub Code Scanning (`upload-sarif@v3`).

type sarifLog struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string           `json:"id"`
	Name             string           `json:"name"`
	ShortDescription sarifMessageText `json:"shortDescription"`
}

type sarifMessageText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessageText `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

// WriteSARIF writes a valid SARIF 2.1.0 report directly to w.
func WriteSARIF(w io.Writer, version string, rules []detector.Rule, rep engine.Report) error {
	sarifRules := make([]sarifRule, 0, len(rules))
	for _, r := range rules {
		sarifRules = append(sarifRules, sarifRule{
			ID:               r.ID,
			Name:             r.Name,
			ShortDescription: sarifMessageText{Text: fmt.Sprintf("Detects %s (%s)", r.Name, r.Category)},
		})
	}

	results := make([]sarifResult, 0, len(rep.Matches))
	for _, m := range rep.Matches {
		level := "note"
		if m.Failing {
			if m.Confidence == "high" {
				level = "error"
			} else {
				level = "warning"
			}
		}
		line := m.Row
		if line < 1 {
			line = 1
		}
		results = append(results, sarifResult{
			RuleID: m.RuleID,
			Level:  level,
			Message: sarifMessageText{
				Text: fmt.Sprintf("[%s] %s detected in column %q (preview: %s)", m.Category, m.RuleName, m.Column, m.Preview),
			},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: strings.ReplaceAll(m.File, "\\", "/")},
						Region:           sarifRegion{StartLine: line},
					},
				},
			},
		})
	}

	logDoc := sarifLog{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "piism",
						Version:        version,
						InformationURI: "https://github.com/Ahmed-Gomaa1/piism",
						Rules:          sarifRules,
					},
				},
				Results: results,
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(logDoc)
}
