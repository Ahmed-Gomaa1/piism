package masker

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/Ahmed-Gomaa1/piism/internal/detector"
)

// Mode controls how detected sensitive tokens are transformed.
type Mode string

const (
	ModeHMAC    Mode = "hmac"    // Deterministic, join-safe, format-preserving HMAC-SHA256 pseudonymization
	ModeRedact  Mode = "redact"  // Full replacement with [REDACTED_<CATEGORY>]
	ModePartial Mode = "partial" // Keeps first/last 3 chars (e.g. ahm****com) for debugging logs
)

// Stats summarizes a streaming mask operation.
type Stats struct {
	RowsProcessed int `json:"rows_processed"`
	TokensMasked  int `json:"tokens_masked"`
}

// Masker applies surgical in-place masking on text, CSV, JSONL, and log streams.
type Masker struct {
	engine *detector.Engine
	mode   Mode
	salt   []byte
}

// New constructs a Masker. When mode is ModeHMAC, a non-empty secret salt is required
// so tokens cannot be reversed by brute-force or rainbow tables.
func New(engine *detector.Engine, mode Mode, salt string) (*Masker, error) {
	switch mode {
	case ModeHMAC:
		if strings.TrimSpace(salt) == "" {
			return nil, fmt.Errorf("hmac mode requires a non-empty secret salt (use --salt-env PIISM_SALT)")
		}
	case ModeRedact, ModePartial:
		// No salt needed.
	default:
		return nil, fmt.Errorf("unsupported mask mode %q (use hmac, redact, or partial)", mode)
	}
	return &Masker{
		engine: engine,
		mode:   mode,
		salt:   []byte(salt),
	}, nil
}

// MaskString replaces only the exact [Start:End] byte spans of verified PII/secrets
// inside text, preserving surrounding prose, punctuation, and formatting in O(N) time.
func (m *Masker) MaskString(text string) (string, int) {
	findings := m.engine.Scan(text)
	if len(findings) == 0 {
		return text, 0
	}

	var b strings.Builder
	b.Grow(len(text) + len(findings)*16)

	cursor := 0
	for _, f := range findings {
		b.WriteString(text[cursor:f.Start])
		b.WriteString(m.transform(f))
		cursor = f.End
	}
	b.WriteString(text[cursor:])
	return b.String(), len(findings)
}

func (m *Masker) transform(f detector.Finding) string {
	switch m.mode {
	case ModeRedact:
		return fmt.Sprintf("[REDACTED_%s]", strings.ToUpper(strings.ReplaceAll(f.RuleName, "-", "_")))
	case ModePartial:
		n := len(f.Value)
		if n <= 6 {
			return strings.Repeat("*", n)
		}
		return f.Value[:3] + "****" + f.Value[n-3:]
	case ModeHMAC:
		norm := normalizeForJoin(f.RuleID, f.Value)
		digest := m.hmacHex(f.RuleID, norm)
		return formatPreservingToken(f.RuleID, digest)
	default:
		return "[REDACTED]"
	}
}

// normalizeForJoin canonicalizes values before hashing so minor formatting differences
// (e.g., uppercase emails or spaced IBANs/cards) still hash to the EXACT same token for JOINs.
func normalizeForJoin(ruleID string, val string) string {
	trimmed := strings.TrimSpace(val)
	switch ruleID {
	case "PII003": // Email: case-insensitive
		return strings.ToLower(trimmed)
	case "PII001", "PII002", "PII005", "PII009": // Card, IBAN, Phone, UK NINO: strip spaces and hyphens
		s := strings.ReplaceAll(trimmed, " ", "")
		s = strings.ReplaceAll(s, "-", "")
		return strings.ToUpper(s)
	case "PII011": // SWIFT/BIC: uppercase
		return strings.ToUpper(trimmed)
	default:
		return trimmed
	}
}

// hmacHex computes HMAC-SHA256(salt, ruleID + ":" + normalizedValue) and returns the first 12 hex chars.
// Prefixing ruleID domain-separates hashes across different PII types.
func (m *Masker) hmacHex(ruleID string, normalized string) string {
	mac := hmac.New(sha256.New, m.salt)
	mac.Write([]byte(ruleID))
	mac.Write([]byte(":"))
	mac.Write([]byte(normalized))
	return hex.EncodeToString(mac.Sum(nil))[:12]
}

// formatPreservingToken outputs schema-friendly pseudonyms that pass downstream validators
// (e.g. valid email shape using RFC 2606 .invalid) while never re-triggering PII rules.
func formatPreservingToken(ruleID string, hex12 string) string {
	switch ruleID {
	case "PII003":
		return fmt.Sprintf("u_%s@anon.invalid", hex12[:10])
	case "PII001":
		return "CARD_" + hex12
	case "PII002":
		return "IBAN_" + hex12
	case "PII004":
		return "NID_" + hex12
	case "PII005":
		return "PHONE_" + hex12
	case "PII009":
		return "NINO_" + hex12
	case "PII010":
		return "SSN_" + hex12
	case "PII011":
		return "BIC_" + hex12
	case "PII013":
		return "DBURI_" + hex12
	case "PII014":
		return "IP_" + hex12
	default:
		return "SECRET_" + hex12
	}
}

// MaskCSV streams a CSV file row by row (O(1) RAM), keeping headers intact and masking cell values.
func (m *Masker) MaskCSV(r io.Reader, w io.Writer) (Stats, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	cw := csv.NewWriter(w)

	var stats Stats
	header, err := cr.Read()
	if err == io.EOF {
		return stats, nil
	}
	if err != nil {
		return stats, fmt.Errorf("reading CSV header: %w", err)
	}
	if len(header) > 0 {
		header[0] = strings.TrimPrefix(header[0], "\uFEFF")
	}
	if err := cw.Write(header); err != nil {
		return stats, err
	}

	for {
		row, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return stats, err
		}
		stats.RowsProcessed++
		for i, cell := range row {
			masked, count := m.MaskString(cell)
			row[i] = masked
			stats.TokensMasked += count
		}
		if err := cw.Write(row); err != nil {
			return stats, err
		}
	}

	cw.Flush()
	return stats, cw.Error()
}

// MaskJSONL streams newline-delimited JSON, surgically masking string values at any nesting depth
// while preserving valid JSON syntax.
func (m *Masker) MaskJSONL(r io.Reader, w io.Writer) (Stats, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	bw := bufio.NewWriterSize(w, 64*1024)
	var stats Stats

	for {
		line, err := br.ReadBytes('\n')
		if len(line) == 0 && err == io.EOF {
			break
		}
		if err != nil && err != io.EOF {
			return stats, err
		}
		trimmed := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("\uFEFF")))
		if len(trimmed) == 0 {
			if err == io.EOF {
				break
			}
			continue
		}

		stats.RowsProcessed++
		var obj any
		if decErr := json.Unmarshal(trimmed, &obj); decErr != nil {
			maskedLine, count := m.MaskString(string(trimmed))
			stats.TokensMasked += count
			_, _ = bw.WriteString(maskedLine + "\n")
		} else {
			maskedObj, count := m.maskJSONValue(obj)
			stats.TokensMasked += count
			outBytes, encErr := json.Marshal(maskedObj)
			if encErr != nil {
				return stats, encErr
			}
			_, _ = bw.Write(outBytes)
			_ = bw.WriteByte('\n')
		}

		if err == io.EOF {
			break
		}
	}

	return stats, bw.Flush()
}

func (m *Masker) maskJSONValue(v any) (any, int) {
	switch val := v.(type) {
	case map[string]any:
		total := 0
		out := make(map[string]any, len(val))
		for k, child := range val {
			maskedChild, c := m.maskJSONValue(child)
			out[k] = maskedChild
			total += c
		}
		return out, total
	case []any:
		total := 0
		out := make([]any, len(val))
		for i, child := range val {
			maskedChild, c := m.maskJSONValue(child)
			out[i] = maskedChild
			total += c
		}
		return out, total
	case string:
		return m.MaskString(val)
	default:
		return v, 0
	}
}

// MaskText streams raw text / log lines (supporting arbitrarily long lines >64KB).
func (m *Masker) MaskText(r io.Reader, w io.Writer) (Stats, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	bw := bufio.NewWriterSize(w, 64*1024)
	var stats Stats

	for {
		line, err := br.ReadString('\n')
		if len(line) == 0 && err == io.EOF {
			break
		}
		if err != nil && err != io.EOF {
			return stats, err
		}
		stats.RowsProcessed++
		hasNewline := strings.HasSuffix(line, "\n")
		body := strings.TrimRight(line, "\r\n")
		masked, count := m.MaskString(body)
		stats.TokensMasked += count
		_, _ = bw.WriteString(masked)
		if hasNewline {
			_ = bw.WriteByte('\n')
		}
		if err == io.EOF {
			break
		}
	}

	return stats, bw.Flush()
}
