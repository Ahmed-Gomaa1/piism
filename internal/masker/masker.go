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

	"github.com/Ahmed-Gomaa1/piism/internal/config"
	"github.com/Ahmed-Gomaa1/piism/internal/detector"
)

// Mode controls how detected sensitive tokens are transformed.
type Mode string

const (
	ModeHMAC    Mode = "hmac"    // Deterministic, join-safe 128-bit HMAC-SHA256 pseudonymization (36-47 char prefixed tokens)
	ModeFPE     Mode = "fpe"     // Deterministic fixed-width format-preserving numeric/compact pseudonymization for legacy CHAR/VARCHAR schemas
	ModeRedact  Mode = "redact"  // Full replacement with [REDACTED_<CATEGORY>]
	ModePartial Mode = "partial" // Keeps first/last 3 runes (e.g. ahm****com) for debugging logs
)

// Stats summarizes a streaming mask operation.
type Stats struct {
	RowsProcessed int `json:"rows_processed"`
	TokensMasked  int `json:"tokens_masked"`
}

// Masker applies surgical in-place masking on text, CSV, JSONL, Parquet, and log streams.
type Masker struct {
	engine      *detector.Engine
	mode        Mode
	key         []byte
	keyID       string
	sampleLimit int
	policy      *config.Config
}

// WithPolicy attaches a piism.yaml governance policy (ignore_columns, ignore_patterns, force_mask_columns, custom prefixes).
func (m *Masker) WithPolicy(cfg *config.Config) *Masker {
	m.policy = cfg
	return m
}

// WithKeyID attaches an optional key-rotation version tag (e.g. "k2" or "2026Q4").
// KeyID is mixed into the HMAC domain and embedded in ModeHMAC tokens (e.g. CARD_k2_<32hex>)
// so operators can audit key-rotation rollouts across tables.
func (m *Masker) WithKeyID(keyID string) (*Masker, error) {
	trimmed := strings.TrimSpace(keyID)
	if trimmed == "" {
		m.keyID = ""
		return m, nil
	}
	if len(trimmed) > 16 {
		return nil, fmt.Errorf("invalid --key-id %q (max 16 chars, alphanumeric/-/_)", keyID)
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return nil, fmt.Errorf("invalid --key-id %q (use alphanumeric, '-', or '_' only)", keyID)
		}
	}
	m.keyID = trimmed
	return m, nil
}

// WithSampleLimit caps the number of rows masked/written (deterministic dev/staging subsetting).
func (m *Masker) WithSampleLimit(limit int) *Masker {
	m.sampleLimit = limit
	return m
}

// New constructs a Masker. When mode is ModeHMAC or ModeFPE, a non-empty secret key is required
// so tokens cannot be reversed by brute-force or rainbow tables.
func New(engine *detector.Engine, mode Mode, secretKey string) (*Masker, error) {
	switch mode {
	case ModeHMAC, ModeFPE:
		if strings.TrimSpace(secretKey) == "" {
			return nil, fmt.Errorf("%s mode requires a non-empty secret key (use --key-env PIISM_KEY)", mode)
		}
	case ModeRedact, ModePartial:
		// No secret key needed.
	default:
		return nil, fmt.Errorf("unsupported mask mode %q (use hmac, fpe, redact, or partial)", mode)
	}
	return &Masker{
		engine: engine,
		mode:   mode,
		key:    []byte(secretKey),
	}, nil
}

// MaskField masks one named column value, honoring piism.yaml ignore_columns, ignore_patterns,
// and force_mask_columns (which deterministically pseudonymizes full non-empty cells like customer names).
func (m *Masker) MaskField(column string, text string) (string, int) {
	if strings.TrimSpace(text) == "" {
		return text, 0
	}
	if m.policy != nil && m.policy.ShouldIgnoreColumn(column) {
		return text, 0
	}
	if m.policy != nil && m.policy.IsForceMaskColumn(column) {
		// Idempotency guard: do not double-mask values already produced by force_mask_columns.
		if strings.HasPrefix(text, "FIELD_") || text == "[REDACTED_FIELD]" {
			return text, 0
		}
		switch m.mode {
		case ModeRedact:
			return "[REDACTED_FIELD]", 1
		case ModePartial:
			runes := []rune(text)
			n := len(runes)
			if n <= 4 {
				return strings.Repeat("*", n), 1
			}
			return string(runes[:2]) + "****" + string(runes[n-2:]), 1
		case ModeHMAC, ModeFPE:
			// Use a column-independent "FORCE" domain and collapsed lowercase whitespace so
			// equivalent values across differently named columns (e.g. users.customer_name vs
			// orders.buyer_name) produce the exact same pseudonym for cross-table JOINs.
			norm := strings.Join(strings.Fields(strings.ToLower(text)), " ")
			if m.mode == ModeFPE {
				return "F_" + m.hmacHex("FORCE", norm)[:12], 1
			}
			return "FIELD_" + m.keyTag() + m.hmacHex("FORCE", norm), 1
		}
	}
	return m.MaskString(text)
}

// MaskString replaces only the exact [Start:End] byte spans of verified PII/secrets
// inside text, preserving surrounding prose, punctuation, and formatting in O(N) time.
func (m *Masker) MaskString(text string) (string, int) {
	rawFindings := m.engine.Scan(text)
	if len(rawFindings) == 0 {
		return text, 0
	}

	findings := rawFindings
	if m.policy != nil && len(m.policy.IgnorePatterns) > 0 {
		findings = make([]detector.Finding, 0, len(rawFindings))
		for _, f := range rawFindings {
			if !m.policy.ShouldIgnoreValue(f.Value) {
				findings = append(findings, f)
			}
		}
		if len(findings) == 0 {
			return text, 0
		}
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
		runes := []rune(f.Value)
		n := len(runes)
		if n <= 6 {
			return strings.Repeat("*", n)
		}
		return string(runes[:3]) + "****" + string(runes[n-3:])
	case ModeHMAC:
		norm := normalizeForJoin(f.RuleID, f.Value)
		digest := m.hmacHex(f.RuleID, norm)
		tag := m.keyTag()
		if m.policy != nil {
			if customPrefix := m.policy.MaskPrefixFor(f.RuleID); customPrefix != "" {
				return customPrefix + tag + digest
			}
		}
		return formatPreservingToken(f.RuleID, tag+digest)
	case ModeFPE:
		norm := normalizeForJoin(f.RuleID, f.Value)
		return m.formatPreservingFPE(f.RuleID, f.Value, norm)
	default:
		return "[REDACTED]"
	}
}

// normalizeForJoin canonicalizes values before hashing so minor formatting differences
// (e.g., uppercase emails, spaced IBANs/cards, Eastern Arabic digits ٠-٩, or local vs E.164 Egyptian phone numbers)
// still hash to the EXACT same token for JOINs.
func normalizeForJoin(ruleID string, val string) string {
	trimmed := detector.NormalizeArabicDigits(strings.TrimSpace(val))
	switch ruleID {
	case "PII003": // Email: case-insensitive
		return strings.ToLower(trimmed)
	case "PII001", "PII002", "PII009": // Card, IBAN, UK NINO: strip spaces and hyphens
		s := strings.ReplaceAll(trimmed, " ", "")
		s = strings.ReplaceAll(s, "-", "")
		return strings.ToUpper(s)
	case "PII005": // Phone: strip formatting and canonicalize local Egyptian mobile (010/011/012/015) & 00-prefix to E.164
		var b strings.Builder
		b.Grow(len(trimmed))
		for i := 0; i < len(trimmed); i++ {
			c := trimmed[i]
			if (c >= '0' && c <= '9') || (c == '+' && b.Len() == 0) {
				b.WriteByte(c)
			}
		}
		s := b.String()
		if strings.HasPrefix(s, "00") && len(s) >= 12 {
			s = "+" + s[2:]
		} else if len(s) == 11 && s[0] == '0' && s[1] == '1' && (s[2] == '0' || s[2] == '1' || s[2] == '2' || s[2] == '5') {
			s = "+20" + s[1:]
		}
		return s
	case "PII011": // SWIFT/BIC: uppercase
		return strings.ToUpper(trimmed)
	default:
		return trimmed
	}
}

func (m *Masker) keyTag() string {
	if m.keyID == "" {
		return ""
	}
	return m.keyID + "_"
}

func (m *Masker) hmacBytes(ruleID string, normalized string) []byte {
	mac := hmac.New(sha256.New, m.key)
	mac.Write([]byte(ruleID))
	if m.keyID != "" {
		mac.Write([]byte("@"))
		mac.Write([]byte(m.keyID))
	}
	mac.Write([]byte(":"))
	mac.Write([]byte(normalized))
	return mac.Sum(nil)
}

// hmacHex computes HMAC-SHA256(key, ruleID[@keyID] + ":" + normalizedValue) and returns 32 hex chars (128 bits).
// 128-bit truncation keeps Birthday Paradox collision probability below 1.5e-25 even at 10M distinct values.
func (m *Masker) hmacHex(ruleID string, normalized string) string {
	return hex.EncodeToString(m.hmacBytes(ruleID, normalized))[:32]
}

// hmacDigits maps deterministic HMAC-SHA256 bytes into n decimal digits ('0'-'9').
func (m *Masker) hmacDigits(ruleID string, normalized string, n int) string {
	raw := m.hmacBytes(ruleID, normalized)
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		out[i] = '0' + (raw[i%len(raw)] % 10)
	}
	return string(out)
}

// formatPreservingFPE produces deterministic, exact-width synthetic tokens for legacy fixed-width
// banking columns (e.g. CHAR(14) Egyptian NID, VARCHAR(16) PAN, VARCHAR(11) mobile, CHAR(11) SSN)
// using safe non-retriggering prefixes so re-scanning remains 100% idempotent.
// Trade-off: fixed decimal widths carry lower entropy (~43-46 bits) than default 128-bit ModeHMAC.
func (m *Masker) formatPreservingFPE(ruleID string, orig string, normalized string) string {
	switch ruleID {
	case "PII004": // Exact 14 digits; leading '9' is never a valid Egyptian century ('2'/'3') nor ISO card prefix.
		return "9" + m.hmacDigits("FPE_PII004", normalized, 13)
	case "PII001": // Exact same digit count (13-19) & separator ('-' or ' '); leading "99" + guaranteed non-Luhn.
		nDigits := 0
		sep := byte(0)
		normOrig := detector.NormalizeArabicDigits(orig)
		for i := 0; i < len(normOrig); i++ {
			c := normOrig[i]
			if c >= '0' && c <= '9' {
				nDigits++
			} else if (c == '-' || c == ' ') && sep == 0 {
				sep = c
			}
		}
		if nDigits < 13 {
			nDigits = 16
		}
		rawDigits := []byte("99" + m.hmacDigits("FPE_PII001", normalized, nDigits-2))
		// Guarantee non-Luhn so masked PAN can NEVER re-trigger Luhn or card validators.
		if detector.IsValidLuhn(string(rawDigits)) {
			rawDigits[len(rawDigits)-1] = '0' + ((rawDigits[len(rawDigits)-1]-'0'+1) % 10)
		}
		if sep == 0 {
			return string(rawDigits)
		}
		var grouped strings.Builder
		for i, b := range rawDigits {
			if i > 0 && i%4 == 0 {
				grouped.WriteByte(sep)
			}
			grouped.WriteByte(b)
		}
		return grouped.String()
	case "PII005": // Egyptian mobile -> exact 11 digits starting with "019" (unassigned carrier, idempotent).
		if strings.HasPrefix(normalized, "+20") {
			return "019" + m.hmacDigits("FPE_PII005", normalized, 8)
		}
		return "+999" + m.hmacDigits("FPE_PII005", normalized, 9)
	case "PII010": // US SSN -> exact 11-char AAA-GG-SSSS with SSA-forbidden 9xx area code (idempotent).
		d := m.hmacDigits("FPE_PII010", normalized, 8)
		return "9" + d[0:2] + "-" + d[2:4] + "-" + d[4:8]
	case "PII003": // Compact email (31 chars, fits VARCHAR(32)) using RFC 2606 .invalid.
		return "u_" + m.hmacHex("FPE_PII003", normalized)[:16] + "@anon.invalid"
	default:
		return formatPreservingToken(ruleID, m.keyTag()+m.hmacHex(ruleID, normalized))
	}
}

// formatPreservingToken outputs schema-friendly 128-bit pseudonyms that pass downstream validators
// (e.g. RFC 5321 valid email shape using RFC 2606 .invalid) while never re-triggering PII rules.
func formatPreservingToken(ruleID string, hex32 string) string {
	switch ruleID {
	case "PII003":
		return fmt.Sprintf("u_%s@anon.invalid", hex32)
	case "PII001":
		return "CARD_" + hex32
	case "PII002":
		return "IBAN_" + hex32
	case "PII004":
		return "NID_" + hex32
	case "PII005":
		return "PHONE_" + hex32
	case "PII009":
		return "NINO_" + hex32
	case "PII010":
		return "SSN_" + hex32
	case "PII011":
		return "BIC_" + hex32
	case "PII013":
		return "DBURI_" + hex32
	case "PII014":
		return "IP_" + hex32
	default:
		return "SECRET_" + hex32
	}
}

// MaskCSV streams a CSV file row by row with bounded memory, keeping headers intact and masking cell values.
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

	// Copy and trim header names once before enabling ReuseRecord on cr.
	colNames := make([]string, len(header))
	for i, h := range header {
		colNames[i] = strings.TrimSpace(h)
	}
	cr.ReuseRecord = true

	for {
		if m.sampleLimit > 0 && stats.RowsProcessed >= m.sampleLimit {
			break
		}
		row, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return stats, err
		}
		stats.RowsProcessed++
		for i, cell := range row {
			colName := ""
			if i < len(colNames) {
				colName = colNames[i]
			}
			masked, count := m.MaskField(colName, cell)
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
		if m.sampleLimit > 0 && stats.RowsProcessed >= m.sampleLimit {
			break
		}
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
			maskedObj, count := m.maskJSONValue("", obj)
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

func (m *Masker) maskJSONValue(path string, v any) (any, int) {
	switch val := v.(type) {
	case map[string]any:
		total := 0
		out := make(map[string]any, len(val))
		for k, child := range val {
			nextPath := k
			if path != "" {
				nextPath = path + "." + k
			}
			maskedChild, c := m.maskJSONValue(nextPath, child)
			out[k] = maskedChild
			total += c
		}
		return out, total
	case []any:
		total := 0
		out := make([]any, len(val))
		for i, child := range val {
			maskedChild, c := m.maskJSONValue(path, child)
			out[i] = maskedChild
			total += c
		}
		return out, total
	case string:
		return m.MaskField(path, val)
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
		if m.sampleLimit > 0 && stats.RowsProcessed >= m.sampleLimit {
			break
		}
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
