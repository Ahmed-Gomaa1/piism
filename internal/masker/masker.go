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
	"sort"
	"strings"

	"github.com/Ahmed-Gomaa1/piism/internal/config"
	"github.com/Ahmed-Gomaa1/piism/internal/detector"
)

const maxMaskLineBytes = 16 * 1024 * 1024

func readBoundedMaskLine(br *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(buf)+len(frag) > maxMaskLineBytes {
			return nil, fmt.Errorf("line exceeds maximum supported length (%d bytes)", maxMaskLineBytes)
		}
		buf = append(buf, frag...)
		if err == bufio.ErrBufferFull {
			continue
		}
		return buf, err
	}
}

// Mode controls how detected sensitive tokens are transformed.
type Mode string

const (
	ModeHMAC    Mode = "hmac"    // Deterministic, join-safe 128-bit HMAC-SHA256 pseudonymization
	ModeFPE     Mode = "fpe"     // Format-preserving NIST SP 800-38G FF1 encryption for numeric PII (CHAR(N) safe), HMAC fallback for non-numeric
	ModeRedact  Mode = "redact"  // Full replacement with [REDACTED_<CATEGORY>]
	ModePartial Mode = "partial" // Keeps first/last 3 chars (e.g. ahm****com) for debugging logs
)

// Stats summarizes a streaming mask operation.
type Stats struct {
	RowsProcessed int `json:"rows_processed"`
	TokensMasked  int `json:"tokens_masked"`
}

// Masker applies surgical in-place masking on text, CSV, JSONL, Parquet, and log streams.
type Masker struct {
	engine *detector.Engine
	mode   Mode
	key    []byte
	fpe    *fpeEngine
	policy *config.Config
}

// WithPolicy attaches a piism.yaml governance policy (ignore_columns, ignore_patterns, force_mask_columns, custom prefixes).
func (m *Masker) WithPolicy(cfg *config.Config) *Masker {
	m.policy = cfg
	return m
}

// New constructs a Masker. When mode is ModeHMAC or ModeFPE, a non-empty secret key is required
// so tokens cannot be reversed by brute-force or rainbow tables.
func New(engine *detector.Engine, mode Mode, secretKey string) (*Masker, error) {
	var fpeEng *fpeEngine
	switch mode {
	case ModeHMAC:
		if strings.TrimSpace(secretKey) == "" {
			return nil, fmt.Errorf("hmac mode requires a non-empty secret key (use --key-env PIISM_KEY)")
		}
	case ModeFPE:
		if strings.TrimSpace(secretKey) == "" {
			return nil, fmt.Errorf("fpe mode requires a non-empty secret key (use --key-env PIISM_KEY)")
		}
		fpeEng = newFPEEngine([]byte(secretKey))
	case ModeRedact, ModePartial:
		// No secret key needed.
	default:
		return nil, fmt.Errorf("unsupported mask mode %q (use hmac, fpe, redact, or partial)", mode)
	}
	return &Masker{
		engine: engine,
		mode:   mode,
		key:    []byte(secretKey),
		fpe:    fpeEng,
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
		if isMaskedFieldToken(text) || text == "[REDACTED_FIELD]" {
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
		case ModeFPE:
			// For purely numeric force_mask_columns with >= 6 digits (e.g. fixed-width CHAR(14) IDs),
			// apply NIST FF1 preserving length & separators; otherwise fall back to FIELD_ HMAC-SHA256.
			if m.fpe != nil {
				if digits, ok := extractPureDigits(text); ok {
					if enc, ok2 := m.fpe.encryptDigits("FORCE", digits); ok2 {
						return reapplySeparators(text, enc), 1
					}
				}
			}
			norm := strings.Join(strings.Fields(strings.ToLower(text)), " ")
			return "FIELD_" + m.hmacHex("FORCE", norm), 1
		case ModeHMAC:
			// Use a column-independent "FORCE" domain and collapsed lowercase whitespace so
			// equivalent values across differently named columns (e.g. users.customer_name vs
			// orders.buyer_name) produce the exact same pseudonym for cross-table JOINs.
			norm := strings.Join(strings.Fields(strings.ToLower(text)), " ")
			return "FIELD_" + m.hmacHex("FORCE", norm), 1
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
	case ModeFPE:
		return m.transformFPE(f)
	case ModeHMAC:
		norm := normalizeForJoin(f.RuleID, f.Value)
		digest := m.hmacHex(f.RuleID, norm)
		if m.policy != nil {
			if customPrefix := m.policy.MaskPrefixFor(f.RuleID); customPrefix != "" {
				return customPrefix + digest
			}
		}
		return formatPreservingToken(f.RuleID, digest)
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
	case "PII005": // Phone: strip formatting and canonicalize local Egyptian mobile (010/011/012/015), +20 010, +20 (0)10 & 00-prefix to E.164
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
		// Collapse Egypt trunk zero after country code: +2001012345678 -> +201012345678 (JOIN-safe with 01012345678).
		if len(s) == 14 && strings.HasPrefix(s, "+2001") && (s[5] == '0' || s[5] == '1' || s[5] == '2' || s[5] == '5') {
			s = "+20" + s[4:]
		}
		return s
	case "PII011": // SWIFT/BIC: uppercase
		return strings.ToUpper(trimmed)
	default:
		return trimmed
	}
}

// hmacHex computes HMAC-SHA256(key, ruleID + ":" + normalizedValue) and returns the first 32 hex chars (128 bits).
// 128-bit truncation keeps Birthday Paradox collision probability below 1.5e-25 even at 10M distinct values.
// Prefixing ruleID domain-separates hashes across different PII types.
func (m *Masker) hmacHex(ruleID string, normalized string) string {
	mac := hmac.New(sha256.New, m.key)
	mac.Write([]byte(ruleID))
	mac.Write([]byte(":"))
	mac.Write([]byte(normalized))
	return hex.EncodeToString(mac.Sum(nil))[:32]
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
	return m.maskDelimited(r, w, ',')
}

// MaskTSV streams a tab-separated TSV file row by row with bounded memory.
func (m *Masker) MaskTSV(r io.Reader, w io.Writer) (Stats, error) {
	return m.maskDelimited(r, w, '\t')
}

func (m *Masker) maskDelimited(r io.Reader, w io.Writer, comma rune) (Stats, error) {
	cr := csv.NewReader(r)
	cr.Comma = comma
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	cw := csv.NewWriter(w)
	cw.Comma = comma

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

// MaskJSONL streams newline-delimited JSON, surgically masking string values, numeric PII, and
// sensitive map keys at any nesting depth while preserving exact 64-bit integer precision via UseNumber.
func (m *Masker) MaskJSONL(r io.Reader, w io.Writer) (Stats, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	bw := bufio.NewWriterSize(w, 64*1024)
	var stats Stats

	for {
		line, err := readBoundedMaskLine(br)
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
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		var obj any
		if decErr := dec.Decode(&obj); decErr != nil {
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
		// Sort keys for deterministic collision disambiguation when multiple keys redact to the same token.
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			child := val[k]
			nextPath := k
			if path != "" {
				nextPath = path + "." + k
			}
			outKey, keyCount := m.MaskString(k)
			total += keyCount
			if _, exists := out[outKey]; exists {
				for suffix := 2; ; suffix++ {
					cand := fmt.Sprintf("%s_%d", outKey, suffix)
					if _, taken := out[cand]; !taken {
						outKey = cand
						break
					}
				}
			}
			maskedChild, c := m.maskJSONValue(nextPath, child)
			out[outKey] = maskedChild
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
	case json.Number:
		// Scan numeric values (e.g., 16-digit PAN or 14-digit NID stored as JSON numbers)
		// while preserving exact 64-bit integer precision when unmasked.
		masked, count := m.MaskField(path, val.String())
		if count > 0 {
			return masked, count
		}
		return val, 0
	default:
		return v, 0
	}
}

// isMaskedFieldToken returns true only for exact piism-generated "FIELD_<32 lowercase hex>" tokens,
// preventing real values starting with "FIELD_" (like "FIELD_OFFICE 42 Baker St") from bypassing masking.
func isMaskedFieldToken(s string) bool {
	if len(s) != 38 || !strings.HasPrefix(s, "FIELD_") {
		return false
	}
	for i := 6; i < 38; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func (m *Masker) hasUnclosedPEMBegin(body string) bool {
	// Only trigger multi-line PEM buffering when PII012 actually matches an unclosed BEGIN header
	// on this line (respects --exclude PII012, --only, and ignore_patterns!).
	findings := m.engine.Scan(body)
	for _, f := range findings {
		if f.RuleID != "PII012" {
			continue
		}
		if m.policy != nil && m.policy.ShouldIgnoreValue(f.Value) {
			continue
		}
		if !strings.Contains(f.Value, "-----END ") {
			return true
		}
	}
	return false
}

func isPEMEndLine(s string) bool {
	return strings.Contains(s, "-----END ") && strings.Contains(s, "PRIVATE KEY")
}

func isPEMBodyLine(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return true
	}
	// PEM/PGP armored metadata headers (e.g. "Proc-Type: 4,ENCRYPTED", "DEK-Info: ...", "Version: GnuPG").
	if strings.HasPrefix(trimmed, "Proc-Type:") || strings.HasPrefix(trimmed, "DEK-Info:") ||
		strings.HasPrefix(trimmed, "Version:") || strings.HasPrefix(trimmed, "Comment:") {
		return true
	}
	// Standard Base64/ASCII-armor body lines (typically <= 128 chars, strictly Base64 alphabet + '=' CRC).
	if len(trimmed) > 256 {
		return false
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '+' || c == '/' || c == '='
		if !ok {
			return false
		}
	}
	return true
}

// MaskText streams raw text / log lines (capped at 16MB/line) and safely buffers multi-line
// PEM/PGP private key blocks when PII012 is active so:
//   - Full key blocks are masked/hashed as a single unit (distinct HMAC per key, 0 leaked Base64 bytes)
//   - Unclosed stray headers in logs NEVER delete subsequent non-PEM lines
//   - `--exclude PII012` / `--only` / `ignore_patterns` are strictly respected.
func (m *Masker) MaskText(r io.Reader, w io.Writer) (Stats, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	bw := bufio.NewWriterSize(w, 64*1024)
	var stats Stats

	type rawLine struct {
		body       string
		hasNewline bool
	}
	const maxPEMBufferLines = 256
	var pemBuf []rawLine

	flushPEMAsPlainLines := func() {
		for _, pl := range pemBuf {
			masked, count := m.MaskString(pl.body)
			stats.TokensMasked += count
			_, _ = bw.WriteString(masked)
			if pl.hasNewline {
				_ = bw.WriteByte('\n')
			}
		}
		pemBuf = pemBuf[:0]
	}

	flushPEMAsSingleBlock := func() {
		var combined strings.Builder
		for i, pl := range pemBuf {
			if i > 0 {
				combined.WriteByte('\n')
			}
			combined.WriteString(pl.body)
		}
		masked, count := m.MaskString(combined.String())
		stats.TokensMasked += count
		_, _ = bw.WriteString(masked)
		if len(pemBuf) > 0 && pemBuf[len(pemBuf)-1].hasNewline {
			_ = bw.WriteByte('\n')
		}
		pemBuf = pemBuf[:0]
	}

	for {
		rawBytes, err := readBoundedMaskLine(br)
		if len(rawBytes) == 0 && err == io.EOF {
			break
		}
		if err != nil && err != io.EOF {
			return stats, err
		}
		stats.RowsProcessed++
		line := string(rawBytes)
		hasNewline := strings.HasSuffix(line, "\n")
		body := strings.TrimRight(line, "\r\n")

		if len(pemBuf) > 0 {
			if isPEMEndLine(body) {
				pemBuf = append(pemBuf, rawLine{body: body, hasNewline: hasNewline})
				flushPEMAsSingleBlock()
				if err == io.EOF {
					break
				}
				continue
			}
			if len(pemBuf) < maxPEMBufferLines && isPEMBodyLine(body) {
				pemBuf = append(pemBuf, rawLine{body: body, hasNewline: hasNewline})
				if err == io.EOF {
					break
				}
				continue
			}
			// Non-PEM line arrived before END -> unclosed stray header; flush buffered lines safely without deleting anything!
			flushPEMAsPlainLines()
		}

		if m.hasUnclosedPEMBegin(body) {
			pemBuf = append(pemBuf, rawLine{body: body, hasNewline: hasNewline})
			if err == io.EOF {
				break
			}
			continue
		}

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

	if len(pemBuf) > 0 {
		flushPEMAsPlainLines()
	}

	return stats, bw.Flush()
}
