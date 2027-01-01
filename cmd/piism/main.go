package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Ahmed-Gomaa1/piism/internal/config"
	"github.com/Ahmed-Gomaa1/piism/internal/detector"
	"github.com/Ahmed-Gomaa1/piism/internal/engine"
	"github.com/Ahmed-Gomaa1/piism/internal/masker"
	"github.com/Ahmed-Gomaa1/piism/internal/reader"
	"github.com/Ahmed-Gomaa1/piism/internal/report"
	"github.com/Ahmed-Gomaa1/piism/internal/source"
)

const version = "0.12.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "scan":
		os.Exit(runScan(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	case "mask":
		os.Exit(runMask(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	case "init":
		os.Exit(runInit(os.Args[2:], os.Stdout, os.Stderr))
	case "rules":
		os.Exit(runRules(os.Args[2:], os.Stdout, os.Stderr))
	case "version", "--version", "-v":
		fmt.Printf("piism v%s\n", version)
	case "help", "--help", "-h":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Print(`piism — Offline-First Streaming PII Scanner & Join-Safe Pseudonymizer (GDPR / PCI-DSS / Egypt Law 151)

Usage:
  piism scan [flags] <file|dir|s3://|gs://|az://|postgres://|sqlserver://|oracle://|->   Scan files, Cloud, or SQL DBs
  piism mask [flags] <file|postgres://|sqlserver://|oracle://|->                         Mask files or read-only DB export
  piism init [flags]                                                                     Create starter or --from-scan piism.yaml
  piism rules [flags]                                                                    List built-in + custom rules
  piism version                                                                          Show version

Examples:
  piism scan --report-md audit.md --report-html audit.html examples/
  piism scan --sample 1000 --sample-mode spread s3://my-bucket/staging/users.parquet
  piism scan --table dbo.customers "sqlserver://ro_user:pass@host:1433?database=core"
  piism scan --table HR.EMPLOYEES oracle://ro_user:pass@host:1521/ORCLPDB1
  piism mask --mode hmac --auto-kyc -o safe.parquet users.parquet
  piism mask --mode fpe --table dbo.customers -o safe_fpe.parquet "sqlserver://ro_user:pass@host:1433?database=core"
`)
}

func buildEngineFromConfig(cfgPath string, onlyFlag string, excludeFlag string) (*detector.Engine, *config.Config, error) {
	cfg, _, err := config.Load(cfgPath)
	if err != nil {
		return nil, nil, err
	}
	customRules, err := cfg.CompileCustomRules()
	if err != nil {
		return nil, nil, err
	}
	only := splitCSVFlag(onlyFlag)
	if len(only) == 0 {
		only = cfg.OnlyRules
	}
	exclude := splitCSVFlag(excludeFlag)
	if len(exclude) == 0 {
		exclude = cfg.ExcludeRules
	}
	return detector.NewEngineWithOptions(only, exclude, customRules, cfg.ExtraCardBINs), cfg, nil
}

func runInit(args []string, stdout io.Writer, stderr io.Writer) int {
	fsFlags := flag.NewFlagSet("init", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	outPath := fsFlags.String("o", "piism.yaml", "Target path for generated config")
	force := fsFlags.Bool("force", false, "Overwrite existing file")
	fromScan := fsFlags.String("from-scan", "", "Scan a file, folder, cloud URI, or SQL DB URI (postgres://, sqlserver://, oracle://) to auto-suggest piism.yaml")
	sampleLimit := fsFlags.Int("sample", 500, "Max rows per source when using --from-scan")
	sampleMode := fsFlags.String("sample-mode", "head", "Sampling strategy for --sample: head (first N rows) or spread (multi-row-group / reservoir / TABLESAMPLE)")
	tableFlag := fsFlags.String("table", "", "Optional comma-separated tables when --from-scan points to a SQL DB URI")
	if err := fsFlags.Parse(args); err != nil {
		return 2
	}
	if err := validateSampleMode(*sampleMode); err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 2
	}

	if !*force {
		if _, err := os.Stat(*outPath); err == nil {
			fmt.Fprintf(stderr, "Error: %s already exists (pass --force to overwrite)\n", *outPath)
			return 2
		}
	}

	yamlContent := config.StarterYAML()
	if strings.TrimSpace(*fromScan) != "" {
		rawTarget := strings.TrimSpace(*fromScan)
		safeLabel := source.SanitizeURI(rawTarget)
		eng := detector.DefaultEngine()
		rep, err := engine.ScanTargets(context.Background(), []string{rawTarget}, eng, engine.Options{
			Format:      "auto",
			SampleLimit: *sampleLimit,
			SampleMode:  strings.ToLower(strings.TrimSpace(*sampleMode)),
			Tables:      splitCSVFlag(*tableFlag),
		})
		if err != nil {
			fmt.Fprintf(stderr, "Error scanning %s for --from-scan: %v\n", safeLabel, err)
			return 2
		}
		catSet := make(map[string]bool)
		piiColSet := make(map[string]bool)
		for _, m := range rep.Matches {
			catSet[string(m.Category)] = true
			if m.Column != "" {
				piiColSet[m.Column] = true
			}
		}
		yamlContent = config.GenerateYAMLFromScan(config.ScanPolicyHint{
			TargetLabel:      safeLabel,
			SourcesScanned:   rep.FilesScanned,
			RowsScanned:      rep.RowsScanned,
			TotalMatches:     rep.TotalMatches,
			FoundCategories:  sortedKeys(catSet),
			SuggestedKYCCols: config.SuggestKYCColumns(rep.ObservedColumns),
			SamplePIIColumns: sortedKeys(piiColSet),
		})
	}

	if err := os.WriteFile(*outPath, []byte(yamlContent), 0o644); err != nil {
		fmt.Fprintf(stderr, "Error writing %s: %v\n", *outPath, err)
		return 2
	}
	fmt.Fprintf(stdout, "[OK] Created governance policy at %s\n", *outPath)
	return 0
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func runRules(args []string, stdout io.Writer, stderr io.Writer) int {
	fsFlags := flag.NewFlagSet("rules", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	cfgFlag := fsFlags.String("config", "", "Optional path to piism.yaml")
	if err := fsFlags.Parse(args); err != nil {
		return 2
	}
	eng, _, err := buildEngineFromConfig(*cfgFlag, "", "")
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 2
	}
	fmt.Fprintf(stdout, "%-8s %-22s %-11s %-10s\n", "RULE", "NAME", "CATEGORY", "CONFIDENCE")
	fmt.Fprintln(stdout, strings.Repeat("-", 55))
	for _, r := range eng.Rules() {
		fmt.Fprintf(stdout, "%-8s %-22s %-11s %-10s\n", r.ID, r.Name, r.Category, r.Confidence)
	}
	return 0
}

func runScan(args []string, stdin io.Reader, stdout io.Writer, stderr io.Writer) int {
	fsFlags := flag.NewFlagSet("scan", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	formatFlag := fsFlags.String("format", "auto", "Input format: auto, csv, tsv, json, jsonl, parquet, xlsx, xml, text")
	cfgFlag := fsFlags.String("config", "", "Path to piism.yaml policy file (auto-detected if present)")
	jsonOut := fsFlags.Bool("json", false, "Output machine-readable JSON report")
	sarifOut := fsFlags.Bool("sarif", false, "Output SARIF 2.1.0 report for GitHub Code Scanning")
	reportMD := fsFlags.String("report-md", "", "Write a Markdown Compliance & PII Inventory report to path (or '-' for stdout)")
	reportHTML := fsFlags.String("report-html", "", "Write a standalone offline HTML Compliance report to path")
	workers := fsFlags.Int("workers", 0, "Number of concurrent worker goroutines (0 = NumCPU)")
	sampleLimit := fsFlags.Int("sample", 0, "Scan at most N rows per file/table (0 = scan all)")
	sampleMode := fsFlags.String("sample-mode", "head", "Sampling strategy for --sample: head (first N rows) or spread (multi-row-group / reservoir / TABLESAMPLE)")
	tableFlag := fsFlags.String("table", "", "Comma-separated table names for SQL DB URIs (default: auto-discover)")
	onlyFlag := fsFlags.String("only", "", "Comma-separated rule IDs to run (e.g. PII001,PII002)")
	excludeFlag := fsFlags.String("exclude", "", "Comma-separated rule IDs to skip (e.g. PII014)")
	showValues := fsFlags.Bool("show-values", false, "Show raw unmasked values (WARNING: unsafe for CI logs)")

	if err := fsFlags.Parse(args); err != nil {
		return 2
	}
	if err := validateSampleMode(*sampleMode); err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 2
	}

	targets := fsFlags.Args()
	if len(targets) == 0 {
		fmt.Fprintln(stderr, "Error: provide a file, folder, cloud/postgres URI, or '-' for stdin.")
		return 2
	}

	eng, cfg, err := buildEngineFromConfig(*cfgFlag, *onlyFlag, *excludeFlag)
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 2
	}

	opts := engine.Options{
		Format:      *formatFlag,
		ShowValues:  *showValues,
		Workers:     *workers,
		SampleLimit: *sampleLimit,
		SampleMode:  strings.ToLower(strings.TrimSpace(*sampleMode)),
		Tables:      splitCSVFlag(*tableFlag),
		Policy:      cfg,
	}

	var rep engine.Report
	if len(targets) == 1 && targets[0] == "-" {
		rep, err = engine.ScanReader(stdin, "<stdin>", eng, opts)
	} else {
		rep, err = engine.ScanTargets(context.Background(), targets, eng, opts)
	}
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 2
	}

	wroteStdoutReport := false
	if *reportMD != "" {
		if *reportMD == "-" {
			if err := report.WriteComplianceMarkdown(stdout, version, rep, rep.ObservedColumns); err != nil {
				fmt.Fprintf(stderr, "Error writing Markdown report: %v\n", err)
				return 2
			}
			wroteStdoutReport = true
		} else {
			f, err := os.Create(*reportMD)
			if err != nil {
				fmt.Fprintf(stderr, "Error creating %s: %v\n", *reportMD, err)
				return 2
			}
			wErr := report.WriteComplianceMarkdown(f, version, rep, rep.ObservedColumns)
			_ = f.Close()
			if wErr != nil {
				fmt.Fprintf(stderr, "Error writing %s: %v\n", *reportMD, wErr)
				return 2
			}
		}
	}
	if *reportHTML != "" {
		f, err := os.Create(*reportHTML)
		if err != nil {
			fmt.Fprintf(stderr, "Error creating %s: %v\n", *reportHTML, err)
			return 2
		}
		wErr := report.WriteComplianceHTML(f, version, rep, rep.ObservedColumns)
		_ = f.Close()
		if wErr != nil {
			fmt.Fprintf(stderr, "Error writing %s: %v\n", *reportHTML, wErr)
			return 2
		}
	}

	if !wroteStdoutReport {
		switch {
		case *sarifOut:
			if err := report.WriteSARIF(stdout, version, eng.Rules(), rep); err != nil {
				fmt.Fprintf(stderr, "Error writing SARIF: %v\n", err)
				return 2
			}
		case *jsonOut:
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rep)
		default:
			printTerminalReport(stdout, rep)
		}
	}

	if rep.FailingMatches > 0 {
		return 1
	}
	return 0
}

func printTerminalReport(w io.Writer, r engine.Report) {
	if r.TotalMatches == 0 {
		fmt.Fprintf(w, "[OK] piism: 0 leaks found (%d source(s), %d row(s), %d worker(s) in %dms)\n",
			r.FilesScanned, r.RowsScanned, r.WorkersUsed, r.DurationMs)
		return
	}

	status := "LEAK DETECTED"
	if r.FailingMatches == 0 {
		status = "WARNINGS ONLY"
	}
	fmt.Fprintf(w, "[%s] piism found %d issue(s) (%d failing) across %d source(s) (%d rows, %d worker(s) in %dms):\n\n",
		status, r.TotalMatches, r.FailingMatches, r.FilesScanned, r.RowsScanned, r.WorkersUsed, r.DurationMs)
	fmt.Fprintf(w, "%-26s %-6s %-22s %-8s %-10s %s\n", "SOURCE", "ROW", "COLUMN", "RULE", "CATEGORY", "PREVIEW")
	fmt.Fprintln(w, strings.Repeat("-", 92))
	for _, m := range r.Matches {
		label := m.File
		if !strings.HasPrefix(label, "postgres:") && !strings.HasPrefix(label, "sqlserver:") &&
			!strings.HasPrefix(label, "oracle:") && !strings.HasPrefix(label, "s3://") &&
			!strings.HasPrefix(label, "gs://") && !strings.HasPrefix(label, "az://") &&
			!strings.HasPrefix(label, "http://") && !strings.HasPrefix(label, "https://") {
			label = filepath.Base(label)
		}
		fmt.Fprintf(w, "%-26s %-6d %-22s %-8s %-10s %s\n",
			label, m.Row, m.Column, m.RuleID, m.Category, m.Preview)
	}
	if r.Truncated {
		fmt.Fprintf(w, "\n[NOTICE] Displayed %d of %d total findings (capped in memory; use --sample or per-file scans for full detail).\n",
			len(r.Matches), r.TotalMatches)
	}
}

func runMask(args []string, stdin io.Reader, stdout io.Writer, stderr io.Writer) int {
	fsFlags := flag.NewFlagSet("mask", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	modeFlag := fsFlags.String("mode", "hmac", "Mask mode: hmac (join-safe 128-bit), fpe (NIST FF1 format-preserving numeric), redact, partial")
	formatFlag := fsFlags.String("format", "auto", "Input format: auto, csv, tsv, json, jsonl, parquet, xlsx, xml, text")
	cfgFlag := fsFlags.String("config", "", "Path to piism.yaml policy file (auto-detected if present)")
	outPath := fsFlags.String("o", "", "Output file path (defaults to stdout for Unix piping)")
	keyEnv := fsFlags.String("key-env", "PIISM_KEY", "Environment variable holding the HMAC-SHA256 secret key (falls back to PIISM_SALT)")
	saltEnv := fsFlags.String("salt-env", "", "Deprecated alias for --key-env")
	autoKYC := fsFlags.Bool("auto-kyc", false, "Automatically force-mask common English/Arabic KYC name/address/DOB columns")
	tableFlag := fsFlags.String("table", "", "Source table name for read-only database masked export (postgres://, sqlserver://, oracle://)")
	sampleLimit := fsFlags.Int("sample", 0, "Export at most N rows from a database URI (0 = full table export)")
	sampleMode := fsFlags.String("sample-mode", "head", "Sampling strategy for database export --sample: head or spread")
	onlyFlag := fsFlags.String("only", "", "Comma-separated rule IDs to mask (e.g. PII001,PII003)")
	excludeFlag := fsFlags.String("exclude", "", "Comma-separated rule IDs to skip (e.g. PII014)")

	if err := fsFlags.Parse(args); err != nil {
		return 2
	}
	if err := validateSampleMode(*sampleMode); err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 2
	}

	targets := fsFlags.Args()
	if len(targets) != 1 {
		fmt.Fprintln(stderr, "Error: `piism mask` expects exactly one input file, database URI, or '-' for stdin.")
		return 2
	}

	var secretKey string
	if *saltEnv != "" {
		secretKey = os.Getenv(*saltEnv)
	}
	if secretKey == "" {
		secretKey = os.Getenv(*keyEnv)
	}
	if secretKey == "" && *keyEnv == "PIISM_KEY" {
		// Backwards compatibility for existing scripts using PIISM_SALT.
		secretKey = os.Getenv("PIISM_SALT")
	}

	eng, cfg, err := buildEngineFromConfig(*cfgFlag, *onlyFlag, *excludeFlag)
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 2
	}
	if *autoKYC {
		cfg.AutoForceKYCColumns = true
	}

	m, err := masker.New(eng, masker.Mode(strings.ToLower(*modeFlag)), secretKey)
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 2
	}
	m.WithPolicy(cfg)

	inputTarget := targets[0]
	logicalName := inputTarget
	start := time.Now()
	resolvedFormat := reader.DetectFormat(*formatFlag, logicalName)
	useTempFile := *outPath != "" && *outPath != "-"
	wantGzipOut := useTempFile && strings.HasSuffix(strings.ToLower(*outPath), ".gz")

	// Open input BEFORE creating any output file, and write file outputs via a sibling temp file +
	// atomic rename so `-o input.csv input.csv` or mid-stream errors never truncate/corrupt user data.
	var tmpFile *os.File
	var tmpPath string
	var gzOut *gzip.Writer
	var outWriter io.Writer
	committed := false
	cleanupTmp := func() {
		if gzOut != nil {
			_ = gzOut.Close()
			gzOut = nil
		}
		if tmpFile != nil {
			_ = tmpFile.Close()
			tmpFile = nil
		}
		if tmpPath != "" && !committed {
			_ = os.Remove(tmpPath)
		}
	}
	defer cleanupTmp()

	initOutput := func(allowGzip bool) error {
		if !useTempFile {
			outWriter = stdout
			return nil
		}
		dir := filepath.Dir(*outPath)
		if dir == "" {
			dir = "."
		}
		tf, err := os.CreateTemp(dir, ".piism-mask-*.tmp")
		if err != nil {
			return fmt.Errorf("creating temp output in %s: %w", dir, err)
		}
		tmpFile = tf
		tmpPath = tf.Name()
		if allowGzip && wantGzipOut {
			gzOut = gzip.NewWriter(tf)
			outWriter = gzOut
		} else {
			outWriter = tf
		}
		return nil
	}

	commitOutput := func() error {
		if gzOut != nil {
			if err := gzOut.Close(); err != nil {
				return fmt.Errorf("finalizing gzip output: %w", err)
			}
			gzOut = nil
		}
		if tmpFile != nil {
			if err := tmpFile.Close(); err != nil {
				return fmt.Errorf("closing output temp file: %w", err)
			}
			tmpFile = nil
		}
		if !useTempFile {
			return nil
		}
		if err := atomicReplaceFile(tmpPath, *outPath); err != nil {
			return err
		}
		committed = true
		return nil
	}

	// Read-only masked export from PostgreSQL, SQL Server, or Oracle directly into Parquet/CSV/TSV/JSONL.
	if source.IsDatabaseURI(inputTarget) {
		exportFmt := strings.ToLower(strings.TrimSpace(*formatFlag))
		if exportFmt == "" || exportFmt == "auto" {
			if useTempFile {
				outHint := *outPath
				if wantGzipOut {
					outHint = outHint[:len(outHint)-3]
				}
				exportFmt = reader.DetectFormat("auto", outHint)
				if exportFmt == "text" {
					exportFmt = "csv"
				}
			} else {
				exportFmt = "csv"
			}
		}
		if exportFmt == "parquet" && wantGzipOut {
			fmt.Fprintln(stderr, "Error: parquet export is already Snappy-compressed; use a .parquet output path instead of .parquet.gz.")
			return 2
		}
		if err := initOutput(exportFmt != "parquet"); err != nil {
			fmt.Fprintf(stderr, "Error: %v\n", err)
			return 2
		}
		exporter, err := m.NewRecordExporter(outWriter, exportFmt)
		if err != nil {
			fmt.Fprintf(stderr, "Error: %v\n", err)
			return 2
		}
		chosenTable, err := source.StreamDatabaseExport(
			context.Background(),
			inputTarget,
			*tableFlag,
			*sampleLimit,
			strings.ToLower(strings.TrimSpace(*sampleMode)),
			exporter.WriteHeader,
			exporter.WriteRecord,
		)
		if err != nil {
			fmt.Fprintf(stderr, "Error: %v\n", err)
			return 2
		}
		stats, err := exporter.Close()
		if err != nil {
			fmt.Fprintf(stderr, "Error finalizing %s export: %v\n", exportFmt, err)
			return 2
		}
		if err := commitOutput(); err != nil {
			fmt.Fprintf(stderr, "Error committing %s: %v\n", *outPath, err)
			return 2
		}
		fmt.Fprintf(stderr, "[MASKED] mode=%s source=%s table=%s format=%s rows=%d tokens_masked=%d duration=%dms\n",
			*modeFlag, source.SanitizeURI(inputTarget), chosenTable, exportFmt, stats.RowsProcessed, stats.TokensMasked, time.Since(start).Milliseconds())
		return 0
	}

	// Reject unsupported remote URIs (s3://, http(s)://, mysql://, etc.) without leaking credentials to stderr.
	if strings.Contains(inputTarget, "://") {
		fmt.Fprintf(stderr, "Error: unsupported URI %q for mask (use a local file, '-', or postgres://, sqlserver://, oracle://)\n", source.SanitizeURI(inputTarget))
		return 2
	}

	// Parquet requires io.ReaderAt to read metadata footer before streaming row groups.
	if resolvedFormat == "parquet" && !strings.HasSuffix(strings.ToLower(inputTarget), ".gz") {
		if wantGzipOut {
			fmt.Fprintln(stderr, "Error: parquet output is already Snappy-compressed; use a .parquet output path instead of .parquet.gz.")
			return 2
		}
		if inputTarget == "-" {
			fmt.Fprintln(stderr, "Error: parquet masking requires a local file path (not stdin).")
			return 2
		}
		f, err := os.Open(inputTarget)
		if err != nil {
			fmt.Fprintf(stderr, "Error opening %s: %v\n", inputTarget, err)
			return 2
		}
		info, err := f.Stat()
		if err != nil {
			_ = f.Close()
			fmt.Fprintf(stderr, "Error stat %s: %v\n", inputTarget, err)
			return 2
		}
		if err := initOutput(false); err != nil {
			_ = f.Close()
			fmt.Fprintf(stderr, "Error: %v\n", err)
			return 2
		}
		stats, err := m.MaskParquet(f, info.Size(), outWriter)
		_ = f.Close() // Release input handle before atomic rename (required on Windows when input == output).
		if err != nil {
			fmt.Fprintf(stderr, "Error masking parquet %s: %v\n", inputTarget, err)
			return 2
		}
		if err := commitOutput(); err != nil {
			fmt.Fprintf(stderr, "Error committing %s: %v\n", *outPath, err)
			return 2
		}
		fmt.Fprintf(stderr, "[MASKED] mode=%s format=parquet rows=%d tokens_masked=%d duration=%dms\n",
			*modeFlag, stats.RowsProcessed, stats.TokensMasked, time.Since(start).Milliseconds())
		return 0
	}

	var inFile *os.File
	var inGz *gzip.Reader
	var inReader io.Reader
	if inputTarget == "-" {
		inReader = stdin
	} else {
		f, err := os.Open(inputTarget)
		if err != nil {
			fmt.Fprintf(stderr, "Error opening %s: %v\n", inputTarget, err)
			return 2
		}
		inFile = f
		inReader = f

		if strings.HasSuffix(strings.ToLower(inputTarget), ".gz") {
			gz, gzErr := gzip.NewReader(f)
			if gzErr != nil {
				_ = f.Close()
				fmt.Fprintf(stderr, "Error reading gzip %s: %v\n", inputTarget, gzErr)
				return 2
			}
			inGz = gz
			inReader = gz
			logicalName = inputTarget[:len(inputTarget)-3]
			resolvedFormat = reader.DetectFormat(*formatFlag, logicalName)
		}
	}

	closeInput := func() {
		if inGz != nil {
			_ = inGz.Close()
			inGz = nil
		}
		if inFile != nil {
			_ = inFile.Close()
			inFile = nil
		}
	}
	defer closeInput()

	if err := initOutput(resolvedFormat != "parquet" && resolvedFormat != "xlsx"); err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 2
	}

	var stats masker.Stats
	switch resolvedFormat {
	case "parquet":
		if wantGzipOut {
			fmt.Fprintln(stderr, "Error: parquet output is already Snappy-compressed; use a .parquet output path instead of .parquet.gz.")
			return 2
		}
		data, readErr := io.ReadAll(inReader)
		if readErr != nil {
			fmt.Fprintf(stderr, "Error reading gzipped parquet %s: %v\n", inputTarget, readErr)
			return 2
		}
		stats, err = m.MaskParquet(bytes.NewReader(data), int64(len(data)), outWriter)
	case "xlsx":
		if wantGzipOut {
			fmt.Fprintln(stderr, "Error: Excel (.xlsx) output is already ZIP-compressed; use a .xlsx output path instead of .xlsx.gz.")
			return 2
		}
		stats, err = m.MaskExcel(inReader, outWriter)
	case "xls":
		fmt.Fprintln(stderr, "Error: legacy binary Excel (.xls) is not supported; save/convert as .xlsx or .csv.")
		return 2
	case "xml":
		stats, err = m.MaskXML(inReader, outWriter)
	case "json":
		stats, err = m.MaskJSON(inReader, outWriter)
	case "csv":
		stats, err = m.MaskCSV(inReader, outWriter)
	case "tsv":
		stats, err = m.MaskTSV(inReader, outWriter)
	case "jsonl":
		stats, err = m.MaskJSONL(inReader, outWriter)
	case "text", "log":
		stats, err = m.MaskText(inReader, outWriter)
	default:
		fmt.Fprintf(stderr, "Error: unsupported format %q\n", resolvedFormat)
		return 2
	}
	closeInput() // Release input handle before atomic rename (critical on Windows when input == output).
	if err != nil {
		fmt.Fprintf(stderr, "Error masking %s: %v\n", inputTarget, err)
		return 2
	}
	if err := commitOutput(); err != nil {
		fmt.Fprintf(stderr, "Error committing %s: %v\n", *outPath, err)
		return 2
	}

	fmt.Fprintf(stderr, "[MASKED] mode=%s format=%s rows=%d tokens_masked=%d duration=%dms\n",
		*modeFlag, resolvedFormat, stats.RowsProcessed, stats.TokensMasked, time.Since(start).Milliseconds())
	return 0
}

func atomicReplaceFile(tmpPath, dstPath string) error {
	if err := os.Rename(tmpPath, dstPath); err == nil {
		return nil
	}
	// On Windows, os.Rename fails when dstPath already exists; remove only after tmpPath is fully written & closed.
	if remErr := os.Remove(dstPath); remErr != nil && !os.IsNotExist(remErr) {
		return fmt.Errorf("replacing %s: %w", dstPath, remErr)
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return fmt.Errorf("renaming %s -> %s: %w", tmpPath, dstPath, err)
	}
	return nil
}

func validateSampleMode(raw string) error {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "head", "spread":
		return nil
	default:
		return fmt.Errorf("unsupported --sample-mode %q (use head or spread)", raw)
	}
}

func splitCSVFlag(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	return strings.Split(raw, ",")
}
