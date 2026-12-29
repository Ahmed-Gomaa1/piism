package main

import (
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

const version = "0.8.0"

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
  piism scan [flags] <file|dir|s3://|gs://|az://|postgres://|sqlserver://|oracle://|->
  piism mask [flags] <file|postgres://|->
  piism init [flags]                                              Create starter or --from-scan piism.yaml
  piism rules [flags]                                             List built-in + custom rules
  piism version                                                   Show version

Examples:
  piism scan --report-md audit.md --report-html audit.html examples/
  piism scan --sample 1000 s3://my-bucket/staging/users.parquet
  piism scan --sample 500 --table dbo.customers sqlserver://ro:pass@host:1433?database=core
  piism scan --sample 500 oracle://ro:pass@host:1521/ORCLPDB1
  piism init --from-scan data/customers.parquet -o piism.yaml
  piism mask --mode hmac --key-env PIISM_KEY --auto-kyc -o safe.parquet users.parquet
  piism mask --mode fpe --key-env PIISM_KEY --sample 5000 -o legacy_subset.csv prod.csv
  piism mask --mode hmac --table public.customers --out-table public.customers_safe postgres://user:pass@host/db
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
	return detector.NewEngineWithCustom(only, exclude, customRules), cfg, nil
}

func runInit(args []string, stdout io.Writer, stderr io.Writer) int {
	fsFlags := flag.NewFlagSet("init", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	outPath := fsFlags.String("o", "piism.yaml", "Target path for generated config")
	force := fsFlags.Bool("force", false, "Overwrite existing file")
	fromScan := fsFlags.String("from-scan", "", "Scan a file, folder, cloud URI, or database URI to auto-suggest piism.yaml")
	sampleLimit := fsFlags.Int("sample", 500, "Max rows per source when using --from-scan")
	tableFlag := fsFlags.String("table", "", "Optional comma-separated tables when --from-scan points to a database URI")
	if err := fsFlags.Parse(args); err != nil {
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
		eng := detector.DefaultEngine()
		rep, err := engine.ScanTargets(context.Background(), []string{strings.TrimSpace(*fromScan)}, eng, engine.Options{
			Format:      "auto",
			SampleLimit: *sampleLimit,
			Tables:      splitCSVFlag(*tableFlag),
		})
		if err != nil {
			fmt.Fprintf(stderr, "Error scanning %s for --from-scan: %v\n", *fromScan, err)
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
		cats := sortedKeys(catSet)
		piiCols := sortedKeys(piiColSet)
		kycCols := config.SuggestKYCColumns(rep.ObservedColumns)

		yamlContent = config.GenerateYAMLFromScan(config.ScanPolicyHint{
			TargetLabel:      *fromScan,
			SourcesScanned:   rep.FilesScanned,
			RowsScanned:      rep.RowsScanned,
			TotalMatches:     rep.TotalMatches,
			FoundCategories:  cats,
			SuggestedKYCCols: kycCols,
			SamplePIIColumns: piiCols,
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
	formatFlag := fsFlags.String("format", "auto", "Input format: auto, csv, jsonl, parquet, text")
	cfgFlag := fsFlags.String("config", "", "Path to piism.yaml policy file (auto-detected if present)")
	jsonOut := fsFlags.Bool("json", false, "Output machine-readable JSON report")
	sarifOut := fsFlags.Bool("sarif", false, "Output SARIF 2.1.0 report for GitHub Code Scanning")
	reportMD := fsFlags.String("report-md", "", "Write a Markdown Compliance & PII Inventory report to path (or '-' for stdout)")
	reportHTML := fsFlags.String("report-html", "", "Write a standalone offline HTML Compliance report to path")
	workers := fsFlags.Int("workers", 0, "Number of concurrent worker goroutines (0 = NumCPU)")
	sampleLimit := fsFlags.Int("sample", 0, "Scan at most N rows per file/table (0 = scan all)")
	tableFlag := fsFlags.String("table", "", "Comma-separated table names for DB URIs (default: auto-discover)")
	onlyFlag := fsFlags.String("only", "", "Comma-separated rule IDs to run (e.g. PII001,PII002)")
	excludeFlag := fsFlags.String("exclude", "", "Comma-separated rule IDs to skip (e.g. PII014)")
	showValues := fsFlags.Bool("show-values", false, "Show raw unmasked values (WARNING: unsafe for CI logs)")

	if err := fsFlags.Parse(args); err != nil {
		return 2
	}

	targets := fsFlags.Args()
	if len(targets) == 0 {
		fmt.Fprintln(stderr, "Error: provide a file, folder, cloud/database URI, or '-' for stdin.")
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

	// Optional compliance reports (Markdown / HTML)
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
}

func runMask(args []string, stdin io.Reader, stdout io.Writer, stderr io.Writer) int {
	fsFlags := flag.NewFlagSet("mask", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	modeFlag := fsFlags.String("mode", "hmac", "Mask mode: hmac (128-bit join-safe), fpe (fixed-width numeric), redact, partial")
	formatFlag := fsFlags.String("format", "auto", "Input format: auto, csv, jsonl, parquet, text")
	cfgFlag := fsFlags.String("config", "", "Path to piism.yaml policy file (auto-detected if present)")
	outPath := fsFlags.String("o", "", "Output file path (defaults to stdout for Unix piping)")
	keyEnv := fsFlags.String("key-env", "PIISM_KEY", "Environment variable holding the HMAC-SHA256 secret key (falls back to PIISM_SALT)")
	saltEnv := fsFlags.String("salt-env", "", "Deprecated alias for --key-env")
	keyID := fsFlags.String("key-id", "", "Optional key-rotation version tag embedded in HMAC tokens (e.g. k2)")
	autoKYC := fsFlags.Bool("auto-kyc", false, "Automatically force-mask common English/Arabic KYC name/address/DOB columns")
	sampleLimit := fsFlags.Int("sample", 0, "Mask and emit at most N rows (dev/staging subsetting; 0 = all rows)")
	srcTable := fsFlags.String("table", "", "Source table name when masking a PostgreSQL URI")
	dstTable := fsFlags.String("out-table", "", "Destination table name when masking a PostgreSQL URI (must differ from --table)")
	onlyFlag := fsFlags.String("only", "", "Comma-separated rule IDs to mask (e.g. PII001,PII003)")
	excludeFlag := fsFlags.String("exclude", "", "Comma-separated rule IDs to skip (e.g. PII014)")

	if err := fsFlags.Parse(args); err != nil {
		return 2
	}

	targets := fsFlags.Args()
	if len(targets) != 1 {
		fmt.Fprintln(stderr, "Error: `piism mask` expects exactly one input file, postgres:// URI, or '-' for stdin.")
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
	if _, err := m.WithKeyID(*keyID); err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 2
	}
	m.WithPolicy(cfg).WithSampleLimit(*sampleLimit)

	inputTarget := targets[0]
	start := time.Now()

	// PostgreSQL table-to-table masking path.
	if source.IsPostgresURI(inputTarget) {
		pgStats, pgErr := source.MaskPostgresTable(context.Background(), inputTarget, *srcTable, *dstTable, *sampleLimit, m.MaskField)
		if pgErr != nil {
			fmt.Fprintf(stderr, "Error masking postgres table: %v\n", pgErr)
			return 2
		}
		fmt.Fprintf(stderr, "[MASKED] mode=%s format=postgres src=%s dst=%s rows=%d tokens_masked=%d duration=%dms\n",
			*modeFlag, *srcTable, *dstTable, pgStats.RowsProcessed, pgStats.TokensMasked, time.Since(start).Milliseconds())
		return 0
	}

	logicalName := inputTarget
	var outWriter io.Writer
	if *outPath == "" || *outPath == "-" {
		outWriter = stdout
	} else {
		of, err := os.Create(*outPath)
		if err != nil {
			fmt.Fprintf(stderr, "Error creating %s: %v\n", *outPath, err)
			return 2
		}
		defer of.Close()
		outWriter = of
	}

	resolvedFormat := reader.DetectFormat(*formatFlag, logicalName)

	// Parquet requires io.ReaderAt to read metadata footer before streaming row groups.
	if resolvedFormat == "parquet" {
		if inputTarget == "-" {
			fmt.Fprintln(stderr, "Error: parquet masking requires a local file path (not stdin).")
			return 2
		}
		f, err := os.Open(inputTarget)
		if err != nil {
			fmt.Fprintf(stderr, "Error opening %s: %v\n", inputTarget, err)
			return 2
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			fmt.Fprintf(stderr, "Error stat %s: %v\n", inputTarget, err)
			return 2
		}
		stats, err := m.MaskParquet(f, info.Size(), outWriter)
		if err != nil {
			fmt.Fprintf(stderr, "Error masking parquet %s: %v\n", inputTarget, err)
			return 2
		}
		fmt.Fprintf(stderr, "[MASKED] mode=%s format=parquet rows=%d tokens_masked=%d duration=%dms\n",
			*modeFlag, stats.RowsProcessed, stats.TokensMasked, time.Since(start).Milliseconds())
		return 0
	}

	var inReader io.Reader
	if inputTarget == "-" {
		inReader = stdin
	} else {
		f, err := os.Open(inputTarget)
		if err != nil {
			fmt.Fprintf(stderr, "Error opening %s: %v\n", inputTarget, err)
			return 2
		}
		defer f.Close()
		inReader = f

		if strings.HasSuffix(strings.ToLower(inputTarget), ".gz") {
			gz, gzErr := gzip.NewReader(f)
			if gzErr != nil {
				fmt.Fprintf(stderr, "Error reading gzip %s: %v\n", inputTarget, gzErr)
				return 2
			}
			defer gz.Close()
			inReader = gz
			logicalName = inputTarget[:len(inputTarget)-3]
			resolvedFormat = reader.DetectFormat(*formatFlag, logicalName)
		}
	}

	var stats masker.Stats
	switch resolvedFormat {
	case "csv":
		stats, err = m.MaskCSV(inReader, outWriter)
	case "jsonl":
		stats, err = m.MaskJSONL(inReader, outWriter)
	case "text", "log":
		stats, err = m.MaskText(inReader, outWriter)
	default:
		fmt.Fprintf(stderr, "Error: unsupported format %q\n", resolvedFormat)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "Error masking %s: %v\n", inputTarget, err)
		return 2
	}

	fmt.Fprintf(stderr, "[MASKED] mode=%s format=%s rows=%d tokens_masked=%d duration=%dms\n",
		*modeFlag, resolvedFormat, stats.RowsProcessed, stats.TokensMasked, time.Since(start).Milliseconds())
	return 0
}

func splitCSVFlag(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	return strings.Split(raw, ",")
}
