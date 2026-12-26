package main

import (
	"compress/gzip"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Ahmed-Gomaa1/piism/internal/detector"
	"github.com/Ahmed-Gomaa1/piism/internal/engine"
	"github.com/Ahmed-Gomaa1/piism/internal/masker"
	"github.com/Ahmed-Gomaa1/piism/internal/reader"
	"github.com/Ahmed-Gomaa1/piism/internal/report"
)

const version = "0.2.0"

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
	case "rules":
		runRules(os.Stdout)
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
	fmt.Print(`piism — Streaming PII Scanner & Join-Safe Anonymizer (GDPR / PCI-DSS)

Usage:
  piism scan [flags] <file|dir|->   Scan files, directories, .gz archives, or stdin
  piism mask [flags] <file|->       Mask or pseudonymize PII in-stream (CSV/JSONL/Text/.gz)
  piism rules                       List all built-in detection rules
  piism version                     Show version

Examples:
  piism scan examples/
  piism scan --sarif --workers 4 examples/ > piism.sarif
  piism mask --mode hmac --salt-env PIISM_SALT -o safe.csv examples/transactions.csv
  cat examples/app.log | piism mask --mode redact -
`)
}

func runRules(w io.Writer) {
	eng := detector.DefaultEngine()
	fmt.Fprintf(w, "%-8s %-22s %-11s %-10s\n", "RULE", "NAME", "CATEGORY", "CONFIDENCE")
	fmt.Fprintln(w, strings.Repeat("-", 55))
	for _, r := range eng.Rules() {
		fmt.Fprintf(w, "%-8s %-22s %-11s %-10s\n", r.ID, r.Name, r.Category, r.Confidence)
	}
}

func runScan(args []string, stdin io.Reader, stdout io.Writer, stderr io.Writer) int {
	fsFlags := flag.NewFlagSet("scan", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	formatFlag := fsFlags.String("format", "auto", "Input format: auto, csv, jsonl, text")
	jsonOut := fsFlags.Bool("json", false, "Output machine-readable JSON report")
	sarifOut := fsFlags.Bool("sarif", false, "Output SARIF 2.1.0 report for GitHub Code Scanning")
	workers := fsFlags.Int("workers", 0, "Number of concurrent worker goroutines (0 = NumCPU)")
	onlyFlag := fsFlags.String("only", "", "Comma-separated rule IDs to run (e.g. PII001,PII002)")
	excludeFlag := fsFlags.String("exclude", "", "Comma-separated rule IDs to skip (e.g. PII014)")
	showValues := fsFlags.Bool("show-values", false, "Show raw unmasked values (WARNING: unsafe for CI logs)")

	if err := fsFlags.Parse(args); err != nil {
		return 2
	}

	targets := fsFlags.Args()
	if len(targets) == 0 {
		fmt.Fprintln(stderr, "Error: provide a file path, directory, or '-' for stdin.")
		return 2
	}

	eng := detector.NewEngine(splitCSVFlag(*onlyFlag), splitCSVFlag(*excludeFlag))
	opts := engine.Options{
		Format:     *formatFlag,
		ShowValues: *showValues,
		Workers:    *workers,
	}

	var rep engine.Report
	var err error

	if len(targets) == 1 && targets[0] == "-" {
		rep, err = engine.ScanReader(stdin, "<stdin>", eng, opts)
	} else {
		files, collectErr := engine.CollectFiles(targets)
		if collectErr != nil {
			fmt.Fprintf(stderr, "Error: %v\n", collectErr)
			return 2
		}
		rep, err = engine.ScanFiles(files, eng, opts)
	}
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 2
	}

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

	if rep.TotalMatches > 0 {
		return 1
	}
	return 0
}

func printTerminalReport(w io.Writer, r engine.Report) {
	if r.TotalMatches == 0 {
		fmt.Fprintf(w, "[OK] piism: 0 leaks found (%d file(s), %d row(s), %d worker(s) in %dms)\n",
			r.FilesScanned, r.RowsScanned, r.WorkersUsed, r.DurationMs)
		return
	}

	fmt.Fprintf(w, "[LEAK DETECTED] piism found %d issue(s) across %d file(s) (%d rows, %d worker(s) in %dms):\n\n",
		r.TotalMatches, r.FilesScanned, r.RowsScanned, r.WorkersUsed, r.DurationMs)
	fmt.Fprintf(w, "%-26s %-6s %-22s %-8s %-10s %s\n", "FILE", "ROW", "COLUMN", "RULE", "CATEGORY", "PREVIEW")
	fmt.Fprintln(w, strings.Repeat("-", 92))
	for _, m := range r.Matches {
		fmt.Fprintf(w, "%-26s %-6d %-22s %-8s %-10s %s\n",
			filepath.Base(m.File), m.Row, m.Column, m.RuleID, m.Category, m.Preview)
	}
}

func runMask(args []string, stdin io.Reader, stdout io.Writer, stderr io.Writer) int {
	fsFlags := flag.NewFlagSet("mask", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	modeFlag := fsFlags.String("mode", "hmac", "Mask mode: hmac (join-safe), redact, partial")
	formatFlag := fsFlags.String("format", "auto", "Input format: auto, csv, jsonl, text")
	outPath := fsFlags.String("o", "", "Output file path (defaults to stdout for Unix piping)")
	saltEnv := fsFlags.String("salt-env", "PIISM_SALT", "Environment variable holding the secret HMAC salt")
	saltFlag := fsFlags.String("salt", "", "Inline HMAC salt (prefer --salt-env so secrets stay out of shell history)")
	onlyFlag := fsFlags.String("only", "", "Comma-separated rule IDs to mask (e.g. PII001,PII003)")
	excludeFlag := fsFlags.String("exclude", "", "Comma-separated rule IDs to skip (e.g. PII014)")

	if err := fsFlags.Parse(args); err != nil {
		return 2
	}

	targets := fsFlags.Args()
	if len(targets) != 1 {
		fmt.Fprintln(stderr, "Error: `piism mask` expects exactly one input file or '-' for stdin.")
		return 2
	}

	salt := *saltFlag
	if salt == "" {
		salt = os.Getenv(*saltEnv)
	}

	eng := detector.NewEngine(splitCSVFlag(*onlyFlag), splitCSVFlag(*excludeFlag))
	m, err := masker.New(eng, masker.Mode(strings.ToLower(*modeFlag)), salt)
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 2
	}

	var inReader io.Reader
	inputTarget := targets[0]
	logicalName := inputTarget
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

		// Support transparent streaming decompression of .gz inputs in `piism mask` too.
		if strings.HasSuffix(strings.ToLower(inputTarget), ".gz") {
			gz, gzErr := gzip.NewReader(f)
			if gzErr != nil {
				fmt.Fprintf(stderr, "Error reading gzip %s: %v\n", inputTarget, gzErr)
				return 2
			}
			defer gz.Close()
			inReader = gz
			logicalName = inputTarget[:len(inputTarget)-3]
		}
	}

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

	start := time.Now()
	resolvedFormat := reader.DetectFormat(*formatFlag, logicalName)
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

	// Always write summary stats to stderr so stdout remains pure data for Unix piping.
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
