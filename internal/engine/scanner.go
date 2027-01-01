package engine

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Ahmed-Gomaa1/piism/internal/config"
	"github.com/Ahmed-Gomaa1/piism/internal/detector"
	"github.com/Ahmed-Gomaa1/piism/internal/reader"
	"github.com/Ahmed-Gomaa1/piism/internal/source"
)

// Match enriches a detector.Finding with its exact file, row, and column location.
type Match struct {
	File       string            `json:"file"`
	Row        int               `json:"row"`
	Column     string            `json:"column"`
	RuleID     string            `json:"rule_id"`
	RuleName   string            `json:"rule_name"`
	Category   detector.Category `json:"category"`
	Confidence string            `json:"confidence"`
	Preview    string            `json:"preview"`
	Failing    bool              `json:"failing"`
}

// defaultMaxReportMatches caps in-memory Match detail storage so scanning millions of leaking
// rows cannot exhaust RAM; TotalMatches and FailingMatches always reflect exact totals.
const defaultMaxReportMatches = 100_000

// Report is the aggregated audit result returned by a concurrent scan.
type Report struct {
	FilesScanned    int      `json:"files_scanned"`
	RowsScanned     int      `json:"rows_scanned"`
	TotalMatches    int      `json:"total_matches"`
	FailingMatches  int      `json:"failing_matches"`
	Truncated       bool     `json:"truncated,omitempty"`
	WorkersUsed     int      `json:"workers_used"`
	DurationMs      int64    `json:"duration_ms"`
	ObservedColumns []string `json:"observed_columns,omitempty"`
	Matches         []Match  `json:"matches"`
}

// Options configures the concurrent scanning engine.
type Options struct {
	Format      string
	ShowValues  bool
	Workers     int            // <= 0 defaults to runtime.NumCPU()
	SampleLimit int            // <= 0 scans all rows; > 0 samples N rows per file/table
	SampleMode  string         // "head" (default) or "spread" (multi-row-group Parquet / reservoir CSV / TABLESAMPLE PG)
	MaxMatches  int            // <= 0 defaults to defaultMaxReportMatches (100,000); < 0 disables cap
	Tables      []string       // Optional table filter for PostgreSQL URIs
	Policy      *config.Config // Optional piism.yaml governance policy
}

func effectiveMaxMatches(opts Options) int {
	if opts.MaxMatches < 0 {
		return -1
	}
	if opts.MaxMatches == 0 {
		return defaultMaxReportMatches
	}
	return opts.MaxMatches
}

type fileResult struct {
	path           string
	rows           int
	cols           []string
	matches        []Match
	totalMatches   int
	failingMatches int
	truncated      bool
	err            error
}

// SafePreview masks the middle of a sensitive value so raw secrets never leak into CI logs.
// Uses runes so multi-byte UTF-8 values (e.g., Eastern Arabic numerals ٠-٩) are never sliced mid-character.
// Short identifiers (<= 12 runes, such as UK NINO or US SSN) reveal at most 2 prefix and 2 suffix chars.
func SafePreview(val string) string {
	runes := []rune(val)
	n := len(runes)
	if n <= 6 {
		return strings.Repeat("*", n)
	}
	if n <= 12 {
		return string(runes[:2]) + "****" + string(runes[n-2:])
	}
	return string(runes[:3]) + "****" + string(runes[n-3:])
}

// CollectFiles expands local file and directory paths into a deterministic sorted list of scannable files.
func CollectFiles(targets []string) ([]string, error) {
	var files []string
	for _, target := range targets {
		if strings.Contains(target, "://") {
			return nil, fmt.Errorf("unsupported URI %q (supported: s3://, gs://, az://, http(s)://, postgres://, sqlserver://, oracle://)", source.SanitizeURI(target))
		}
		info, err := os.Stat(target)
		if err != nil {
			return nil, fmt.Errorf("accessing %s: %w", target, err)
		}
		if !info.IsDir() {
			files = append(files, target)
			continue
		}
		err = filepath.WalkDir(target, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if strings.HasPrefix(d.Name(), ".") && p != target {
					return filepath.SkipDir
				}
				return nil
			}
			ext := strings.ToLower(filepath.Ext(d.Name()))
			if ext == ".exe" || ext == ".bin" || ext == ".png" || ext == ".jpg" || ext == ".jpeg" ||
				ext == ".gif" || ext == ".webp" || ext == ".pdf" || ext == ".zip" || ext == ".xls" {
				return nil
			}
			files = append(files, p)
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("walking %s: %w", target, err)
		}
	}
	sort.Strings(files)
	return files, nil
}

// ScanTargets handles any combination of local files/directories, cloud URIs (s3://, gs://, az://, https://),
// and PostgreSQL database URIs (postgres://) in a single unified Report.
func ScanTargets(ctx context.Context, targets []string, eng *detector.Engine, opts Options) (Report, error) {
	start := time.Now()
	var localTargets, remoteURIs, dbURIs []string

	for _, t := range targets {
		switch {
		case source.IsDatabaseURI(t):
			dbURIs = append(dbURIs, t)
		case source.IsRemoteURI(t):
			remoteURIs = append(remoteURIs, t)
		default:
			localTargets = append(localTargets, t)
		}
	}

	combined := Report{Matches: []Match{}}
	maxCap := effectiveMaxMatches(opts)

	if len(localTargets) > 0 {
		files, err := CollectFiles(localTargets)
		if err != nil {
			return combined, err
		}
		rep, err := ScanFiles(files, eng, opts)
		if err != nil {
			return combined, err
		}
		mergeReport(&combined, rep, maxCap)
	}

	for _, uri := range remoteURIs {
		rep, err := ScanRemoteURI(ctx, uri, eng, opts)
		if err != nil {
			return combined, err
		}
		mergeReport(&combined, rep, maxCap)
	}

	for _, dbURI := range dbURIs {
		rep, err := ScanPostgresURI(ctx, dbURI, eng, opts)
		if err != nil {
			return combined, err
		}
		mergeReport(&combined, rep, maxCap)
	}

	finalizeReport(&combined, start)
	return combined, nil
}

// ScanRemoteURI streams a cloud object (s3://, gs://, az://, http(s)://) and scans it directly.
// Uncompressed Parquet objects are read via HTTP Range requests (footer + needed row groups)
// instead of downloading the entire object into memory.
func ScanRemoteURI(ctx context.Context, uri string, eng *detector.Engine, opts Options) (Report, error) {
	start := time.Now()
	safeLabel := source.SanitizeURI(uri)
	hintPath := source.RemoteLogicalPath(uri)

	if !strings.HasSuffix(strings.ToLower(hintPath), ".gz") && reader.DetectFormat(opts.Format, hintPath) == "parquet" {
		ra, size, _, err := source.OpenRemoteReaderAt(ctx, uri)
		if err != nil {
			return Report{Matches: []Match{}}, err
		}
		var (
			ps   reader.Stream
			cl   io.Closer
			pErr error
		)
		if opts.SampleLimit > 0 && strings.EqualFold(opts.SampleMode, "spread") {
			sps, err := reader.OpenParquetSpreadReaderAt(ra, size, opts.SampleLimit)
			ps, cl, pErr = sps, sps, err
		} else {
			hps, err := reader.OpenParquetReaderAt(ra, size)
			ps, cl, pErr = hps, hps, err
		}
		if pErr != nil {
			return Report{Matches: []Match{}}, pErr
		}
		defer cl.Close()
		res := scanRecordStream(ps, safeLabel, eng, opts)
		if res.err != nil {
			return Report{Matches: []Match{}}, res.err
		}
		rep := Report{
			FilesScanned:    1,
			RowsScanned:     res.rows,
			TotalMatches:    res.totalMatches,
			FailingMatches:  res.failingMatches,
			Truncated:       res.truncated,
			WorkersUsed:     1,
			ObservedColumns: res.cols,
			Matches:         res.matches,
		}
		finalizeReport(&rep, start)
		return rep, nil
	}

	rc, logicalName, err := source.OpenRemote(ctx, uri)
	if err != nil {
		return Report{Matches: []Match{}}, err
	}
	defer rc.Close()

	var r io.Reader = rc
	if strings.HasSuffix(strings.ToLower(logicalName), ".gz") {
		gz, gzErr := gzip.NewReader(rc)
		if gzErr != nil {
			return Report{Matches: []Match{}}, fmt.Errorf("opening remote gzip %s: %w", safeLabel, gzErr)
		}
		defer gz.Close()
		r = gz
		logicalName = logicalName[:len(logicalName)-3]
	}

	var res streamScanResult
	if reader.DetectFormat(opts.Format, logicalName) == "parquet" {
		data, readErr := io.ReadAll(r)
		if readErr != nil {
			return Report{Matches: []Match{}}, fmt.Errorf("downloading remote gzipped parquet %s: %w", safeLabel, readErr)
		}
		var (
			ps   reader.Stream
			cl   io.Closer
			pErr error
		)
		if opts.SampleLimit > 0 && strings.EqualFold(opts.SampleMode, "spread") {
			sps, err := reader.OpenParquetSpreadReaderAt(bytes.NewReader(data), int64(len(data)), opts.SampleLimit)
			ps, cl, pErr = sps, sps, err
		} else {
			hps, err := reader.OpenParquetReaderAt(bytes.NewReader(data), int64(len(data)))
			ps, cl, pErr = hps, hps, err
		}
		if pErr != nil {
			return Report{Matches: []Match{}}, pErr
		}
		defer cl.Close()
		res = scanRecordStream(ps, safeLabel, eng, opts)
	} else {
		res = scanStream(r, safeLabel, logicalName, eng, opts)
	}
	if res.err != nil {
		return Report{Matches: []Match{}}, res.err
	}

	rep := Report{
		FilesScanned:    1,
		RowsScanned:     res.rows,
		TotalMatches:    res.totalMatches,
		FailingMatches:  res.failingMatches,
		Truncated:       res.truncated,
		WorkersUsed:     1,
		ObservedColumns: res.cols,
		Matches:         res.matches,
	}
	finalizeReport(&rep, start)
	return rep, nil
}

// ScanPostgresURI streams sampled rows read-only from PostgreSQL tables and scans them in bounded memory.
func ScanPostgresURI(ctx context.Context, dbURI string, eng *detector.Engine, opts Options) (Report, error) {
	start := time.Now()
	maxCap := effectiveMaxMatches(opts)
	rep := Report{
		WorkersUsed: 1,
		Matches:     []Match{},
	}
	tableSet := make(map[string]bool)
	colSet := make(map[string]bool)

	err := source.StreamPostgresWithMode(ctx, dbURI, opts.Tables, opts.SampleLimit, opts.SampleMode, func(tableLabel string, rec reader.Record) error {
		if !tableSet[tableLabel] {
			tableSet[tableLabel] = true
			rep.FilesScanned++
		}
		rep.RowsScanned++
		if rec.RowNum <= 50 {
			for _, f := range rec.Fields {
				if f.Column != "" {
					colSet[f.Column] = true
				}
			}
		}
		rowMatches := scanRecord(rec, tableLabel, eng, opts)
		for _, m := range rowMatches {
			rep.TotalMatches++
			if m.Failing {
				rep.FailingMatches++
			}
			if maxCap < 0 || len(rep.Matches) < maxCap {
				rep.Matches = append(rep.Matches, m)
			} else {
				rep.Truncated = true
			}
		}
		return nil
	})
	if err != nil {
		return Report{Matches: []Match{}}, err
	}
	rep.ObservedColumns = mapKeysSorted(colSet)
	finalizeReport(&rep, start)
	return rep, nil
}

// ScanFiles scans multiple local files concurrently using a bounded Go worker pool
// (goroutines + buffered channels + sync.WaitGroup) and returns a deterministic Report.
func ScanFiles(files []string, eng *detector.Engine, opts Options) (Report, error) {
	start := time.Now()
	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	if len(files) > 0 && workers > len(files) {
		workers = len(files)
	}
	if workers < 1 {
		workers = 1
	}

	report := Report{
		WorkersUsed: workers,
		Matches:     []Match{},
	}
	if len(files) == 0 {
		report.DurationMs = time.Since(start).Milliseconds()
		return report, nil
	}

	jobs := make(chan string, len(files))
	results := make(chan fileResult, len(files))

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range jobs {
				sr := scanSingleFile(path, eng, opts)
				results <- fileResult{
					path:           path,
					rows:           sr.rows,
					cols:           sr.cols,
					matches:        sr.matches,
					totalMatches:   sr.totalMatches,
					failingMatches: sr.failingMatches,
					truncated:      sr.truncated,
					err:            sr.err,
				}
			}
		}()
	}

	for _, f := range files {
		jobs <- f
	}
	close(jobs)

	go func() {
		wg.Wait()
		close(results)
	}()

	var firstErr error
	var collected []fileResult
	for res := range results {
		if res.err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("scanning %s: %w", res.path, res.err)
			}
			continue
		}
		collected = append(collected, res)
	}
	if firstErr != nil {
		return report, firstErr
	}

	// Sort per-file results by path before applying MaxMatches cap so truncation is 100% deterministic.
	sort.Slice(collected, func(i, j int) bool {
		return collected[i].path < collected[j].path
	})

	maxCap := effectiveMaxMatches(opts)
	colSet := make(map[string]bool)
	for _, res := range collected {
		report.FilesScanned++
		report.RowsScanned += res.rows
		report.TotalMatches += res.totalMatches
		report.FailingMatches += res.failingMatches
		if res.truncated {
			report.Truncated = true
		}
		for _, c := range res.cols {
			colSet[c] = true
		}
		if maxCap < 0 {
			report.Matches = append(report.Matches, res.matches...)
		} else {
			rem := maxCap - len(report.Matches)
			if rem > 0 {
				if len(res.matches) <= rem {
					report.Matches = append(report.Matches, res.matches...)
				} else {
					report.Matches = append(report.Matches, res.matches[:rem]...)
					report.Truncated = true
				}
			} else if len(res.matches) > 0 {
				report.Truncated = true
			}
		}
	}

	report.ObservedColumns = mapKeysSorted(colSet)
	finalizeReport(&report, start)
	return report, nil
}

// ScanReader scans an io.Reader (such as stdin) in bounded memory.
func ScanReader(r io.Reader, label string, eng *detector.Engine, opts Options) (Report, error) {
	start := time.Now()
	res := scanStream(r, label, label, eng, opts)
	rep := Report{
		FilesScanned:    1,
		RowsScanned:     res.rows,
		TotalMatches:    res.totalMatches,
		FailingMatches:  res.failingMatches,
		Truncated:       res.truncated,
		WorkersUsed:     1,
		ObservedColumns: res.cols,
		Matches:         res.matches,
	}
	finalizeReport(&rep, start)
	return rep, res.err
}

type streamScanResult struct {
	rows           int
	cols           []string
	matches        []Match
	totalMatches   int
	failingMatches int
	truncated      bool
	err            error
}

func scanSingleFile(path string, eng *detector.Engine, opts Options) streamScanResult {
	if !strings.HasSuffix(strings.ToLower(path), ".gz") && reader.DetectFormat(opts.Format, path) == "parquet" {
		var (
			ps  reader.Stream
			cl  io.Closer
			err error
		)
		if opts.SampleLimit > 0 && strings.EqualFold(opts.SampleMode, "spread") {
			sps, sErr := reader.OpenParquetSpreadFile(path, opts.SampleLimit)
			ps, cl, err = sps, sps, sErr
		} else {
			hps, hErr := reader.OpenParquetFile(path)
			ps, cl, err = hps, hps, hErr
		}
		if err != nil {
			return streamScanResult{err: err}
		}
		defer cl.Close()
		return scanRecordStream(ps, path, eng, opts)
	}

	f, err := os.Open(path)
	if err != nil {
		return streamScanResult{err: err}
	}
	defer f.Close()

	var r io.Reader = f
	logicalName := path
	if strings.HasSuffix(strings.ToLower(path), ".gz") {
		gz, gzErr := gzip.NewReader(f)
		if gzErr != nil {
			return streamScanResult{err: fmt.Errorf("opening gzip stream: %w", gzErr)}
		}
		defer gz.Close()
		r = gz
		logicalName = path[:len(path)-3]
		if reader.DetectFormat(opts.Format, logicalName) == "parquet" {
			data, readErr := io.ReadAll(r)
			if readErr != nil {
				return streamScanResult{err: fmt.Errorf("reading gzipped parquet: %w", readErr)}
			}
			var (
				ps   reader.Stream
				cl   io.Closer
				pErr error
			)
			if opts.SampleLimit > 0 && strings.EqualFold(opts.SampleMode, "spread") {
				sps, err := reader.OpenParquetSpreadReaderAt(bytes.NewReader(data), int64(len(data)), opts.SampleLimit)
				ps, cl, pErr = sps, sps, err
			} else {
				hps, err := reader.OpenParquetReaderAt(bytes.NewReader(data), int64(len(data)))
				ps, cl, pErr = hps, hps, err
			}
			if pErr != nil {
				return streamScanResult{err: pErr}
			}
			defer cl.Close()
			return scanRecordStream(ps, path, eng, opts)
		}
	}

	return scanStream(r, path, logicalName, eng, opts)
}

func scanStream(r io.Reader, reportLabel string, formatHint string, eng *detector.Engine, opts Options) streamScanResult {
	stream, err := reader.OpenStream(r, opts.Format, formatHint)
	if err != nil {
		return streamScanResult{err: err}
	}
	if cl, ok := stream.(io.Closer); ok {
		defer cl.Close()
	}
	return scanRecordStream(stream, reportLabel, eng, opts)
}

func scanRecordStream(stream reader.Stream, label string, eng *detector.Engine, opts Options) streamScanResult {
	type spreadAware interface {
		IsSpreadSampled() bool
	}
	alreadySpread := false
	if sa, ok := stream.(spreadAware); ok && sa.IsSpreadSampled() {
		alreadySpread = true
	}

	// Deterministic Algorithm R Reservoir Sampling for non-Parquet streams when --sample-mode spread is set.
	if opts.SampleLimit > 0 && strings.EqualFold(opts.SampleMode, "spread") && !alreadySpread {
		return scanRecordStreamReservoir(stream, label, eng, opts)
	}

	maxCap := effectiveMaxMatches(opts)
	var out streamScanResult
	colSet := make(map[string]bool)
	for {
		if opts.SampleLimit > 0 && out.rows >= opts.SampleLimit {
			out.cols = mapKeysSorted(colSet)
			return out
		}
		rec, err := stream.Next()
		if err == io.EOF {
			out.cols = mapKeysSorted(colSet)
			return out
		}
		if err != nil {
			out.cols = mapKeysSorted(colSet)
			out.err = err
			return out
		}
		out.rows++
		// Capture column headers from early rows (handles nested JSON keys without scanning 1M map inserts).
		if out.rows <= 50 {
			for _, f := range rec.Fields {
				if f.Column != "" && f.Column != "line" && f.Column != "$raw" &&
					!strings.HasSuffix(f.Column, ".$key") && f.Column != "$key" && !strings.Contains(f.Column, "<key>") {
					colSet[f.Column] = true
				}
			}
		}
		rowMatches := scanRecord(rec, label, eng, opts)
		for _, m := range rowMatches {
			out.totalMatches++
			if m.Failing {
				out.failingMatches++
			}
			if maxCap < 0 || len(out.matches) < maxCap {
				out.matches = append(out.matches, m)
			} else {
				out.truncated = true
			}
		}
	}
}

// scanRecordStreamReservoir draws an unbiased, deterministic uniform sample of opts.SampleLimit
// records across the entire stream using Algorithm R in O(SampleLimit) memory.
func scanRecordStreamReservoir(stream reader.Stream, label string, eng *detector.Engine, opts Options) streamScanResult {
	k := opts.SampleLimit
	initCap := k
	if initCap > 4096 {
		initCap = 4096
	}
	reservoir := make([]reader.Record, 0, initCap)
	rng := rand.New(rand.NewPCG(42, 0x706969736d))
	seen := 0
	var out streamScanResult
	for {
		rec, err := stream.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			out.err = err
			return out
		}
		seen++
		if len(reservoir) < k {
			reservoir = append(reservoir, rec)
		} else {
			j := rng.IntN(seen)
			if j < k {
				reservoir[j] = rec
			}
		}
	}

	sort.Slice(reservoir, func(i, j int) bool {
		return reservoir[i].RowNum < reservoir[j].RowNum
	})

	maxCap := effectiveMaxMatches(opts)
	colSet := make(map[string]bool)
	for idx, rec := range reservoir {
		out.rows++
		if idx < 50 {
			for _, f := range rec.Fields {
				if f.Column != "" && f.Column != "line" && f.Column != "$raw" &&
					!strings.HasSuffix(f.Column, ".$key") && f.Column != "$key" && !strings.Contains(f.Column, "<key>") {
					colSet[f.Column] = true
				}
			}
		}
		rowMatches := scanRecord(rec, label, eng, opts)
		for _, m := range rowMatches {
			out.totalMatches++
			if m.Failing {
				out.failingMatches++
			}
			if maxCap < 0 || len(out.matches) < maxCap {
				out.matches = append(out.matches, m)
			} else {
				out.truncated = true
			}
		}
	}
	out.cols = mapKeysSorted(colSet)
	return out
}

func scanRecord(rec reader.Record, label string, eng *detector.Engine, opts Options) []Match {
	var out []Match
	for _, field := range rec.Fields {
		if opts.Policy != nil && opts.Policy.ShouldIgnoreColumn(field.Column) {
			continue
		}
		findings := eng.Scan(field.Value)
		for _, f := range findings {
			if opts.Policy != nil && opts.Policy.ShouldIgnoreValue(f.Value) {
				continue
			}
			preview := SafePreview(f.Value)
			if opts.ShowValues {
				preview = f.Value
			}
			failing := true
			if opts.Policy != nil {
				failing = opts.Policy.ShouldFailOnCategory(f.Category)
			}
			out = append(out, Match{
				File:       label,
				Row:        rec.RowNum,
				Column:     field.Column,
				RuleID:     f.RuleID,
				RuleName:   f.RuleName,
				Category:   f.Category,
				Confidence: f.Confidence,
				Preview:    preview,
				Failing:    failing,
			})
		}
	}
	return out
}

func mergeReport(dst *Report, src Report, maxCap int) {
	dst.FilesScanned += src.FilesScanned
	dst.RowsScanned += src.RowsScanned
	dst.TotalMatches += src.TotalMatches
	dst.FailingMatches += src.FailingMatches
	if src.Truncated {
		dst.Truncated = true
	}
	if src.WorkersUsed > dst.WorkersUsed {
		dst.WorkersUsed = src.WorkersUsed
	}
	if maxCap < 0 {
		dst.Matches = append(dst.Matches, src.Matches...)
	} else {
		rem := maxCap - len(dst.Matches)
		if rem > 0 {
			if len(src.Matches) <= rem {
				dst.Matches = append(dst.Matches, src.Matches...)
			} else {
				dst.Matches = append(dst.Matches, src.Matches[:rem]...)
				dst.Truncated = true
			}
		} else if len(src.Matches) > 0 {
			dst.Truncated = true
		}
	}
	if len(src.ObservedColumns) > 0 {
		colSet := make(map[string]bool, len(dst.ObservedColumns)+len(src.ObservedColumns))
		for _, c := range dst.ObservedColumns {
			colSet[c] = true
		}
		for _, c := range src.ObservedColumns {
			colSet[c] = true
		}
		dst.ObservedColumns = mapKeysSorted(colSet)
	}
}

func mapKeysSorted(m map[string]bool) []string {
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

func finalizeReport(rep *Report, start time.Time) {
	if rep.Matches == nil {
		rep.Matches = []Match{}
	}
	sort.Slice(rep.Matches, func(i, j int) bool {
		a, b := rep.Matches[i], rep.Matches[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Row != b.Row {
			return a.Row < b.Row
		}
		if a.Column != b.Column {
			return a.Column < b.Column
		}
		return a.RuleID < b.RuleID
	})
	if !rep.Truncated && rep.TotalMatches < len(rep.Matches) {
		rep.TotalMatches = len(rep.Matches)
		failing := 0
		for _, m := range rep.Matches {
			if m.Failing {
				failing++
			}
		}
		rep.FailingMatches = failing
	}
	rep.DurationMs = time.Since(start).Milliseconds()
}
