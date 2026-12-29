package engine

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"io/fs"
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

// Report is the aggregated audit result returned by a concurrent scan.
type Report struct {
	FilesScanned    int      `json:"files_scanned"`
	RowsScanned     int      `json:"rows_scanned"`
	TotalMatches    int      `json:"total_matches"`
	FailingMatches  int      `json:"failing_matches"`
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
	SampleLimit int            // <= 0 scans all rows; > 0 stops after N rows per file/table
	Tables      []string       // Optional table filter for PostgreSQL URIs
	Policy      *config.Config // Optional piism.yaml governance policy
}

type fileResult struct {
	path    string
	rows    int
	cols    []string
	matches []Match
	err     error
}

// SafePreview masks the middle of a sensitive value so raw secrets never leak into CI logs.
// Uses runes so multi-byte UTF-8 values (e.g., Eastern Arabic numerals ٠-٩) are never sliced mid-character.
func SafePreview(val string) string {
	runes := []rune(val)
	n := len(runes)
	if n <= 6 {
		return strings.Repeat("*", n)
	}
	return string(runes[:3]) + "****" + string(runes[n-3:])
}

// CollectFiles expands local file and directory paths into a deterministic sorted list of scannable files.
func CollectFiles(targets []string) ([]string, error) {
	var files []string
	for _, target := range targets {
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
			if ext == ".exe" || ext == ".bin" || ext == ".png" || ext == ".jpg" || ext == ".pdf" || ext == ".zip" {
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

	if len(localTargets) > 0 {
		files, err := CollectFiles(localTargets)
		if err != nil {
			return combined, err
		}
		rep, err := ScanFiles(files, eng, opts)
		if err != nil {
			return combined, err
		}
		mergeReport(&combined, rep)
	}

	for _, uri := range remoteURIs {
		rep, err := ScanRemoteURI(ctx, uri, eng, opts)
		if err != nil {
			return combined, err
		}
		mergeReport(&combined, rep)
	}

	for _, dbURI := range dbURIs {
		rep, err := ScanDatabaseURI(ctx, dbURI, eng, opts)
		if err != nil {
			return combined, err
		}
		mergeReport(&combined, rep)
	}

	finalizeReport(&combined, start)
	return combined, nil
}

// ScanRemoteURI streams a cloud object (s3://, gs://, az://, http(s)://) and scans it directly.
// Uncompressed Parquet objects are read via HTTP Range requests (footer + needed row groups)
// instead of downloading the entire object into memory.
func ScanRemoteURI(ctx context.Context, uri string, eng *detector.Engine, opts Options) (Report, error) {
	start := time.Now()
	hintPath := source.RemoteLogicalPath(uri)

	if !strings.HasSuffix(strings.ToLower(hintPath), ".gz") && reader.DetectFormat(opts.Format, hintPath) == "parquet" {
		ra, size, _, err := source.OpenRemoteReaderAt(ctx, uri)
		if err != nil {
			return Report{Matches: []Match{}}, err
		}
		ps, pErr := reader.OpenParquetReaderAt(ra, size)
		if pErr != nil {
			return Report{Matches: []Match{}}, pErr
		}
		defer ps.Close()
		rows, cols, matches, scanErr := scanRecordStream(ps, uri, eng, opts)
		if scanErr != nil {
			return Report{Matches: []Match{}}, scanErr
		}
		rep := Report{
			FilesScanned:    1,
			RowsScanned:     rows,
			WorkersUsed:     1,
			ObservedColumns: cols,
			Matches:         matches,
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
			return Report{Matches: []Match{}}, fmt.Errorf("opening remote gzip %s: %w", uri, gzErr)
		}
		defer gz.Close()
		r = gz
		logicalName = logicalName[:len(logicalName)-3]
	}

	var rows int
	var cols []string
	var matches []Match
	if reader.DetectFormat(opts.Format, logicalName) == "parquet" {
		data, readErr := io.ReadAll(r)
		if readErr != nil {
			return Report{Matches: []Match{}}, fmt.Errorf("downloading remote gzipped parquet %s: %w", uri, readErr)
		}
		ps, pErr := reader.OpenParquetReaderAt(bytes.NewReader(data), int64(len(data)))
		if pErr != nil {
			return Report{Matches: []Match{}}, pErr
		}
		defer ps.Close()
		rows, cols, matches, err = scanRecordStream(ps, uri, eng, opts)
	} else {
		rows, cols, matches, err = scanStream(r, uri, logicalName, eng, opts)
	}
	if err != nil {
		return Report{Matches: []Match{}}, err
	}

	rep := Report{
		FilesScanned:    1,
		RowsScanned:     rows,
		WorkersUsed:     1,
		ObservedColumns: cols,
		Matches:         matches,
	}
	finalizeReport(&rep, start)
	return rep, nil
}

// ScanPostgresURI is an alias for ScanDatabaseURI kept for backwards compatibility.
func ScanPostgresURI(ctx context.Context, dbURI string, eng *detector.Engine, opts Options) (Report, error) {
	return ScanDatabaseURI(ctx, dbURI, eng, opts)
}

// ScanDatabaseURI samples rows read-only from PostgreSQL, SQL Server, or Oracle tables
// and scans them against all configured rules.
func ScanDatabaseURI(ctx context.Context, dbURI string, eng *detector.Engine, opts Options) (Report, error) {
	start := time.Now()
	samples, err := source.SampleDatabase(ctx, dbURI, opts.Tables, opts.SampleLimit)
	if err != nil {
		return Report{Matches: []Match{}}, err
	}

	rep := Report{
		WorkersUsed: 1,
		Matches:     []Match{},
	}
	colSet := make(map[string]bool)
	for _, tbl := range samples {
		rep.FilesScanned++
		for _, rec := range tbl.Records {
			rep.RowsScanned++
			for _, f := range rec.Fields {
				if f.Column != "" {
					colSet[f.Column] = true
				}
			}
			rep.Matches = append(rep.Matches, scanRecord(rec, tbl.TableLabel, eng, opts)...)
		}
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
				rows, cols, matches, err := scanSingleFile(path, eng, opts)
				results <- fileResult{
					path:    path,
					rows:    rows,
					cols:    cols,
					matches: matches,
					err:     err,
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
	colSet := make(map[string]bool)
	for res := range results {
		if res.err != nil && firstErr == nil {
			firstErr = fmt.Errorf("scanning %s: %w", res.path, res.err)
			continue
		}
		report.FilesScanned++
		report.RowsScanned += res.rows
		for _, c := range res.cols {
			colSet[c] = true
		}
		report.Matches = append(report.Matches, res.matches...)
	}

	if firstErr != nil {
		return report, firstErr
	}

	report.ObservedColumns = mapKeysSorted(colSet)
	finalizeReport(&report, start)
	return report, nil
}

// ScanReader scans an io.Reader (such as stdin) in bounded memory.
func ScanReader(r io.Reader, label string, eng *detector.Engine, opts Options) (Report, error) {
	start := time.Now()
	rows, cols, matches, err := scanStream(r, label, label, eng, opts)
	rep := Report{
		FilesScanned:    1,
		RowsScanned:     rows,
		WorkersUsed:     1,
		ObservedColumns: cols,
		Matches:         matches,
	}
	finalizeReport(&rep, start)
	return rep, err
}

func scanSingleFile(path string, eng *detector.Engine, opts Options) (int, []string, []Match, error) {
	if reader.DetectFormat(opts.Format, path) == "parquet" {
		ps, err := reader.OpenParquetFile(path)
		if err != nil {
			return 0, nil, nil, err
		}
		defer ps.Close()
		return scanRecordStream(ps, path, eng, opts)
	}

	f, err := os.Open(path)
	if err != nil {
		return 0, nil, nil, err
	}
	defer f.Close()

	var r io.Reader = f
	logicalName := path
	if strings.HasSuffix(strings.ToLower(path), ".gz") {
		gz, gzErr := gzip.NewReader(f)
		if gzErr != nil {
			return 0, nil, nil, fmt.Errorf("opening gzip stream: %w", gzErr)
		}
		defer gz.Close()
		r = gz
		logicalName = path[:len(path)-3]
	}

	return scanStream(r, path, logicalName, eng, opts)
}

func scanStream(r io.Reader, reportLabel string, formatHint string, eng *detector.Engine, opts Options) (int, []string, []Match, error) {
	stream, err := reader.OpenStream(r, opts.Format, formatHint)
	if err != nil {
		return 0, nil, nil, err
	}
	return scanRecordStream(stream, reportLabel, eng, opts)
}

func scanRecordStream(stream reader.Stream, label string, eng *detector.Engine, opts Options) (int, []string, []Match, error) {
	rows := 0
	var matches []Match
	colSet := make(map[string]bool)
	for {
		if opts.SampleLimit > 0 && rows >= opts.SampleLimit {
			return rows, mapKeysSorted(colSet), matches, nil
		}
		rec, err := stream.Next()
		if err == io.EOF {
			return rows, mapKeysSorted(colSet), matches, nil
		}
		if err != nil {
			return rows, mapKeysSorted(colSet), matches, err
		}
		rows++
		// Capture column headers from the first record (and any new nested JSON keys in early rows).
		if rows <= 50 {
			for _, f := range rec.Fields {
				if f.Column != "" && f.Column != "line" && f.Column != "$raw" {
					colSet[f.Column] = true
				}
			}
		}
		matches = append(matches, scanRecord(rec, label, eng, opts)...)
	}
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

func mergeReport(dst *Report, src Report) {
	dst.FilesScanned += src.FilesScanned
	dst.RowsScanned += src.RowsScanned
	if src.WorkersUsed > dst.WorkersUsed {
		dst.WorkersUsed = src.WorkersUsed
	}
	dst.Matches = append(dst.Matches, src.Matches...)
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
	rep.TotalMatches = len(rep.Matches)
	failing := 0
	for _, m := range rep.Matches {
		if m.Failing {
			failing++
		}
	}
	rep.FailingMatches = failing
	rep.DurationMs = time.Since(start).Milliseconds()
}
