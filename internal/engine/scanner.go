package engine

import (
	"compress/gzip"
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

	"github.com/Ahmed-Gomaa1/piism/internal/detector"
	"github.com/Ahmed-Gomaa1/piism/internal/reader"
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
}

// Report is the aggregated audit result returned by a concurrent scan.
type Report struct {
	FilesScanned int     `json:"files_scanned"`
	RowsScanned  int     `json:"rows_scanned"`
	TotalMatches int     `json:"total_matches"`
	WorkersUsed  int     `json:"workers_used"`
	DurationMs   int64   `json:"duration_ms"`
	Matches      []Match `json:"matches"`
}

// Options configures the concurrent scanning engine.
type Options struct {
	Format     string
	ShowValues bool
	Workers    int // <= 0 defaults to runtime.NumCPU()
}

type fileResult struct {
	path    string
	rows    int
	matches []Match
	err     error
}

// SafePreview masks the middle of a sensitive value so raw secrets never leak into CI logs.
func SafePreview(val string) string {
	n := len(val)
	if n <= 6 {
		return strings.Repeat("*", n)
	}
	return val[:3] + "****" + val[n-3:]
}

// CollectFiles expands file and directory paths into a deterministic sorted list of scannable files.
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
			// Skip compiled binaries or hidden metadata files when walking directories.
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

// ScanFiles scans multiple files concurrently using a bounded Go worker pool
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
				rows, matches, err := scanSingleFile(path, eng, opts)
				results <- fileResult{
					path:    path,
					rows:    rows,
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

	// Close results channel once all worker goroutines finish.
	go func() {
		wg.Wait()
		close(results)
	}()

	var firstErr error
	for res := range results {
		if res.err != nil && firstErr == nil {
			firstErr = fmt.Errorf("scanning %s: %w", res.path, res.err)
			continue
		}
		report.FilesScanned++
		report.RowsScanned += res.rows
		report.Matches = append(report.Matches, res.matches...)
	}

	if firstErr != nil {
		return report, firstErr
	}

	// Deterministic ordering regardless of which goroutine finished first.
	sort.Slice(report.Matches, func(i, j int) bool {
		a, b := report.Matches[i], report.Matches[j]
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

	report.TotalMatches = len(report.Matches)
	report.DurationMs = time.Since(start).Milliseconds()
	return report, nil
}

// ScanReader scans an io.Reader (such as stdin) in O(1) memory.
func ScanReader(r io.Reader, label string, eng *detector.Engine, opts Options) (Report, error) {
	start := time.Now()
	rows, matches, err := scanStream(r, label, eng, opts)
	report := Report{
		FilesScanned: 1,
		RowsScanned:  rows,
		TotalMatches: len(matches),
		WorkersUsed:  1,
		DurationMs:   time.Since(start).Milliseconds(),
		Matches:      matches,
	}
	if report.Matches == nil {
		report.Matches = []Match{}
	}
	return report, err
}

func scanSingleFile(path string, eng *detector.Engine, opts Options) (int, []Match, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, nil, err
	}
	defer f.Close()

	var r io.Reader = f
	logicalName := path
	// Transparently stream .gz compressed data files (e.g. export.csv.gz, events.jsonl.gz) in O(1) RAM!
	if strings.HasSuffix(strings.ToLower(path), ".gz") {
		gz, gzErr := gzip.NewReader(f)
		if gzErr != nil {
			return 0, nil, fmt.Errorf("opening gzip stream: %w", gzErr)
		}
		defer gz.Close()
		r = gz
		logicalName = path[:len(path)-3]
	}

	return scanStream(r, logicalName, eng, opts)
}

func scanStream(r io.Reader, label string, eng *detector.Engine, opts Options) (int, []Match, error) {
	stream, err := reader.OpenStream(r, opts.Format, label)
	if err != nil {
		return 0, nil, err
	}

	rows := 0
	var matches []Match
	for {
		rec, err := stream.Next()
		if err == io.EOF {
			return rows, matches, nil
		}
		if err != nil {
			return rows, matches, err
		}
		rows++
		for _, field := range rec.Fields {
			findings := eng.Scan(field.Value)
			for _, f := range findings {
				preview := SafePreview(f.Value)
				if opts.ShowValues {
					preview = f.Value
				}
				matches = append(matches, Match{
					File:       label,
					Row:        rec.RowNum,
					Column:     field.Column,
					RuleID:     f.RuleID,
					RuleName:   f.RuleName,
					Category:   f.Category,
					Confidence: f.Confidence,
					Preview:    preview,
				})
			}
		}
	}
}
