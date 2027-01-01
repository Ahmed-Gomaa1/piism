package source

import (
	"context"

	"github.com/Ahmed-Gomaa1/piism/internal/reader"
)

// TableSample holds sampled rows from one database table ready for PII scanning.
type TableSample struct {
	TableLabel string
	Records    []reader.Record
}

// SamplePostgres connects read-only to PostgreSQL and samples up to sampleRows per table.
// If sampleRows <= 0, scans all rows. If tables is empty, discovers user tables automatically.
func SamplePostgres(ctx context.Context, rawURI string, tables []string, sampleRows int) ([]TableSample, error) {
	var samples []TableSample
	byLabel := make(map[string]int)
	err := StreamPostgres(ctx, rawURI, tables, sampleRows, func(tableLabel string, rec reader.Record) error {
		idx, ok := byLabel[tableLabel]
		if !ok {
			idx = len(samples)
			byLabel[tableLabel] = idx
			samples = append(samples, TableSample{TableLabel: tableLabel})
		}
		samples[idx].Records = append(samples[idx].Records, rec)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return samples, nil
}

// StreamPostgres connects read-only to PostgreSQL and streams rows in bounded memory.
// When sampleRows <= 0, performs a full table scan.
func StreamPostgres(ctx context.Context, rawURI string, tables []string, sampleRows int, onRow func(tableLabel string, rec reader.Record) error) error {
	return StreamPostgresWithMode(ctx, rawURI, tables, sampleRows, "head", onRow)
}

// StreamPostgresWithMode behaves like StreamPostgres and supports sampleMode "head" or "spread".
func StreamPostgresWithMode(ctx context.Context, rawURI string, tables []string, sampleRows int, sampleMode string, onRow func(tableLabel string, rec reader.Record) error) error {
	return StreamDatabase(ctx, rawURI, tables, sampleRows, sampleMode, onRow)
}

// enforceReadOnlyPostgresURI strips caller attempts to pass default_transaction_read_only=off.
func enforceReadOnlyPostgresURI(rawURI string) (string, error) {
	_, _, safeURI, err := PrepareReadOnlyDBURI(rawURI)
	return safeURI, err
}

// QuotePGIdentifier safely quotes a PostgreSQL schema.table identifier to prevent SQL injection.
func QuotePGIdentifier(raw string) string {
	return QuoteDBIdentifier(DialectPostgres, raw)
}
