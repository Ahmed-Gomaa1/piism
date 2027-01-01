package source

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/Ahmed-Gomaa1/piism/internal/reader"
	"github.com/lib/pq"
)

// IsDatabaseURI returns true if target is a PostgreSQL connection URI.
func IsDatabaseURI(target string) bool {
	low := strings.ToLower(strings.TrimSpace(target))
	return strings.HasPrefix(low, "postgres://") || strings.HasPrefix(low, "postgresql://")
}

// TableSample holds sampled rows from one database table ready for PII scanning.
type TableSample struct {
	TableLabel string
	Records    []reader.Record
}

// SamplePostgres connects read-only to PostgreSQL and samples up to sampleRows per table.
// If tables is empty, discovers user tables in non-system schemas via information_schema.tables.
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

// StreamPostgres connects to PostgreSQL and streams up to sampleRows per table inside an
// explicit READ ONLY transaction (works through PgBouncer and cannot be bypassed via URI params),
// skipping binary BYTEA columns and invoking onRow per row in bounded memory.
func StreamPostgres(ctx context.Context, rawURI string, tables []string, sampleRows int, onRow func(tableLabel string, rec reader.Record) error) error {
	return StreamPostgresWithMode(ctx, rawURI, tables, sampleRows, "head", onRow)
}

// StreamPostgresWithMode behaves like StreamPostgres, and when sampleMode == "spread" attempts
// PostgreSQL TABLESAMPLE SYSTEM sampling across physical pages before falling back to LIMIT.
func StreamPostgresWithMode(ctx context.Context, rawURI string, tables []string, sampleRows int, sampleMode string, onRow func(tableLabel string, rec reader.Record) error) error {
	if sampleRows <= 0 {
		sampleRows = 1000
	}

	safeURI, err := enforceReadOnlyPostgresURI(rawURI)
	if err != nil {
		return err
	}

	db, err := sql.Open("postgres", safeURI)
	if err != nil {
		return fmt.Errorf("opening postgres connection (%s): %w", SanitizeURI(rawURI), err)
	}
	defer db.Close()

	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		return fmt.Errorf("connecting to postgres (%s): %w", SanitizeURI(rawURI), err)
	}

	targetTables := tables
	if len(targetTables) == 0 {
		discovered, err := discoverPostgresTables(ctx, db)
		if err != nil {
			return err
		}
		targetTables = discovered
	}

	for _, tbl := range targetTables {
		label := "postgres:" + tbl
		if err := streamTableSample(ctx, db, tbl, sampleRows, sampleMode, func(rec reader.Record) error {
			return onRow(label, rec)
		}); err != nil {
			return fmt.Errorf("sampling table %s: %w", tbl, err)
		}
	}
	return nil
}

// enforceReadOnlyPostgresURI removes any caller attempt to pass default_transaction_read_only=off.
// Read-only enforcement is executed server-side via BeginTx(&sql.TxOptions{ReadOnly: true})
// so it cannot be bypassed and remains compatible with PgBouncer transaction pooling.
func enforceReadOnlyPostgresURI(rawURI string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURI))
	if err != nil {
		// Never wrap raw *url.Error which embeds plaintext passwords (e.g. unescaped '%' in password).
		return "", fmt.Errorf("invalid postgres URI %q", SanitizeURI(rawURI))
	}
	q := u.Query()
	if strings.EqualFold(q.Get("default_transaction_read_only"), "off") ||
		strings.EqualFold(q.Get("default_transaction_read_only"), "false") ||
		q.Get("default_transaction_read_only") == "0" {
		q.Del("default_transaction_read_only")
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func discoverPostgresTables(ctx context.Context, db *sql.DB) ([]string, error) {
	const sqlDiscover = `
SELECT table_schema, table_name
FROM information_schema.tables
WHERE table_type = 'BASE TABLE'
  AND table_schema NOT IN ('pg_catalog', 'information_schema')
ORDER BY table_schema, table_name`

	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("starting read-only discovery tx: %w", err)
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, sqlDiscover)
	if err != nil {
		return nil, fmt.Errorf("discovering postgres tables: %w", err)
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var schema, name string
		if err := rows.Scan(&schema, &name); err != nil {
			return nil, err
		}
		out = append(out, schema+"."+name)
	}
	return out, rows.Err()
}

// QuotePGIdentifier safely quotes a schema.table identifier to prevent SQL injection.
func QuotePGIdentifier(raw string) string {
	parts := strings.Split(strings.TrimSpace(raw), ".")
	quoted := make([]string, 0, len(parts))
	for _, p := range parts {
		clean := strings.ReplaceAll(strings.Trim(p, `"`), `"`, `""`)
		if clean != "" {
			quoted = append(quoted, `"`+clean+`"`)
		}
	}
	return strings.Join(quoted, ".")
}

func isTablesampleUnsupported(err error) bool {
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		// 0A000 = feature_not_supported (e.g., TABLESAMPLE on a view or foreign table)
		return string(pqErr.Code) == "0A000"
	}
	return false
}

func streamTableSample(ctx context.Context, db *sql.DB, tableName string, limit int, sampleMode string, onRow func(reader.Record) error) error {
	quoted := QuotePGIdentifier(tableName)
	if quoted == "" {
		return fmt.Errorf("empty table name")
	}

	if strings.EqualFold(strings.TrimSpace(sampleMode), "spread") {
		n, err := runReadOnlyTableQuery(ctx, db, fmt.Sprintf("SELECT * FROM %s TABLESAMPLE SYSTEM (10) REPEATABLE (42) LIMIT %d", quoted, limit), onRow)
		if err == nil && n > 0 {
			return nil
		}
		// Never swallow mid-stream errors, context cancellations, or real permission/table errors.
		if err != nil && (n > 0 || ctx.Err() != nil || !isTablesampleUnsupported(err)) {
			return err
		}
		// Small tables (0 sampled pages) or views (0A000): fall back cleanly to LIMIT.
	}

	_, err := runReadOnlyTableQuery(ctx, db, fmt.Sprintf("SELECT * FROM %s LIMIT %d", quoted, limit), onRow)
	return err
}

func runReadOnlyTableQuery(ctx context.Context, db *sql.DB, query string, onRow func(reader.Record) error) (int, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return 0, fmt.Errorf("starting read-only tx: %w", err)
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	cols, err := rows.Columns()
	if err != nil {
		return 0, err
	}

	skipBinary := make([]bool, len(cols))
	if colTypes, ctErr := rows.ColumnTypes(); ctErr == nil && len(colTypes) == len(cols) {
		for i, ct := range colTypes {
			if strings.EqualFold(ct.DatabaseTypeName(), "BYTEA") {
				skipBinary[i] = true
			}
		}
	}

	rowNum := 0
	for rows.Next() {
		rowNum++
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return rowNum, err
		}

		fields := make([]reader.Field, 0, len(cols))
		for i, rawVal := range vals {
			if rawVal == nil || skipBinary[i] {
				continue
			}
			var strVal string
			switch v := rawVal.(type) {
			case []byte:
				strVal = string(v)
			default:
				strVal = fmt.Sprintf("%v", v)
			}
			fields = append(fields, reader.Field{Column: cols[i], Value: strVal})
		}
		if err := onRow(reader.Record{RowNum: rowNum, Fields: fields}); err != nil {
			return rowNum, err
		}
	}
	return rowNum, rows.Err()
}
