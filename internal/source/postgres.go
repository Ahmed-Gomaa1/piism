package source

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/Ahmed-Gomaa1/piism/internal/reader"
	_ "github.com/lib/pq"
)

// IsPostgresURI returns true if target is a PostgreSQL connection URI.
func IsPostgresURI(target string) bool {
	low := strings.ToLower(strings.TrimSpace(target))
	return strings.HasPrefix(low, "postgres://") || strings.HasPrefix(low, "postgresql://")
}

// IsDatabaseURI returns true if target is a supported database URI
// (PostgreSQL, Microsoft SQL Server, or Oracle).
func IsDatabaseURI(target string) bool {
	low := strings.ToLower(strings.TrimSpace(target))
	return strings.HasPrefix(low, "postgres://") ||
		strings.HasPrefix(low, "postgresql://") ||
		strings.HasPrefix(low, "sqlserver://") ||
		strings.HasPrefix(low, "mssql://") ||
		strings.HasPrefix(low, "oracle://")
}

// TableSample holds sampled rows from one database table ready for PII scanning.
type TableSample struct {
	TableLabel string
	Records    []reader.Record
}

// SamplePostgres connects read-only to PostgreSQL and samples up to sampleRows per table.
// If tables is empty, discovers user tables in non-system schemas via information_schema.tables.
func SamplePostgres(ctx context.Context, rawURI string, tables []string, sampleRows int) ([]TableSample, error) {
	if sampleRows <= 0 {
		sampleRows = 1000
	}

	safeURI, err := enforceReadOnlyPostgresURI(rawURI)
	if err != nil {
		return nil, err
	}

	db, err := sql.Open("postgres", safeURI)
	if err != nil {
		return nil, fmt.Errorf("opening postgres connection: %w", err)
	}
	defer db.Close()

	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		return nil, fmt.Errorf("connecting to postgres: %w", err)
	}

	targetTables := tables
	if len(targetTables) == 0 {
		discovered, err := discoverPostgresTables(ctx, db)
		if err != nil {
			return nil, err
		}
		targetTables = discovered
	}

	var samples []TableSample
	for _, tbl := range targetTables {
		recs, err := queryTableSample(ctx, db, tbl, sampleRows)
		if err != nil {
			return nil, fmt.Errorf("sampling table %s: %w", tbl, err)
		}
		samples = append(samples, TableSample{
			TableLabel: "postgres:" + tbl,
			Records:    recs,
		})
	}
	return samples, nil
}

// enforceReadOnlyPostgresURI appends default_transaction_read_only=on so piism never mutates DB state.
func enforceReadOnlyPostgresURI(rawURI string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURI))
	if err != nil {
		return "", fmt.Errorf("invalid postgres URI: %w", err)
	}
	q := u.Query()
	if q.Get("default_transaction_read_only") == "" {
		q.Set("default_transaction_read_only", "on")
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

	rows, err := db.QueryContext(ctx, sqlDiscover)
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

func queryTableSample(ctx context.Context, db *sql.DB, tableName string, limit int) ([]reader.Record, error) {
	quoted := QuotePGIdentifier(tableName)
	if quoted == "" {
		return nil, fmt.Errorf("empty table name")
	}
	query := fmt.Sprintf("SELECT * FROM %s LIMIT %d", quoted, limit)
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}

	var records []reader.Record
	rowNum := 0
	for rows.Next() {
		rowNum++
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}

		fields := make([]reader.Field, 0, len(cols))
		for i, rawVal := range vals {
			if rawVal == nil {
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
		records = append(records, reader.Record{RowNum: rowNum, Fields: fields})
	}
	return records, rows.Err()
}
