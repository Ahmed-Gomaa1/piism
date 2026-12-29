package source

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/Ahmed-Gomaa1/piism/internal/reader"
	_ "github.com/microsoft/go-mssqldb"
	_ "github.com/sijms/go-ora/v2"
)

type dbDialect string

const (
	dialectMSSQL  dbDialect = "sqlserver"
	dialectOracle dbDialect = "oracle"
)

// SampleDatabase dispatches read-only table sampling across PostgreSQL, SQL Server, and Oracle URIs.
func SampleDatabase(ctx context.Context, rawURI string, tables []string, sampleRows int) ([]TableSample, error) {
	low := strings.ToLower(strings.TrimSpace(rawURI))
	switch {
	case strings.HasPrefix(low, "postgres://"), strings.HasPrefix(low, "postgresql://"):
		return SamplePostgres(ctx, rawURI, tables, sampleRows)
	case strings.HasPrefix(low, "sqlserver://"), strings.HasPrefix(low, "mssql://"):
		return SampleSQLServer(ctx, rawURI, tables, sampleRows)
	case strings.HasPrefix(low, "oracle://"):
		return SampleOracle(ctx, rawURI, tables, sampleRows)
	default:
		return nil, fmt.Errorf("unsupported database URI scheme: %q", rawURI)
	}
}

// SampleSQLServer connects read-only (ApplicationIntent=ReadOnly) to Microsoft SQL Server
// using the pure-Go go-mssqldb driver and samples up to sampleRows per table.
func SampleSQLServer(ctx context.Context, rawURI string, tables []string, sampleRows int) ([]TableSample, error) {
	if sampleRows <= 0 {
		sampleRows = 1000
	}
	safeURI, err := enforceReadOnlyMSSQLURI(rawURI)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlserver", safeURI)
	if err != nil {
		return nil, fmt.Errorf("opening sqlserver connection: %w", err)
	}
	defer db.Close()

	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		return nil, fmt.Errorf("connecting to sqlserver: %w", err)
	}
	return sampleSQLDB(ctx, db, dialectMSSQL, tables, sampleRows)
}

// SampleOracle connects to Oracle Database using the pure-Go go-ora/v2 driver (no Instant Client / CGO)
// and samples up to sampleRows per table using FETCH FIRST N ROWS ONLY.
func SampleOracle(ctx context.Context, rawURI string, tables []string, sampleRows int) ([]TableSample, error) {
	if sampleRows <= 0 {
		sampleRows = 1000
	}
	trimmed := strings.TrimSpace(rawURI)
	if _, err := url.Parse(trimmed); err != nil {
		return nil, fmt.Errorf("invalid oracle URI: %w", err)
	}
	db, err := sql.Open("oracle", trimmed)
	if err != nil {
		return nil, fmt.Errorf("opening oracle connection: %w", err)
	}
	defer db.Close()

	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		return nil, fmt.Errorf("connecting to oracle: %w", err)
	}
	return sampleSQLDB(ctx, db, dialectOracle, tables, sampleRows)
}

// enforceReadOnlyMSSQLURI normalizes mssql:// -> sqlserver:// and sets ApplicationIntent=ReadOnly.
func enforceReadOnlyMSSQLURI(rawURI string) (string, error) {
	trimmed := strings.TrimSpace(rawURI)
	if strings.HasPrefix(strings.ToLower(trimmed), "mssql://") {
		trimmed = "sqlserver://" + trimmed[len("mssql://"):]
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid sqlserver URI: %w", err)
	}
	q := u.Query()
	if q.Get("ApplicationIntent") == "" {
		q.Set("ApplicationIntent", "ReadOnly")
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// QuoteMSSQLIdentifier safely quotes SQL Server schema.table names as [schema].[table].
func QuoteMSSQLIdentifier(raw string) string {
	parts := strings.Split(strings.TrimSpace(raw), ".")
	quoted := make([]string, 0, len(parts))
	for _, p := range parts {
		clean := strings.TrimSpace(p)
		clean = strings.TrimPrefix(clean, "[")
		clean = strings.TrimSuffix(clean, "]")
		clean = strings.ReplaceAll(clean, "]", "]]")
		if clean != "" {
			quoted = append(quoted, "["+clean+"]")
		}
	}
	return strings.Join(quoted, ".")
}

// QuoteOracleIdentifier safely quotes Oracle schema.table identifiers as "SCHEMA"."TABLE".
func QuoteOracleIdentifier(raw string) string {
	parts := strings.Split(strings.TrimSpace(raw), ".")
	quoted := make([]string, 0, len(parts))
	for _, p := range parts {
		clean := strings.ReplaceAll(strings.Trim(strings.TrimSpace(p), `"`), `"`, `""`)
		if clean != "" {
			quoted = append(quoted, `"`+clean+`"`)
		}
	}
	return strings.Join(quoted, ".")
}

func sampleSQLDB(ctx context.Context, db *sql.DB, dialect dbDialect, tables []string, limit int) ([]TableSample, error) {
	targetTables := tables
	if len(targetTables) == 0 {
		discovered, err := discoverDialectTables(ctx, db, dialect)
		if err != nil {
			return nil, err
		}
		targetTables = discovered
	}

	var samples []TableSample
	for _, tbl := range targetTables {
		recs, err := queryDialectTableSample(ctx, db, dialect, tbl, limit)
		if err != nil {
			return nil, fmt.Errorf("sampling %s table %s: %w", dialect, tbl, err)
		}
		samples = append(samples, TableSample{
			TableLabel: string(dialect) + ":" + tbl,
			Records:    recs,
		})
	}
	return samples, nil
}

func discoverDialectTables(ctx context.Context, db *sql.DB, dialect dbDialect) ([]string, error) {
	switch dialect {
	case dialectMSSQL:
		const q = `
SELECT TABLE_SCHEMA, TABLE_NAME
FROM INFORMATION_SCHEMA.TABLES
WHERE TABLE_TYPE = 'BASE TABLE'
  AND TABLE_SCHEMA NOT IN ('sys', 'INFORMATION_SCHEMA')
ORDER BY TABLE_SCHEMA, TABLE_NAME`
		rows, err := db.QueryContext(ctx, q)
		if err != nil {
			return nil, fmt.Errorf("discovering sqlserver tables: %w", err)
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

	case dialectOracle:
		const q = `SELECT TABLE_NAME FROM USER_TABLES ORDER BY TABLE_NAME`
		rows, err := db.QueryContext(ctx, q)
		if err != nil {
			return nil, fmt.Errorf("discovering oracle tables: %w", err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				return nil, err
			}
			out = append(out, name)
		}
		return out, rows.Err()

	default:
		return nil, fmt.Errorf("unsupported dialect %q", dialect)
	}
}

func queryDialectTableSample(ctx context.Context, db *sql.DB, dialect dbDialect, tableName string, limit int) ([]reader.Record, error) {
	var query string
	switch dialect {
	case dialectMSSQL:
		quoted := QuoteMSSQLIdentifier(tableName)
		if quoted == "" {
			return nil, fmt.Errorf("empty table name")
		}
		query = fmt.Sprintf("SELECT TOP (%d) * FROM %s", limit, quoted)
	case dialectOracle:
		quoted := QuoteOracleIdentifier(tableName)
		if quoted == "" {
			return nil, fmt.Errorf("empty table name")
		}
		query = fmt.Sprintf("SELECT * FROM %s FETCH FIRST %d ROWS ONLY", quoted, limit)
	default:
		return nil, fmt.Errorf("unsupported dialect %q", dialect)
	}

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
