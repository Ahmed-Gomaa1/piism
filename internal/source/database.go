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
	_ "github.com/microsoft/go-mssqldb"
	_ "github.com/sijms/go-ora/v2"
)

// DBDialect identifies a supported read-only SQL database engine.
type DBDialect string

const (
	DialectPostgres  DBDialect = "postgres"
	DialectSQLServer DBDialect = "sqlserver"
	DialectOracle    DBDialect = "oracle"
)

// DetectDBDialect inspects a URI scheme and returns the matching database dialect, or "".
func DetectDBDialect(target string) DBDialect {
	low := strings.ToLower(strings.TrimSpace(target))
	switch {
	case strings.HasPrefix(low, "postgres://"), strings.HasPrefix(low, "postgresql://"):
		return DialectPostgres
	case strings.HasPrefix(low, "sqlserver://"), strings.HasPrefix(low, "mssql://"):
		return DialectSQLServer
	case strings.HasPrefix(low, "oracle://"):
		return DialectOracle
	default:
		return ""
	}
}

// IsDatabaseURI returns true if target is a PostgreSQL, SQL Server, or Oracle connection URI.
func IsDatabaseURI(target string) bool {
	return DetectDBDialect(target) != ""
}

// QuoteDBIdentifier safely quotes a schema.table (or bare table) identifier for the target SQL dialect.
func QuoteDBIdentifier(dialect DBDialect, raw string) string {
	parts := strings.Split(strings.TrimSpace(raw), ".")
	quoted := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		switch dialect {
		case DialectSQLServer:
			trimmed = strings.Trim(trimmed, "[]\"")
			clean := strings.ReplaceAll(trimmed, "]", "]]")
			if clean != "" {
				quoted = append(quoted, "["+clean+"]")
			}
		default: // PostgreSQL & Oracle use ANSI double quotes
			trimmed = strings.Trim(trimmed, `"`)
			clean := strings.ReplaceAll(trimmed, `"`, `""`)
			if clean != "" {
				quoted = append(quoted, `"`+clean+`"`)
			}
		}
	}
	return strings.Join(quoted, ".")
}

// PrepareReadOnlyDBURI validates a database URI and enforces dialect-specific read-only parameters
// without ever leaking plaintext passwords in error messages.
func PrepareReadOnlyDBURI(rawURI string) (DBDialect, string, string, error) {
	trimmed := strings.TrimSpace(rawURI)
	dialect := DetectDBDialect(trimmed)
	if dialect == "" {
		return "", "", "", fmt.Errorf("unsupported database URI %q (use postgres://, sqlserver://, or oracle://)", SanitizeURI(rawURI))
	}

	// Normalize mssql:// alias to sqlserver:// expected by go-mssqldb.
	norm := trimmed
	if strings.HasPrefix(strings.ToLower(norm), "mssql://") {
		norm = "sqlserver://" + norm[len("mssql://"):]
	}

	u, err := url.Parse(norm)
	if err != nil {
		// Never wrap raw *url.Error which can embed plaintext passwords containing '%'.
		return "", "", "", fmt.Errorf("invalid %s URI %q", dialect, SanitizeURI(rawURI))
	}

	q := u.Query()
	switch dialect {
	case DialectPostgres:
		for k := range q {
			if strings.EqualFold(k, "default_transaction_read_only") {
				q.Del(k)
			}
		}
		u.RawQuery = q.Encode()
		return dialect, "postgres", u.String(), nil

	case DialectSQLServer:
		// Strip any case-variant ApplicationIntent (e.g. applicationintent=ReadWrite) before enforcing ReadOnly.
		for k := range q {
			if strings.EqualFold(k, "applicationintent") {
				q.Del(k)
			}
		}
		q.Set("ApplicationIntent", "ReadOnly")
		u.RawQuery = q.Encode()
		return dialect, "sqlserver", u.String(), nil

	case DialectOracle:
		u.RawQuery = q.Encode()
		return dialect, "oracle", u.String(), nil
	}

	return "", "", "", fmt.Errorf("unsupported database dialect %q", dialect)
}

// BuildSelectQuery builds the primary (and optional fallback) read-only SELECT query for a table.
// When limit <= 0, builds a full table scan query with no row cap.
func BuildSelectQuery(dialect DBDialect, tableName string, limit int, sampleMode string) (primary string, fallback string, err error) {
	quoted := QuoteDBIdentifier(dialect, tableName)
	if quoted == "" {
		return "", "", fmt.Errorf("empty table name")
	}

	if limit <= 0 {
		// True full table scan (streamed row-by-row in bounded memory).
		return fmt.Sprintf("SELECT * FROM %s", quoted), "", nil
	}

	var headQuery string
	switch dialect {
	case DialectPostgres:
		headQuery = fmt.Sprintf("SELECT * FROM %s LIMIT %d", quoted, limit)
	case DialectSQLServer:
		headQuery = fmt.Sprintf("SELECT TOP (%d) * FROM %s", limit, quoted)
	case DialectOracle:
		headQuery = fmt.Sprintf("SELECT * FROM %s FETCH FIRST %d ROWS ONLY", quoted, limit)
	default:
		return "", "", fmt.Errorf("unsupported dialect %q", dialect)
	}

	if !strings.EqualFold(strings.TrimSpace(sampleMode), "spread") {
		return headQuery, "", nil
	}

	switch dialect {
	case DialectPostgres:
		return fmt.Sprintf("SELECT * FROM %s TABLESAMPLE SYSTEM (10) REPEATABLE (42) LIMIT %d", quoted, limit), headQuery, nil
	case DialectSQLServer:
		return fmt.Sprintf("SELECT TOP (%d) * FROM %s TABLESAMPLE (10 PERCENT) REPEATABLE (42)", limit, quoted), headQuery, nil
	case DialectOracle:
		return fmt.Sprintf("SELECT * FROM %s SAMPLE (10) SEED (42) FETCH FIRST %d ROWS ONLY", quoted, limit), headQuery, nil
	default:
		return headQuery, "", nil
	}
}

// StreamDatabase connects read-only to PostgreSQL, SQL Server, or Oracle and streams all rows
// (when sampleRows <= 0) or up to sampleRows per table (when sampleRows > 0) in bounded memory.
func StreamDatabase(
	ctx context.Context,
	rawURI string,
	tables []string,
	sampleRows int,
	sampleMode string,
	onRow func(tableLabel string, rec reader.Record) error,
) error {
	dialect, driverName, safeURI, err := PrepareReadOnlyDBURI(rawURI)
	if err != nil {
		return err
	}

	db, err := sql.Open(driverName, safeURI)
	if err != nil {
		return fmt.Errorf("opening %s connection (%s): %w", dialect, SanitizeURI(rawURI), err)
	}
	defer db.Close()

	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		return fmt.Errorf("connecting to %s (%s): %w", dialect, SanitizeURI(rawURI), err)
	}

	targetTables := tables
	if len(targetTables) == 0 {
		discovered, err := discoverDBTables(ctx, dialect, db)
		if err != nil {
			return err
		}
		targetTables = discovered
	}

	for _, tbl := range targetTables {
		label := string(dialect) + ":" + tbl
		if err := streamDBTable(ctx, dialect, db, tbl, sampleRows, sampleMode, nil, func(rec reader.Record) error {
			return onRow(label, rec)
		}); err != nil {
			return fmt.Errorf("scanning %s table %s: %w", dialect, tbl, err)
		}
	}
	return nil
}

// StreamDatabaseExport connects read-only to a single table in PostgreSQL, SQL Server, or Oracle
// for masked file export (Parquet/CSV/JSONL). If tableName is empty and the database has exactly
// one user table, that table is selected automatically; otherwise an actionable error is returned.
func StreamDatabaseExport(
	ctx context.Context,
	rawURI string,
	tableName string,
	sampleRows int,
	sampleMode string,
	onHeader func(cols []string) error,
	onRow func(rec reader.Record) error,
) (string, error) {
	dialect, driverName, safeURI, err := PrepareReadOnlyDBURI(rawURI)
	if err != nil {
		return "", err
	}

	db, err := sql.Open(driverName, safeURI)
	if err != nil {
		return "", fmt.Errorf("opening %s connection (%s): %w", dialect, SanitizeURI(rawURI), err)
	}
	defer db.Close()

	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		return "", fmt.Errorf("connecting to %s (%s): %w", dialect, SanitizeURI(rawURI), err)
	}

	chosen := strings.TrimSpace(tableName)
	if strings.Contains(chosen, ",") {
		return "", fmt.Errorf("masked export expects a single --table <schema.table>, got %q", chosen)
	}
	if chosen == "" {
		discovered, err := discoverDBTables(ctx, dialect, db)
		if err != nil {
			return "", err
		}
		if len(discovered) == 0 {
			return "", fmt.Errorf("no user tables found in %s (%s)", dialect, SanitizeURI(rawURI))
		}
		if len(discovered) > 1 {
			return "", fmt.Errorf("multiple tables found in %s (%d tables, e.g. %s); specify --table <schema.table> for masked export",
				dialect, len(discovered), strings.Join(discovered[:min(3, len(discovered))], ", "))
		}
		chosen = discovered[0]
	}

	if err := streamDBTable(ctx, dialect, db, chosen, sampleRows, sampleMode, onHeader, onRow); err != nil {
		return chosen, fmt.Errorf("exporting %s table %s: %w", dialect, chosen, err)
	}
	return chosen, nil
}

func discoverDBTables(ctx context.Context, dialect DBDialect, db *sql.DB) ([]string, error) {
	var sqlDiscover string
	switch dialect {
	case DialectPostgres:
		sqlDiscover = `
SELECT table_schema, table_name
FROM information_schema.tables
WHERE table_type = 'BASE TABLE'
  AND table_schema NOT IN ('pg_catalog', 'information_schema')
ORDER BY table_schema, table_name`
	case DialectSQLServer:
		sqlDiscover = `
SELECT TABLE_SCHEMA, TABLE_NAME
FROM INFORMATION_SCHEMA.TABLES
WHERE TABLE_TYPE = 'BASE TABLE'
ORDER BY TABLE_SCHEMA, TABLE_NAME`
	case DialectOracle:
		sqlDiscover = `
SELECT USER, TABLE_NAME
FROM USER_TABLES
WHERE DROPPED = 'NO'
  AND SECONDARY = 'N'
  AND NESTED = 'NO'
  AND (IOT_TYPE IS NULL OR IOT_TYPE != 'IOT_OVERFLOW')
  AND TABLE_NAME NOT LIKE 'BIN$%'
ORDER BY TABLE_NAME`
	default:
		return nil, fmt.Errorf("unsupported dialect %q", dialect)
	}

	tx, err := beginReadOnlyTx(ctx, dialect, db)
	if err != nil {
		return nil, fmt.Errorf("starting read-only %s discovery tx: %w", dialect, err)
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, sqlDiscover)
	if err != nil {
		return nil, fmt.Errorf("discovering %s tables: %w", dialect, err)
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var schema, name string
		if err := rows.Scan(&schema, &name); err != nil {
			return nil, err
		}
		if schema != "" {
			out = append(out, schema+"."+name)
		} else {
			out = append(out, name)
		}
	}
	return out, rows.Err()
}

func isBinaryDBColumn(dialect DBDialect, dbType string) bool {
	up := strings.ToUpper(strings.TrimSpace(dbType))
	switch dialect {
	case DialectPostgres:
		return up == "BYTEA"
	case DialectSQLServer:
		return up == "BINARY" || up == "VARBINARY" || up == "IMAGE" || up == "TIMESTAMP" || up == "ROWVERSION"
	case DialectOracle:
		return up == "RAW" || up == "LONG RAW" || up == "BLOB" || up == "BFILE"
	default:
		return false
	}
}

func isSampleClauseUnsupported(dialect DBDialect, err error) bool {
	if err == nil {
		return false
	}
	switch dialect {
	case DialectPostgres:
		var pqErr *pq.Error
		if errors.As(err, &pqErr) {
			return string(pqErr.Code) == "0A000"
		}
	case DialectSQLServer:
		msg := strings.ToLower(err.Error())
		return strings.Contains(msg, "tablesample")
	case DialectOracle:
		msg := strings.ToUpper(err.Error())
		return strings.Contains(msg, "ORA-01445") ||
			strings.Contains(msg, "ORA-01446") ||
			strings.Contains(msg, "ORA-30560") ||
			strings.Contains(msg, "ORA-30561") ||
			strings.Contains(msg, "ORA-30562")
	}
	return false
}

// beginReadOnlyTx starts a dialect-appropriate read-only transaction:
// - PostgreSQL: native TxOptions{ReadOnly: true}
// - Oracle (go-ora/v2 rejects TxOptions.ReadOnly): BeginTx(nil) + SET TRANSACTION READ ONLY
// - SQL Server (go-mssqldb rejects TxOptions.ReadOnly): BeginTx(nil) with URI ApplicationIntent=ReadOnly
func beginReadOnlyTx(ctx context.Context, dialect DBDialect, db *sql.DB) (*sql.Tx, error) {
	switch dialect {
	case DialectPostgres:
		return db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	case DialectOracle:
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, "SET TRANSACTION READ ONLY"); err != nil {
			_ = tx.Rollback()
			return nil, fmt.Errorf("setting oracle transaction read-only: %w", err)
		}
		return tx, nil
	default:
		return db.BeginTx(ctx, nil)
	}
}

// formatSQLServerUUID formats a SQL Server 16-byte mixed-endian UNIQUEIDENTIFIER as canonical RFC 4122 UUID text.
func formatSQLServerUUID(b []byte) string {
	if len(b) != 16 {
		return string(b)
	}
	return fmt.Sprintf("%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		b[3], b[2], b[1], b[0],
		b[5], b[4],
		b[7], b[6],
		b[8], b[9],
		b[10], b[11], b[12], b[13], b[14], b[15],
	)
}

func disambiguateColumns(rawCols []string) []string {
	out := make([]string, len(rawCols))
	seen := make(map[string]int, len(rawCols))
	for i, c := range rawCols {
		base := strings.TrimSpace(c)
		if base == "" {
			base = fmt.Sprintf("col_%d", i+1)
		}
		name := base
		if n := seen[base]; n > 0 {
			for suffix := n + 1; ; suffix++ {
				cand := fmt.Sprintf("%s_%d", base, suffix)
				if seen[cand] == 0 {
					name = cand
					seen[base] = suffix
					break
				}
			}
		}
		seen[name] = 1
		out[i] = name
	}
	return out
}

func streamDBTable(
	ctx context.Context,
	dialect DBDialect,
	db *sql.DB,
	tableName string,
	limit int,
	sampleMode string,
	onHeader func(cols []string) error,
	onRow func(reader.Record) error,
) error {
	primary, fallback, err := BuildSelectQuery(dialect, tableName, limit, sampleMode)
	if err != nil {
		return err
	}

	headerEmitted := false
	onceHeader := onHeader
	if onHeader != nil {
		onceHeader = func(cols []string) error {
			if headerEmitted {
				return nil
			}
			headerEmitted = true
			return onHeader(cols)
		}
	}

	if fallback != "" {
		n, err := runReadOnlyDBQuery(ctx, dialect, db, primary, onceHeader, onRow)
		if err == nil && n > 0 {
			return nil
		}
		// Never swallow mid-stream errors, cancellations, or real permission/table-not-found errors.
		if err != nil && (n > 0 || ctx.Err() != nil || !isSampleClauseUnsupported(dialect, err)) {
			return err
		}
		// Small tables (0 sampled pages) or views: fall back cleanly to head query.
		_, err = runReadOnlyDBQuery(ctx, dialect, db, fallback, onceHeader, onRow)
		return err
	}

	_, err = runReadOnlyDBQuery(ctx, dialect, db, primary, onceHeader, onRow)
	return err
}

func runReadOnlyDBQuery(
	ctx context.Context,
	dialect DBDialect,
	db *sql.DB,
	query string,
	onHeader func(cols []string) error,
	onRow func(reader.Record) error,
) (int, error) {
	tx, err := beginReadOnlyTx(ctx, dialect, db)
	if err != nil {
		return 0, fmt.Errorf("starting read-only %s tx: %w", dialect, err)
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	rawCols, err := rows.Columns()
	if err != nil {
		return 0, err
	}
	cols := disambiguateColumns(rawCols)

	skipBinary := make([]bool, len(cols))
	isMSSQLUUID := make([]bool, len(cols))
	if colTypes, ctErr := rows.ColumnTypes(); ctErr == nil && len(colTypes) == len(cols) {
		for i, ct := range colTypes {
			dbType := ct.DatabaseTypeName()
			if isBinaryDBColumn(dialect, dbType) {
				skipBinary[i] = true
			} else if dialect == DialectSQLServer && strings.EqualFold(dbType, "UNIQUEIDENTIFIER") {
				isMSSQLUUID[i] = true
			}
		}
	}

	if onHeader != nil {
		exportCols := make([]string, 0, len(cols))
		for i, c := range cols {
			if !skipBinary[i] {
				exportCols = append(exportCols, c)
			}
		}
		if err := onHeader(exportCols); err != nil {
			return 0, err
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
				if isMSSQLUUID[i] && len(v) == 16 {
					strVal = formatSQLServerUUID(v)
				} else {
					strVal = string(v)
				}
			case time.Time:
				strVal = v.Format(time.RFC3339)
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
