package source

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// PGMaskStats summarizes a PostgreSQL table-to-table masking operation.
type PGMaskStats struct {
	RowsProcessed int
	TokensMasked  int
}

// MaskPostgresTable reads rows from srcTable, pseudonymizes text columns using maskFn,
// and writes the masked rows into a separate dstTable inside a single transaction.
// For safety, srcTable and dstTable MUST differ so production tables are never overwritten in place.
func MaskPostgresTable(
	ctx context.Context,
	rawURI string,
	srcTable string,
	dstTable string,
	sampleLimit int,
	maskFn func(column string, value string) (string, int),
) (PGMaskStats, error) {
	if err := validatePGMaskTables(srcTable, dstTable); err != nil {
		return PGMaskStats{}, err
	}

	db, err := sql.Open("postgres", strings.TrimSpace(rawURI))
	if err != nil {
		return PGMaskStats{}, fmt.Errorf("opening postgres connection: %w", err)
	}
	defer db.Close()

	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		return PGMaskStats{}, fmt.Errorf("connecting to postgres: %w", err)
	}
	return maskPostgresDB(ctx, db, srcTable, dstTable, sampleLimit, maskFn)
}

func validatePGMaskTables(srcTable, dstTable string) error {
	srcQ := QuotePGIdentifier(srcTable)
	dstQ := QuotePGIdentifier(dstTable)
	if srcQ == "" {
		return fmt.Errorf("source --table is required for PostgreSQL masking")
	}
	if dstQ == "" {
		return fmt.Errorf("destination --out-table is required for PostgreSQL masking")
	}
	if strings.EqualFold(srcQ, dstQ) {
		return fmt.Errorf("destination --out-table (%s) must differ from source --table (%s) to avoid in-place mutation", dstTable, srcTable)
	}
	return nil
}

func maskPostgresDB(
	ctx context.Context,
	db *sql.DB,
	srcTable string,
	dstTable string,
	sampleLimit int,
	maskFn func(column string, value string) (string, int),
) (PGMaskStats, error) {
	var stats PGMaskStats
	if err := validatePGMaskTables(srcTable, dstTable); err != nil {
		return stats, err
	}
	srcQ := QuotePGIdentifier(srcTable)
	dstQ := QuotePGIdentifier(dstTable)

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return stats, fmt.Errorf("starting transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Create destination table preserving column layout if it does not already exist.
	ddl := fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s (LIKE %s INCLUDING DEFAULTS)", dstQ, srcQ)
	if _, err := tx.ExecContext(ctx, ddl); err != nil {
		return stats, fmt.Errorf("creating destination table %s: %w", dstTable, err)
	}

	selectSQL := fmt.Sprintf("SELECT * FROM %s", srcQ)
	if sampleLimit > 0 {
		selectSQL = fmt.Sprintf("SELECT * FROM %s LIMIT %d", srcQ, sampleLimit)
	}
	rows, err := tx.QueryContext(ctx, selectSQL)
	if err != nil {
		return stats, fmt.Errorf("reading source table %s: %w", srcTable, err)
	}

	cols, err := rows.Columns()
	if err != nil {
		_ = rows.Close()
		return stats, err
	}

	// Collect masked rows before executing INSERTs on the same tx (lib/pq allows one active query per connection).
	type maskedRow []any
	var batch []maskedRow

	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			_ = rows.Close()
			return stats, fmt.Errorf("scanning row: %w", err)
		}
		stats.RowsProcessed++
		outVals := make([]any, len(cols))
		for i, raw := range vals {
			switch v := raw.(type) {
			case nil:
				outVals[i] = nil
			case string:
				masked, cnt := maskFn(cols[i], v)
				outVals[i] = masked
				stats.TokensMasked += cnt
			case []byte:
				masked, cnt := maskFn(cols[i], string(v))
				if cnt > 0 {
					outVals[i] = masked
					stats.TokensMasked += cnt
				} else {
					outVals[i] = v
				}
			default:
				outVals[i] = v
			}
		}
		batch = append(batch, outVals)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return stats, err
	}
	_ = rows.Close()

	if len(batch) > 0 {
		quotedCols := make([]string, len(cols))
		placeholders := make([]string, len(cols))
		for i, c := range cols {
			quotedCols[i] = QuotePGIdentifier(c)
			placeholders[i] = fmt.Sprintf("$%d", i+1)
		}
		insertSQL := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)",
			dstQ, strings.Join(quotedCols, ", "), strings.Join(placeholders, ", "))

		stmt, err := tx.PrepareContext(ctx, insertSQL)
		if err != nil {
			return stats, fmt.Errorf("preparing insert into %s: %w", dstTable, err)
		}
		defer stmt.Close()

		for _, r := range batch {
			if _, err := stmt.ExecContext(ctx, r...); err != nil {
				return stats, fmt.Errorf("inserting masked row into %s: %w", dstTable, err)
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return stats, fmt.Errorf("committing masked table %s: %w", dstTable, err)
	}
	return stats, nil
}
