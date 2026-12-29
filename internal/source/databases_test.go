package source

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
)

// In-process mock database/sql/driver so we can exercise EVERY line of SQL Server discovery/sampling,
// Oracle discovery/sampling, and PostgreSQL transactional table-to-table masking without live servers.

type mockDBState struct {
	mu           sync.Mutex
	executedSQL  []string
	insertedRows [][]driver.Value
	failOnInsert bool
}

var (
	mockDriverOnce sync.Once
	activeMock     = &mockDBState{}
)

func openMockSQLDB(t *testing.T, st *mockDBState) *sql.DB {
	t.Helper()
	mockDriverOnce.Do(func() {
		sql.Register("piism_mock_sql", &mockSQLDriver{})
	})
	activeMock = st
	db, err := sql.Open("piism_mock_sql", "mock")
	if err != nil {
		t.Fatalf("sql.Open mock failed: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

type mockSQLDriver struct{}

func (d *mockSQLDriver) Open(name string) (driver.Conn, error) {
	return &mockConn{st: activeMock}, nil
}

type mockConn struct{ st *mockDBState }

func (c *mockConn) Prepare(query string) (driver.Stmt, error) {
	return &mockStmt{st: c.st, query: query}, nil
}
func (c *mockConn) Close() error              { return nil }
func (c *mockConn) Begin() (driver.Tx, error) { return &mockTx{st: c.st}, nil }

type mockTx struct{ st *mockDBState }

func (t *mockTx) Commit() error {
	t.st.mu.Lock()
	defer t.st.mu.Unlock()
	t.st.executedSQL = append(t.st.executedSQL, "COMMIT")
	return nil
}
func (t *mockTx) Rollback() error {
	t.st.mu.Lock()
	defer t.st.mu.Unlock()
	t.st.executedSQL = append(t.st.executedSQL, "ROLLBACK")
	return nil
}

type mockStmt struct {
	st    *mockDBState
	query string
}

func (s *mockStmt) Close() error  { return nil }
func (s *mockStmt) NumInput() int { return -1 }

func (s *mockStmt) Exec(args []driver.Value) (driver.Result, error) {
	s.st.mu.Lock()
	defer s.st.mu.Unlock()
	s.st.executedSQL = append(s.st.executedSQL, s.query)
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(s.query)), "INSERT") {
		if s.st.failOnInsert {
			return nil, fmt.Errorf("simulated insert failure")
		}
		cp := make([]driver.Value, len(args))
		copy(cp, args)
		s.st.insertedRows = append(s.st.insertedRows, cp)
	}
	return driver.RowsAffected(1), nil
}

func (s *mockStmt) Query(args []driver.Value) (driver.Rows, error) {
	s.st.mu.Lock()
	s.st.executedSQL = append(s.st.executedSQL, s.query)
	s.st.mu.Unlock()

	upper := strings.ToUpper(s.query)
	switch {
	case strings.Contains(upper, "INFORMATION_SCHEMA.TABLES"):
		return &mockRows{
			cols: []string{"TABLE_SCHEMA", "TABLE_NAME"},
			data: [][]driver.Value{{"dbo", "customers"}},
		}, nil
	case strings.Contains(upper, "FROM USER_TABLES"):
		return &mockRows{
			cols: []string{"TABLE_NAME"},
			data: [][]driver.Value{{"CUSTOMERS"}},
		}, nil
	case strings.Contains(upper, "SELECT TOP (") || strings.Contains(upper, "FETCH FIRST"):
		return &mockRows{
			cols: []string{"id", "customer_name", "kyc_note", "optional_col"},
			data: [][]driver.Value{
				{int64(1), "Ahmed Gomaa", []byte("الرقم القومي ٣٠١٠٥١٥٠١٠١٢٣٤"), nil},
				{int64(2), "Sara Ali", "IBAN EG380019000500000000263180002", "ok"},
			},
		}, nil
	case strings.Contains(upper, "SELECT * FROM"):
		return &mockRows{
			cols: []string{"id", "email", "note", "nullable_col"},
			data: [][]driver.Value{
				{int64(10), "Ahmed@NBK.com", []byte("Card 4532-0151-1283-0366"), nil},
				{int64(11), "clean@example.com", []byte("clean_bytes"), "ok"},
			},
		}, nil
	default:
		return nil, fmt.Errorf("unexpected mock query: %s", s.query)
	}
}

type mockRows struct {
	cols []string
	data [][]driver.Value
	idx  int
}

func (r *mockRows) Columns() []string { return r.cols }
func (r *mockRows) Close() error      { return nil }
func (r *mockRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}

func TestDatabaseURIAndIdentifierGuards(t *testing.T) {
	if !IsDatabaseURI("postgres://u:p@h/db") || !IsDatabaseURI("postgresql://u:p@h/db") ||
		!IsDatabaseURI("sqlserver://u:p@h:1433") || !IsDatabaseURI("mssql://u:p@h:1433") ||
		!IsDatabaseURI("oracle://u:p@h:1521/ORCL") {
		t.Errorf("IsDatabaseURI rejected a supported database scheme")
	}
	if IsDatabaseURI("s3://bucket/file.parquet") || IsPostgresURI("sqlserver://u:p@h:1433") {
		t.Errorf("URI classification mismatch")
	}

	// SQL Server read-only normalization + mssql:// rewrite
	safeMS, err := enforceReadOnlyMSSQLURI("mssql://ro:pass@sql.bank.eg:1433?database=core")
	if err != nil {
		t.Fatalf("enforceReadOnlyMSSQLURI failed: %v", err)
	}
	if !strings.HasPrefix(safeMS, "sqlserver://") || !strings.Contains(safeMS, "ApplicationIntent=ReadOnly") {
		t.Errorf("unexpected MSSQL URI: %q", safeMS)
	}

	// SQL injection quoting guards for SQL Server & Oracle
	if q := QuoteMSSQLIdentifier("dbo.customers]; DROP TABLE x; --"); q != "[dbo].[customers]]; DROP TABLE x; --]" {
		t.Errorf("unexpected MSSQL quoted identifier: %q", q)
	}
	if q := QuoteOracleIdentifier(`BANK.CUSTOMERS"; DROP TABLE x; --`); q != `"BANK"."CUSTOMERS""; DROP TABLE x; --"` {
		t.Errorf("unexpected Oracle quoted identifier: %q", q)
	}

	// Unsupported scheme returns clean error
	if _, err := SampleDatabase(context.Background(), "mysql://u:p@h/db", nil, 10); err == nil {
		t.Errorf("expected error for unsupported scheme")
	}
}

func TestSQLServerAndOracleDiscoveryAndSampling(t *testing.T) {
	ctx := context.Background()

	// 1. SQL Server auto-discovery + TOP (N) sampling
	stMS := &mockDBState{}
	dbMS := openMockSQLDB(t, stMS)
	samplesMS, err := sampleSQLDB(ctx, dbMS, dialectMSSQL, nil, 25)
	if err != nil {
		t.Fatalf("SQL Server sampleSQLDB failed: %v", err)
	}
	if len(samplesMS) != 1 || samplesMS[0].TableLabel != "sqlserver:dbo.customers" || len(samplesMS[0].Records) != 2 {
		t.Fatalf("unexpected SQL Server samples: %+v", samplesMS)
	}
	if !strings.Contains(stMS.executedSQL[1], "SELECT TOP (25) * FROM [dbo].[customers]") {
		t.Errorf("expected TOP (25) quoted SQL Server query, got %q", stMS.executedSQL[1])
	}

	// 2. Oracle auto-discovery + FETCH FIRST N ROWS ONLY sampling
	stOra := &mockDBState{}
	dbOra := openMockSQLDB(t, stOra)
	samplesOra, err := sampleSQLDB(ctx, dbOra, dialectOracle, nil, 15)
	if err != nil {
		t.Fatalf("Oracle sampleSQLDB failed: %v", err)
	}
	if len(samplesOra) != 1 || samplesOra[0].TableLabel != "oracle:CUSTOMERS" || len(samplesOra[0].Records) != 2 {
		t.Fatalf("unexpected Oracle samples: %+v", samplesOra)
	}
	if !strings.Contains(stOra.executedSQL[1], `SELECT * FROM "CUSTOMERS" FETCH FIRST 15 ROWS ONLY`) {
		t.Errorf("expected FETCH FIRST Oracle query, got %q", stOra.executedSQL[1])
	}
}

func TestPostgresTableToTableMaskingAndSafetyGuards(t *testing.T) {
	ctx := context.Background()
	st := &mockDBState{}
	db := openMockSQLDB(t, st)

	dummyMask := func(col, val string) (string, int) {
		if strings.Contains(val, "@NBK.com") {
			return "u_masked@anon.invalid", 1
		}
		if strings.Contains(val, "4532-") {
			return "Card CARD_masked", 1
		}
		return val, 0
	}

	// 1. Safety guard: must reject empty or identical source & destination table names!
	if _, err := maskPostgresDB(ctx, db, "", "public.out", 0, dummyMask); err == nil {
		t.Errorf("expected error for empty source table")
	}
	if _, err := maskPostgresDB(ctx, db, "public.customers", "", 0, dummyMask); err == nil {
		t.Errorf("expected error for empty destination table")
	}
	if _, err := maskPostgresDB(ctx, db, "public.customers", "PUBLIC.CUSTOMERS", 0, dummyMask); err == nil {
		t.Errorf("expected refusal when src == dst table")
	}

	// 2. Successful transactional table-to-table masking with LIMIT subsetting!
	stats, err := maskPostgresDB(ctx, db, "public.customers", "public.customers_safe", 100, dummyMask)
	if err != nil {
		t.Fatalf("maskPostgresDB failed: %v", err)
	}
	if stats.RowsProcessed != 2 || stats.TokensMasked != 2 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if len(st.insertedRows) != 2 {
		t.Fatalf("expected 2 inserted rows, got %d", len(st.insertedRows))
	}
	if st.insertedRows[0][1] != "u_masked@anon.invalid" || st.insertedRows[0][2] != "Card CARD_masked" || st.insertedRows[0][3] != nil {
		t.Errorf("masked row 0 unexpected: %+v", st.insertedRows[0])
	}
	if st.insertedRows[0][0] != int64(10) {
		t.Errorf("non-text int64 column corrupted: %v", st.insertedRows[0][0])
	}

	// 3. Rollback on insert error!
	stFail := &mockDBState{failOnInsert: true}
	dbFail := openMockSQLDB(t, stFail)
	if _, err := maskPostgresDB(ctx, dbFail, "public.customers", "public.customers_safe", 0, dummyMask); err == nil {
		t.Errorf("expected error on simulated insert failure")
	}
	hasRollback := false
	for _, sqlStr := range stFail.executedSQL {
		if sqlStr == "ROLLBACK" {
			hasRollback = true
		}
	}
	if !hasRollback {
		t.Errorf("expected transaction ROLLBACK on failure, executed: %v", stFail.executedSQL)
	}
}
