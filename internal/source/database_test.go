package source

import (
	"errors"
	"strings"
	"testing"

	"github.com/lib/pq"
)

func TestMultiDBDialectDetectionAndIdentifierQuoting(t *testing.T) {
	cases := []struct {
		uri  string
		want DBDialect
	}{
		{"postgres://ro:pw@db:5432/bank", DialectPostgres},
		{"postgresql://ro:pw@db:5432/bank", DialectPostgres},
		{"sqlserver://ro:pw@db:1433?database=core", DialectSQLServer},
		{"mssql://ro:pw@db:1433?database=core", DialectSQLServer},
		{"oracle://ro:pw@db:1521/ORCLPDB1", DialectOracle},
		{"s3://bucket/data.parquet", ""},
		{"./customers.csv", ""},
	}
	for _, tc := range cases {
		if got := DetectDBDialect(tc.uri); got != tc.want {
			t.Errorf("DetectDBDialect(%q) = %q, want %q", tc.uri, got, tc.want)
		}
		if IsDatabaseURI(tc.uri) != (tc.want != "") {
			t.Errorf("IsDatabaseURI(%q) mismatch", tc.uri)
		}
	}

	if got := QuoteDBIdentifier(DialectPostgres, `public.customers`); got != `"public"."customers"` {
		t.Errorf("PG quote failed: %q", got)
	}
	if got := QuoteDBIdentifier(DialectSQLServer, `dbo.customers`); got != `[dbo].[customers]` {
		t.Errorf("MSSQL quote failed: %q", got)
	}
	if got := QuoteDBIdentifier(DialectSQLServer, `dbo.bad]table`); got != `[dbo].[bad]]table]` {
		t.Errorf("MSSQL injection escape failed: %q", got)
	}
	if got := QuoteDBIdentifier(DialectOracle, `HR.EMPLOYEES`); got != `"HR"."EMPLOYEES"` {
		t.Errorf("Oracle quote failed: %q", got)
	}
	if got := QuoteDBIdentifier(DialectOracle, `HR.BAD"TABLE`); got != `"HR"."BAD""TABLE"` {
		t.Errorf("Oracle injection escape failed: %q", got)
	}
}

func TestPrepareReadOnlyDBURISecurityAndNormalization(t *testing.T) {
	// 1. SQL Server: mssql:// alias normalized + ApplicationIntent=ReadOnly enforced.
	d, drv, safe, err := PrepareReadOnlyDBURI("mssql://ro:pass@sql.bank.eg:1433?database=core")
	if err != nil || d != DialectSQLServer || drv != "sqlserver" {
		t.Fatalf("PrepareReadOnlyDBURI mssql failed: d=%q drv=%q err=%v", d, drv, err)
	}
	if !strings.HasPrefix(safe, "sqlserver://") || !strings.Contains(safe, "ApplicationIntent=ReadOnly") {
		t.Errorf("expected sqlserver:// with ApplicationIntent=ReadOnly, got %q", safe)
	}

	// 2. PostgreSQL: strips default_transaction_read_only=off.
	d, drv, safe, err = PrepareReadOnlyDBURI("postgres://ro:pass@pg.bank.eg:5432/core?default_transaction_read_only=off")
	if err != nil || d != DialectPostgres || drv != "postgres" || strings.Contains(safe, "default_transaction_read_only=off") {
		t.Errorf("PG read-only URI enforcement failed: safe=%q err=%v", safe, err)
	}

	// 3. Oracle: valid URI passes cleanly.
	d, drv, safe, err = PrepareReadOnlyDBURI("oracle://ro:pass@ora.bank.eg:1521/ORCLPDB1")
	if err != nil || d != DialectOracle || drv != "oracle" || !strings.HasPrefix(safe, "oracle://") {
		t.Errorf("Oracle URI failed: d=%q drv=%q safe=%q err=%v", d, drv, safe, err)
	}

	// 4. Malformed passwords with '%' MUST NOT leak plaintext password into errors across all 3 dialects!
	for _, badURI := range []string{
		"postgres://ro:TopS3cr3t%2@pg:5432/core",
		"sqlserver://ro:TopS3cr3t%2@sql:1433?database=core",
		"oracle://ro:TopS3cr3t%2@ora:1521/ORCL",
	} {
		_, _, _, err := PrepareReadOnlyDBURI(badURI)
		if err == nil {
			t.Errorf("expected parse error for %q", badURI)
			continue
		}
		if strings.Contains(err.Error(), "TopS3cr3t%2") {
			t.Errorf("plaintext password leaked in error for %q: %v", badURI, err)
		}
	}
}

func TestBuildSelectQueryFullHeadAndSpreadAllDialects(t *testing.T) {
	// Full scans (limit == 0): no row cap on any dialect!
	for _, tc := range []struct {
		d    DBDialect
		tbl  string
		want string
	}{
		{DialectPostgres, "public.users", `SELECT * FROM "public"."users"`},
		{DialectSQLServer, "dbo.users", `SELECT * FROM [dbo].[users]`},
		{DialectOracle, "HR.USERS", `SELECT * FROM "HR"."USERS"`},
	} {
		p, fb, err := BuildSelectQuery(tc.d, tc.tbl, 0, "head")
		if err != nil || p != tc.want || fb != "" {
			t.Errorf("full scan %s: got (%q, %q, %v), want (%q, \"\", nil)", tc.d, p, fb, err, tc.want)
		}
	}

	// Spread sampling (limit == 500, mode == spread): dialect-specific repeatable sample + head fallback!
	pPG, fbPG, _ := BuildSelectQuery(DialectPostgres, "public.users", 500, "spread")
	if !strings.Contains(pPG, "TABLESAMPLE SYSTEM (10) REPEATABLE (42) LIMIT 500") || !strings.Contains(fbPG, "LIMIT 500") {
		t.Errorf("unexpected PG spread query: p=%q fb=%q", pPG, fbPG)
	}
	pMS, fbMS, _ := BuildSelectQuery(DialectSQLServer, "dbo.users", 500, "spread")
	if !strings.Contains(pMS, "SELECT TOP (500)") || !strings.Contains(pMS, "TABLESAMPLE (10 PERCENT) REPEATABLE (42)") || !strings.Contains(fbMS, "SELECT TOP (500)") {
		t.Errorf("unexpected MSSQL spread query: p=%q fb=%q", pMS, fbMS)
	}
	pOR, fbOR, _ := BuildSelectQuery(DialectOracle, "HR.USERS", 500, "spread")
	if !strings.Contains(pOR, "SAMPLE (10) SEED (42)") || !strings.Contains(pOR, "FETCH FIRST 500 ROWS ONLY") || !strings.Contains(fbOR, "FETCH FIRST 500 ROWS ONLY") {
		t.Errorf("unexpected Oracle spread query: p=%q fb=%q", pOR, fbOR)
	}

	// Binary column detection & sample-unsupported error helpers.
	if !isBinaryDBColumn(DialectPostgres, "BYTEA") || !isBinaryDBColumn(DialectSQLServer, "VARBINARY") || !isBinaryDBColumn(DialectOracle, "BLOB") {
		t.Errorf("binary column detection failed")
	}
	if isBinaryDBColumn(DialectOracle, "VARCHAR2") || isBinaryDBColumn(DialectSQLServer, "NVARCHAR") {
		t.Errorf("text columns misclassified as binary")
	}
	if !isSampleClauseUnsupported(DialectPostgres, &pq.Error{Code: "0A000"}) {
		t.Errorf("expected PG 0A000 to be recognized as tablesample unsupported")
	}
	if !isSampleClauseUnsupported(DialectOracle, errors.New("ORA-01445: cannot select ROWID from, or sample, a join view")) ||
		!isSampleClauseUnsupported(DialectOracle, errors.New("ORA-01446: cannot select ROWID from view with DISTINCT")) {
		t.Errorf("expected ORA-01445/ORA-01446 to be recognized as sample unsupported")
	}

	// Case-insensitive ApplicationIntent=ReadWrite override MUST be stripped on SQL Server.
	_, _, safeMS, err := PrepareReadOnlyDBURI("sqlserver://ro:pass@sql.bank.eg:1433?database=core&applicationintent=ReadWrite")
	if err != nil || strings.Contains(strings.ToLower(safeMS), "readwrite") || !strings.Contains(safeMS, "ApplicationIntent=ReadOnly") {
		t.Errorf("SQL Server case-insensitive ApplicationIntent bypass not stripped: %q (err=%v)", safeMS, err)
	}

	// SQL Server 16-byte mixed-endian UNIQUEIDENTIFIER formatting.
	rawGUID := []byte{0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	if got := formatSQLServerUUID(rawGUID); got != "00112233-4455-6677-8899-aabbccddeeff" {
		t.Errorf("formatSQLServerUUID = %q, want 00112233-4455-6677-8899-aabbccddeeff", got)
	}

	// Duplicate & empty column disambiguation.
	dis := disambiguateColumns([]string{"id", "", "id", "name"})
	if strings.Join(dis, ",") != "id,col_2,id_2,name" {
		t.Errorf("disambiguateColumns failed: %v", dis)
	}
}
