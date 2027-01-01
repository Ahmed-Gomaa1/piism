![piism](docs/assets/banner.svg)

**piism** is an offline-first Go CLI for PII discovery, mathematical validation, and deterministic 128-bit `HMAC-SHA256` / NIST FF1 (`--mode fpe`) pseudonymization across Parquet, Excel (`.xlsx`/`.xlsm`), XML (ISO 20022 / goAML), CSV, TSV, JSON/JSONL, cloud object storage, and read-only SQL databases (PostgreSQL, SQL Server, Oracle — pure Go, zero CGO or Oracle Instant Client). It ships as a single static binary with no external runtime dependencies and includes regional banking rules for Egypt and MENA alongside GDPR and PCI-DSS checks.

[![CI](https://github.com/Ahmed-Gomaa1/piism/actions/workflows/ci.yml/badge.svg)](https://github.com/Ahmed-Gomaa1/piism/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8.svg)](https://go.dev/)
[![Release](https://img.shields.io/github/v/release/Ahmed-Gomaa1/piism)](https://github.com/Ahmed-Gomaa1/piism/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

## Demo

![piism terminal demo](docs/assets/demo-hd.gif)

Install with Go or grab a prebuilt Linux/macOS/Windows binary from [Releases](https://github.com/Ahmed-Gomaa1/piism/releases):

```bash
go install github.com/Ahmed-Gomaa1/piism/cmd/piism@latest
piism scan examples/
```

Or run completely offline inside an air-gapped container (`FROM scratch`, no network):

```bash
docker build -t piism .
docker run --rm --network=none -v "$PWD:/data:ro" piism scan /data/examples
```

## Now Scanning

![Now Scanning](docs/assets/now-scanning.svg)

## Architecture Overview

![piism Architecture Overview](docs/assets/architecture-clean.svg)

<details>
<summary>Package map (8 Go packages)</summary>

| Package | Responsibility |
| :--- | :--- |
| `cmd/piism` | Subcommands (`scan`, `mask`, `init`, `rules`, `version`), flags, and exit codes (`0`/`1`/`2`) |
| `internal/source` | Pure-Go AWS SigV4, GCS, Azure Blob, HTTP Range `io.ReaderAt` + `ETag`, and read-only PostgreSQL / SQL Server / Oracle streaming |
| `internal/reader` | Streaming row readers (`CSV`/`TSV`, `JSON`/`JSONL`, `Excel .xlsx/.xlsm`, `XML`, `Text`, schema-aware `Parquet`) |
| `internal/engine` | Bounded goroutine worker pool, `.gz` streaming, column header capture, deterministic report sorting |
| `internal/detector` | 14 built-in rules, Arabic/Persian digit offset mapping, fuzz-verified `preCheck`, stack-allocated math validators |
| `internal/masker` | Join-safe canonicalization, 128-bit HMAC & NIST FF1 FPE masking, Parquet 50K row-group & DB-to-file exporter |
| `internal/config` | `piism.yaml` loader, `extra_card_bins`, custom regex compilation, English/Arabic KYC column-name heuristics |
| `internal/report` | SARIF 2.1.0 and XSS-escaped HTML/Markdown report generators |

</details>

## Usage

### Scan files, cloud storage, or SQL databases

```bash
# Local files, folders, Parquet, Excel (.xlsx), XML (ISO 20022), JSON/JSONL, .gz, or stdin (exits 1 on leak)
piism scan examples/
piism scan --sample 1000 --sample-mode spread data/customers.parquet
piism scan reports/pacs008.xml exports/kyc_sheet.xlsx

# JSON, SARIF 2.1.0, or offline Markdown / HTML audit reports
piism scan --sarif ./data > piism.sarif
piism scan --report-md audit.md --report-html audit.html ./data

# Cloud storage (HTTP 206 Range reads for uncompressed Parquet) or read-only SQL databases
piism scan --sample 500 --sample-mode spread s3://my-bucket/staging/users.parquet
piism scan --table public.customers postgres://ro_user:pass@host:5432/db
piism scan --sample 500 --sample-mode spread --table dbo.customers "sqlserver://ro_user:pass@host:1433?database=core"
piism scan --table HR.EMPLOYEES oracle://ro_user:pass@host:1521/ORCLPDB1
```

### Mask files or export masked data from SQL databases (`mask`)

Keys are read from environment variables only (`PIISM_KEY` by default; `PIISM_SALT` supported as an alias).

```bash
export PIISM_KEY="your-staging-secret-key"

# Join-safe 128-bit HMAC-SHA256 (preserves Parquet schemas, Excel formulas, XML namespaces)
piism mask --mode hmac -o safe.parquet data/customers.parquet
piism mask --mode hmac --auto-kyc -o safe_kyc.xlsx exports/kyc_sheet.xlsx
piism mask --mode hmac -o safe_pacs008.xml reports/pacs008.xml

# Format-preserving NIST SP 800-38G FF1 encryption for fixed-width numeric columns (e.g. CHAR(14) National IDs)
piism mask --mode fpe -o safe_fpe.csv data/customers.csv

# Read-only masked export from PostgreSQL, SQL Server, or Oracle into Parquet/CSV/JSONL (never writes to DB)
piism mask --mode hmac --table dbo.customers -o safe_customers.parquet "sqlserver://ro_user:pass@host:1433?database=core"
piism mask --mode fpe  --table HR.EMPLOYEES  -o safe_employees.csv     oracle://ro_user:pass@host:1521/ORCLPDB1

# Non-deterministic modes (no secret key required)
piism mask --mode redact  -o redacted.log app.log
piism mask --mode partial -o partial.log  app.log
```

### Policy scaffolding (`init`) and rules (`rules`)

```bash
piism init                                          # Starter piism.yaml
piism init --from-scan data/customers.parquet       # Auto-suggest policy & KYC columns from a scan
piism rules                                         # List built-in + custom rules
```

## Configuration (`piism.yaml`)

Auto-loaded from `piism.yaml` or `.piism.yaml` in the working directory (or via `--config`):

```yaml
exclude_rules: []
fail_on_categories: [FINANCIAL, SECRET]
auto_force_kyc_columns: true              # EN/AR column-header heuristic (customer_name, اسم_العميل, ...)
extra_card_bins: ["507803", "627800"]     # Proprietary domestic BINs validated with Luhn

ignore_columns: ["merchant_support_email", "*_hash"]
ignore_patterns: ["*@company.internal"]
force_mask_columns: ["customer_name", "buyer_name", "اسم_العميل"]

custom_rules:
  - id: BANK001
    name: bank-cif-number
    category: FINANCIAL
    pattern: '\bCIF-\d{8}\b'
    mask_prefix: "CIF_"
```

## Built-in rules

14 built-in detectors ship out of the box (filter with `--only`, `--exclude`, or inspect via `piism rules`):

- **Financial (PCI-DSS / Banking):** Payment cards with BIN/IIN + Luhn (incl. Egypt Meeza `5078`, Saudi Mada `9682`), 25-country EU/UK/MENA IBAN (`MOD-97`), and SWIFT/BIC (`ISO 9362`).
- **Identity (GDPR / PDPL):** Egyptian National ID (calendar DOB + governorate codes), MENA/E.164 phone numbers, email, UK NINO, US SSN, public IPv4 — including Eastern Arabic (`٠-٩`) and Persian (`۰-۹`) numerals.
- **Secrets:** AWS access keys, JWTs, Stripe/GitHub/Google API tokens (Shannon entropy gated), full PEM/OpenPGP private key blocks, and DB connection URIs.

<details>
<summary>View all 14 built-in rules and validation checks</summary>

| ID | Rule | Validation |
| :--- | :--- | :--- |
| `PII001` | Payment card PAN (ASCII, `٠-٩`, `۰-۹`) | ISO/IEC 7812 BIN/IIN (Visa, MC, Amex, Discover, UnionPay, JCB, Diners, Maestro, Egypt Meeza `5078`, Saudi Mada `9682`, plus `extra_card_bins`) + Luhn |
| `PII002` | IBAN | Country length check across 25 EU/UK/MENA countries + ISO 7064 MOD-97 |
| `PII003` | Email address | Regex; skips RFC 2606 `.invalid` and `@example.com` for idempotent rescans |
| `PII004` | Egyptian National ID (ASCII, `٠-٩`, `۰-۹`) | 14-digit century, real calendar DOB (not future), official governorate code |
| `PII005` | Phone number (ASCII, `٠-٩`, `۰-۹`) | E.164 international prefixes and Egyptian local mobile (`010`/`011`/`012`/`015`) |
| `PII006` | AWS access key | `AKIA`/`ASIA` prefix + Shannon entropy + placeholder filter |
| `PII007` | JWT token | Three-segment `eyJ...` structure |
| `PII008` | API secret token | Stripe live, GitHub PAT, Google API key + Shannon entropy |
| `PII009` | UK NINO | HMRC prefix and suffix allocation rules |
| `PII010` | US SSN | SSA area/group/serial rules; rejects `123-45-6789` |
| `PII011` | SWIFT / BIC | ISO 9362 country code + location/branch check |
| `PII012` | Private key block | Full PEM / OpenPGP private key blocks (RSA, EC, DSA, OpenSSH, Encrypted, PGP) |
| `PII013` | Database connection URI | Common DB schemes with credentials (incl. password-only Redis & base64 passwords); ignores placeholder passwords |
| `PII014` | Public IPv4 | Valid public IPv4 excluding LAN, loopback, CGNAT (`100.64/10`), benchmark (`198.18/15`), reserved (`>=240`), RFC 5737, software versions & OIDs |

</details>

## CI & Integrations

```yaml
- uses: Ahmed-Gomaa1/piism@v0.12.0
  with:
    path: ./data
```

See [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) for `pre-commit` hooks, SARIF uploads, DuckDB, and `dbt` recipes, and [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for throughput and memory benchmarks.

## Limitations

- `HMAC-SHA256` and `FF1` FPE masking are pseudonymization, not anonymization. Under GDPR Art. 4(5) and Egypt PDPL (Law 151/2020), masked records remain personal data for as long as the secret key exists.
- Plain Arabic or English names and street addresses inside unstructured free text are not detected (no ML or NER models are bundled). `--auto-kyc` and `auto_force_kyc_columns` match column header names only (`customer_name`, `street_address`, `date_of_birth`, `اسم_العميل`, `العنوان`); pair with an NER tool if free-text names must be redacted.
- `--mode fpe` (NIST SP 800-38G FF1) is non-idempotent (do not re-mask FPE outputs), transforms UTF8/string columns in Parquet (not binary `INT64` columns), and falls back to 128-bit HMAC for non-numeric PII or domains `< 1,000,000` (`< 6` digits).
- Gzipped remote Parquet (`.parquet.gz`) is buffered in memory (uncompressed remote Parquet streams via HTTP `206 Range` + `ETag`). Legacy binary Excel `.xls` (BIFF8) is not supported (convert to `.xlsx` or `.csv`); Excel formulas are preserved unmasked. CI runs live container tests against PostgreSQL 16, SQL Server 2022, Oracle 23ai Free, RustFS S3, fake-gcs-server, and Azurite rather than hosted production cloud accounts.

## License

MIT. See [LICENSE](LICENSE).
