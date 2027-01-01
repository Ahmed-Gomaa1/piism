![piism](docs/assets/banner.svg)

**piism** is an offline-first Go CLI for PII discovery, mathematical validation, and deterministic 128-bit `HMAC-SHA256` / NIST FF1 (`--mode fpe`) pseudonymization across data files, cloud object storage, and read-only SQL databases (PostgreSQL, SQL Server, Oracle — pure Go, zero CGO or Oracle Instant Client). It ships as a single static binary with no external runtime dependencies and includes regional banking rules for Egypt and MENA alongside GDPR and PCI-DSS checks.

[![CI](https://github.com/Ahmed-Gomaa1/piism/actions/workflows/ci.yml/badge.svg)](https://github.com/Ahmed-Gomaa1/piism/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8.svg)](https://go.dev/)
[![Release](https://img.shields.io/github/v/release/Ahmed-Gomaa1/piism)](https://github.com/Ahmed-Gomaa1/piism/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

## Demo

![piism terminal demo](docs/assets/demo-hd.gif)

Try it locally against the bundled sample fixtures (`examples/`), or grab a prebuilt Linux/macOS/Windows binary from [Releases](https://github.com/Ahmed-Gomaa1/piism/releases):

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
| `internal/reader` | Streaming row readers (`CSV` ReuseRecord, nested `JSONL` >64KB, `Text`, schema-aware `Parquet`) |
| `internal/engine` | Bounded goroutine worker pool, `.gz` streaming, column header capture, deterministic report sorting |
| `internal/detector` | 14 built-in rules, Arabic/Persian digit offset mapping, fuzz-verified `preCheck`, stack-allocated math validators |
| `internal/masker` | Join-safe canonicalization, 128-bit HMAC pseudonymization, schema-preserving Parquet 50K row-group writer |
| `internal/config` | `piism.yaml` loader, custom regex compilation, English/Arabic KYC column-name heuristics |
| `internal/report` | SARIF 2.1.0 and XSS-escaped HTML/Markdown report generators |

</details>

## Usage

### Scan files, cloud storage, or SQL databases (PostgreSQL / SQL Server / Oracle)

```bash
# Local files, folders, Parquet, .gz archives, or stdin (exits 1 when failing matches are found)
piism scan examples/
piism scan --sample 1000 --sample-mode spread data/customers.parquet

# Export JSON, SARIF 2.1.0, or offline Markdown / HTML audit reports
piism scan --sarif ./data > piism.sarif
piism scan --report-md audit.md --report-html audit.html ./data

# Sample cloud storage (HTTP Range reads for uncompressed Parquet) or full/sampled read-only SQL databases
piism scan --sample 500 --sample-mode spread s3://my-bucket/staging/users.parquet
piism scan --table public.customers postgres://ro_user:pass@host:5432/db
piism scan --sample 500 --sample-mode spread --table dbo.customers "sqlserver://ro_user:pass@host:1433?database=core"
piism scan --table HR.EMPLOYEES oracle://ro_user:pass@host:1521/ORCLPDB1
```

### Pseudonymize data (`mask`)

HMAC keys are read from environment variables only (`PIISM_KEY` by default; `PIISM_SALT` and `--salt-env` remain supported as aliases). Inline key flags are intentionally omitted so secrets stay out of shell history and process listings.

```bash
export PIISM_KEY="your-staging-secret-key"

# Mask Parquet while preserving non-string column types
piism mask --mode hmac -o safe.parquet data/customers.parquet

# Format-preserving NIST SP 800-38G FF1 encryption for fixed-width numeric columns (e.g. CHAR(14) National IDs)
piism mask --mode fpe -o safe_fpe.csv data/customers.csv

# Read-only masked export directly from PostgreSQL, SQL Server, or Oracle into Parquet/CSV/JSONL (never writes to DB)
piism mask --mode hmac --table dbo.customers -o safe_customers.parquet "sqlserver://ro_user:pass@host:1433?database=core"
piism mask --mode fpe  --table HR.EMPLOYEES  -o safe_employees.csv     oracle://ro_user:pass@host:1521/ORCLPDB1

# Also force-mask columns matching common English/Arabic KYC headers (customer_name, street_address, اسم_العميل, ...)
piism mask --mode hmac --auto-kyc -o safe.csv data/customers.csv

# Non-deterministic modes (no secret key required)
piism mask --mode redact -o redacted.log app.log
piism mask --mode partial -o partial.log app.log
```

### Generate a policy (`init`) and list rules (`rules`)

```bash
# Starter piism.yaml
piism init

# Inspect a dataset and generate piism.yaml with detected categories and suggested KYC force_mask_columns
piism init --from-scan data/customers.parquet -o piism.yaml

# List active built-in and custom rules
piism rules
```

## Token format and key rotation

Tokens are 36 to 47 characters long (`NID_<32hex>` = 36, `CARD_`/`IBAN_` = 37, `PHONE_` = 38, `u_<32hex>@anon.invalid` = 47). Widen fixed-width downstream columns (`CHAR(14)`, `VARCHAR(20)`) to at least `VARCHAR(64)` before loading masked data.

> Upgrading from `v0.5.0`: `v0.6.0+` switched from 40/48-bit tokens to 128-bit tokens and unified phone/force-mask canonicalization. Datasets masked with `v0.5.0` will not join with `v0.6.0+`. Rotating `PIISM_KEY` intentionally produces new digests, so joined tables must be re-masked together under the new key.

## Configuration (`piism.yaml`)

`piism` auto-loads `piism.yaml` or `.piism.yaml` from the working directory (or via `--config`):

```yaml
exclude_rules: []
fail_on_categories: [FINANCIAL, SECRET]   # exit 1 only on these categories
auto_force_kyc_columns: true              # column-name heuristic for EN/AR name/address/DOB columns

ignore_columns:
  - merchant_support_email
  - "*_hash"

ignore_patterns:
  - "*@company.internal"

force_mask_columns:
  - customer_name
  - buyer_name
  - اسم_العميل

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
| `PII001` | Payment card PAN (ASCII, `٠-٩`, `۰-۹`) | ISO/IEC 7812 BIN/IIN (Visa, MC, Amex, Discover, UnionPay, JCB, Diners, Maestro, Egypt Meeza `5078`, Saudi Mada `9682`) + Luhn |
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

## GitHub Actions CI gate

Drop `piism` into any pull request workflow (downloads the SHA-256 verified release binary, writes a Markdown summary to `$GITHUB_STEP_SUMMARY`, and optionally uploads SARIF 2.1.0 to GitHub Code Scanning):

```yaml
- uses: Ahmed-Gomaa1/piism@v0.11.0
  with:
    path: ./data
    sarif: piism.sarif

- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: piism.sarif
```

See [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) for Git `pre-commit` hooks (`.pre-commit-hooks.yaml`), DuckDB cross-table `JOIN` pipelines, and `dbt` staging recipes.

## Performance

Measured on `Intel Core i7-7820HQ @ 2.90 GHz` (synthetic banking datasets, all 14 built-in rules active):

- **4-column datasets (`v0.7.0`, median of 3 runs):** `100K CSV` in `0.86s` (`115K rows/s`, `16.4 MB` peak RAM), `1M CSV` in `9.23s` (`108K rows/s`, `31.6 MB` peak RAM), `1M Parquet` scan in `10.61s` (`94K rows/s`, `39.1 MB` peak RAM), `1M Parquet` HMAC mask in `10.18s` (`98K rows/s`, `29.1 MB` peak RAM).
- **6-column Snappy-compressed datasets (`v0.9.0`, 100% PII = 2M masked tokens):** `100K CSV` scan in `1.93s` (`51.9K rows/s`, `17.0 MB` peak RAM), `1M CSV` scan in `26.3s` (`38.0K rows/s`, `34.7 MB` peak RAM), `1M Parquet` Snappy HMAC mask in `33.7s` (`41.4 MB` peak RAM, `19.5 MB` Snappy output, `0.19s` PyArrow read).

Full benchmark methodology, Go microbenchmark allocations (`B/op`), Parquet 50K row-group size/read measurements, HTTP Range/ETag tests, fuzz runs, and the 200-case synthetic baseline dataset are documented in [docs/BENCHMARKS.md](docs/BENCHMARKS.md) and [docs/eval/](docs/eval/).

## Limitations

- `HMAC-SHA256` and `FF1` FPE masking are pseudonymization, not anonymization. Under GDPR Art. 4(5) and Egypt PDPL (Law 151/2020), masked records remain personal data for as long as the secret key exists.
- Plain Arabic or English names and street addresses inside unstructured free text are not detected (no ML or NER models are bundled). `--auto-kyc` and `auto_force_kyc_columns` match column header names only (`customer_name`, `street_address`, `date_of_birth`, `اسم_العميل`, `العنوان`); pair with an NER tool if free-text names must be redacted.
- `--mode hmac` emits prefixed strings (`36-47` chars). For fixed-width `CHAR(N)` numeric columns (e.g. `CHAR(14)` National IDs, PANs, SSNs, phones, or numeric `force_mask_columns` with `>= 6` digits / domain `>= 1,000,000`), use `--mode fpe` (audited NIST SP 800-38G FF1 via `capitalone/fpe`); note that `--mode fpe` is non-idempotent (do not re-mask FPE outputs), transforms UTF8/string columns in Parquet (not binary `INT64` columns), and falls back to 128-bit HMAC for non-numeric PII or domains `< 1,000,000`.
- `PII001` checks Luhn plus the card networks listed above; proprietary domestic BIN prefixes can be added via `extra_card_bins` in `piism.yaml` (preserving Luhn validation) or `custom_rules`.
- `--sample N` defaults to `--sample-mode head` (first `N` rows); use `--sample-mode spread` for unbiased multi-row-group Parquet sampling, deterministic Algorithm R reservoir sampling on CSV/JSONL/text, or repeatable `TABLESAMPLE`/`SAMPLE` on PostgreSQL, SQL Server, and Oracle. Sampling still inspects a subset rather than proving the full dataset is leak-free.
- Uncompressed remote Parquet files use HTTP `206 Range` requests with `If-Match`/`ETag` checks (saving bandwidth during `--sample`, while full scans still read most or all row-group data). Gzipped remote Parquet (`.parquet.gz`) is buffered in memory.
- CI integration tests run against pinned emulator containers (`postgres:16.6-alpine`, `rustfs:1.0.3`, `fake-gcs-server:1.52`, `azurite:3.34.0`), not hosted production cloud accounts. SQL Server (`go-mssqldb`) and Oracle (`go-ora/v2`) read-only query builders, URI security guards, and masked exporters are unit-tested; live SQL Server and Oracle end-to-end validation should be run against staging instances before production rollout.

## License

MIT. See [LICENSE](LICENSE).
