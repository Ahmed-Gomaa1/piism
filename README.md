<p align="left">
  <img src="docs/assets/logo.svg" alt="piism" width="36" height="36" align="absmiddle" />
  <strong style="font-size: 1.75rem;"> piism</strong>
</p>

[![CI](https://github.com/Ahmed-Gomaa1/piism/actions/workflows/ci.yml/badge.svg)](https://github.com/Ahmed-Gomaa1/piism/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8.svg)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

## Now Scanning

![Parquet](https://img.shields.io/badge/Apache_Parquet-50A6E0?style=flat-square&logo=apacheparquet&logoColor=white)
![CSV](https://img.shields.io/badge/CSV_%2F_TSV-2F855A?style=flat-square)
![JSONL](https://img.shields.io/badge/JSONL_%2F_NDJSON-334155?style=flat-square&logo=json&logoColor=white)
![GZIP](https://img.shields.io/badge/GZIP_(.gz)-475569?style=flat-square)
![S3](https://img.shields.io/badge/Amazon_S3_%2F_R2_%2F_MinIO-FF9900?style=flat-square&logo=amazons3&logoColor=white)
![GCS](https://img.shields.io/badge/Google_Cloud_Storage-4285F4?style=flat-square&logo=googlecloudstorage&logoColor=white)
![Azure Blob](https://img.shields.io/badge/Azure_Blob-0078D4?style=flat-square&logo=microsoftazure&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL_(Read--Only)-336791?style=flat-square&logo=postgresql&logoColor=white)

## What is `piism`?

`piism` is an offline-first Go CLI for PII discovery, mathematical validation, and deterministic `HMAC-SHA256` pseudonymization across data files, cloud object storage, and PostgreSQL. It ships as a single static binary with no external runtime dependencies and includes regional banking rules for Egypt and MENA alongside GDPR and PCI-DSS checks.

### Discovery
Streams local Parquet, CSV, JSONL, `.gz` archives, logs, `stdin`, cloud objects (`s3://`, `gs://`, `az://` using HTTP `206 Range` reads for uncompressed Parquet), and read-only PostgreSQL tables. Supports SARIF 2.1.0 for GitHub Code Scanning, offline Markdown/HTML compliance reports, and `piism init --from-scan` policy scaffolding.

### Validation
Every regex candidate passes a mathematical or domain validator before reporting to cut down false positives on order and batch IDs: ISO/IEC 7812 BIN/IIN + Luhn (including Egypt Meeza `5078` and Saudi Mada `9682`), 25-country IBAN ISO 7064 MOD-97, Egyptian National ID calendar DOB + governorate codes, HMRC/SSA checks, Shannon entropy, and Eastern Arabic (`٠-٩`) / Persian (`۰-۹`) digit normalization.

### Join-Safe Pseudonymization
Masks only verified sensitive spans with 128-bit keyed `HMAC-SHA256` using an env-only secret key (`PIISM_KEY`). Formatting differences are canonicalized before hashing (`Ahmed@NBK.com` = `ahmed@nbk.com`, `+20 10-1234-5678` = `01012345678` = `٠١٠١٢٣٤٥٦٧٨`, `٣٠١...` = `301...`, and `force_mask_columns` across tables) while keeping non-string Parquet columns (`INT64`, `DATE`, `TIMESTAMP`, `DECIMAL`, `UUID`, `NULL`, Struct, `LIST`) intact.

## Demo

Try it in 10 seconds against the bundled sample fixtures (`examples/`):

```bash
go install github.com/Ahmed-Gomaa1/piism/cmd/piism@latest
piism scan examples/
```

Or inside an air-gapped container (`FROM scratch`, no network):

```bash
docker build -t piism .
docker run --rm --network=none -v "$PWD:/data:ro" piism scan /data/examples
```

Example terminal output (truncated for brevity; matched values are partially redacted in logs by default):

```text
$ piism scan examples/
[LEAK DETECTED] piism found 10 issue(s) (10 failing) across 3 source(s) (8 rows, 3 worker(s) in 2ms):

SOURCE                     ROW    COLUMN                 RULE     CATEGORY   PREVIEW
--------------------------------------------------------------------------------------------
app.log                    2      line                   PII008   SECRET     sk_****zT6
events.jsonl               1      customer.billing.iban  PII002   FINANCIAL  DE8**** 00
transactions.csv           2      customer_email         PII003   PII        ahm****com
transactions.csv           2      swift_notes            PII002   FINANCIAL  EG3****002
transactions.csv           4      swift_notes            PII001   FINANCIAL  453****366
... (5 more matches truncated)
```

Prebuilt static binaries for Linux, macOS, and Windows are attached to [Releases](https://github.com/Ahmed-Gomaa1/piism/releases).

## Architecture Overview

![piism Architecture Overview](docs/assets/architecture-overview.svg)

| Package | Responsibility |
| :--- | :--- |
| `cmd/piism` | Subcommands (`scan`, `mask`, `init`, `rules`, `version`), flags, and exit codes (`0`/`1`/`2`) |
| `internal/source` | Pure-Go AWS SigV4, GCS, Azure Blob, HTTP Range `io.ReaderAt` + `ETag`, and read-only Postgres sampler |
| `internal/reader` | Streaming row readers (`CSV` ReuseRecord, nested `JSONL` >64KB, `Text`, schema-aware `Parquet`) |
| `internal/engine` | Bounded goroutine worker pool, `.gz` streaming, column header capture, deterministic report sorting |
| `internal/detector` | 14 built-in rules, Arabic/Persian digit offset mapping, fuzz-verified `preCheck`, stack-allocated math validators |
| `internal/masker` | Join-safe canonicalization, 128-bit HMAC pseudonymization, schema-preserving Parquet 50K row-group writer |
| `internal/config` | `piism.yaml` loader, custom regex compilation, English/Arabic KYC column-name heuristics |
| `internal/report` | SARIF 2.1.0 and XSS-escaped HTML/Markdown compliance audit generators |

## Usage

### Scan files, cloud storage, or PostgreSQL

```bash
# Local files, folders, Parquet, .gz archives, or stdin (exits 1 when failing matches are found)
piism scan examples/
piism scan --sample 1000 data/customers.parquet

# Export JSON, SARIF 2.1.0, or offline Markdown / HTML audit reports
piism scan --sarif ./data > piism.sarif
piism scan --report-md audit.md --report-html audit.html ./data

# Sample cloud storage (HTTP Range reads for uncompressed Parquet) or read-only PostgreSQL
piism scan --sample 500 s3://my-bucket/staging/users.parquet
piism scan --sample 500 --table public.customers postgres://ro_user:pass@host:5432/db
```

### Pseudonymize data (`mask`)

HMAC keys are read from environment variables only (`PIISM_KEY` by default; `PIISM_SALT` and `--salt-env` remain supported as aliases). Inline key flags are intentionally omitted so secrets stay out of shell history and process listings.

```bash
export PIISM_KEY="your-staging-secret-key"

# Mask Parquet while preserving non-string column types
piism mask --mode hmac -o safe.parquet data/customers.parquet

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

Filter at runtime with `--only PII001,PII002` or `--exclude PII014`.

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
| `PII012` | Private key header | PEM block headers (RSA, EC, DSA, OpenSSH, PGP) |
| `PII013` | Database connection URI | Common DB schemes with credentials; ignores placeholder passwords |
| `PII014` | Public IPv4 | Valid IPv4 excluding LAN, loopback, link-local, multicast, and RFC 5737 doc ranges |

## GitHub Actions CI gate

```yaml
- name: Scan data fixtures for PII and secrets
  run: |
    go install github.com/Ahmed-Gomaa1/piism/cmd/piism@latest
    piism scan --sarif ./data > piism.sarif

- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: piism.sarif
```

## Performance

Median across 3 single-file CLI runs measured on `v0.7.0` (core scan/mask path unchanged in `v0.8.0`) on `Intel Core i7-7820HQ @ 2.90 GHz` (4-column synthetic banking datasets, all 14 built-in rules active):

| Command | Rows | Input size | Median time | Throughput | Peak RAM (OS) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `piism scan` (CSV) | 100,000 | 6.7 MB | `0.86s` | `115,768 rows/s` | `16.4 MB` |
| `piism scan` (CSV) | 1,000,000 | 66.7 MB | `9.23s` | `108,363 rows/s` | `31.6 MB` |
| `piism scan` (Parquet) | 1,000,000 | 64.8 MB | `10.61s` | `94,227 rows/s` | `39.1 MB` |
| `piism mask --mode hmac` (Parquet) | 1,000,000 | 64.8 MB | `10.18s` | `98,278 rows/s` | `29.1 MB` |

Full benchmark methodology, Go microbenchmark allocations (`B/op`), Parquet 50K row-group size/read measurements, HTTP Range/ETag tests, fuzz runs, and the 200-case synthetic baseline dataset are documented in [docs/BENCHMARKS.md](docs/BENCHMARKS.md) and [docs/eval/](docs/eval/).

## Limitations

- `HMAC-SHA256` masking is pseudonymization, not anonymization. Under GDPR Art. 4(5) and Egypt PDPL (Law 151/2020), masked records remain personal data for as long as the secret key exists.
- Plain Arabic or English names and street addresses inside unstructured free text are not detected (no ML or NER models are bundled). `--auto-kyc` and `auto_force_kyc_columns` match column header names only (`customer_name`, `street_address`, `date_of_birth`, `اسم_العميل`, `العنوان`); pair with an NER tool if free-text names must be redacted.
- Masked tokens are prefixed strings (`36-47` chars), not format-preserving numbers. Fixed-width `CHAR`/`VARCHAR` or numeric columns need schema changes before loading masked data.
- `PII001` checks Luhn plus the card networks listed above. Proprietary domestic BIN ranges outside that list will not match unless added under `custom_rules`.
- `--sample N` reads only the first `N` rows per file or table; a clean sample does not guarantee the remainder of the file has no PII.
- Uncompressed remote Parquet files use HTTP `206 Range` requests with `If-Match`/`ETag` checks (saving bandwidth during `--sample`, while full scans still read most or all row-group data). Gzipped remote Parquet (`.parquet.gz`) is buffered in memory.
- CI integration tests run against pinned emulator containers (`postgres:16.6-alpine`, `rustfs:1.0.3`, `fake-gcs-server:1.52`, `azurite:3.34.0`), not hosted production cloud accounts.

## License

MIT. See [LICENSE](LICENSE).
