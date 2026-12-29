<p align="left">
  <img src="docs/assets/logo.svg" alt="piism" width="36" height="36" align="absmiddle" />
  <strong style="font-size: 1.75rem;"> piism</strong>
</p>

[![CI](https://github.com/Ahmed-Gomaa1/piism/actions/workflows/ci.yml/badge.svg)](https://github.com/Ahmed-Gomaa1/piism/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8.svg)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

`piism` is a Go CLI for scanning Parquet, CSV, JSONL, cloud storage (`s3://`, `gs://`, `az://`), and PostgreSQL for PII and hardcoded credentials, and pseudonymizing matches with deterministic 128-bit `HMAC-SHA256` so cross-table `JOIN`s continue to match.

It compiles to a single static binary with no external runtime dependencies and runs offline. Alongside standard GDPR and PCI-DSS checks, it includes regional validators for Egypt and MENA banking data: Egyptian National IDs, Meeza (`5078`) and Mada (`9682`) cards, 25-country IBANs, and Eastern Arabic (`٠-٩`) / Persian (`۰-۹`) numerals.

## Install

```bash
go install github.com/Ahmed-Gomaa1/piism/cmd/piism@latest
```

Prebuilt static binaries for Linux, macOS, and Windows are attached to [Releases](https://github.com/Ahmed-Gomaa1/piism/releases).

To run inside an air-gapped container (`FROM scratch`):

```bash
docker build -t piism .
docker run --rm --network=none -v "$PWD:/data:ro" piism scan /data
```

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

### Pseudonymize data (`mask`)

HMAC keys are read from environment variables only (`PIISM_KEY` by default; `PIISM_SALT` and `--salt-env` are kept as backwards-compatible aliases). Inline key flags are intentionally omitted so keys do not end up in shell history or process listings.

```bash
export PIISM_KEY="your-staging-secret-key"

# Mask Parquet while preserving non-string types (INT64, DATE, TIMESTAMP, DECIMAL, UUID, NULL, Struct, LIST)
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

## Deterministic masking and join behavior

Before computing `HMAC-SHA256`, `piism` normalizes formatting differences so matching keys across separate CSV and Parquet files hash to the same 128-bit token:

- Emails are lowercased (`Ahmed@NBK.com` and `ahmed@nbk.com` -> same `u_<32hex>@anon.invalid`).
- Cards, IBANs, and UK NINOs strip spaces and hyphens.
- Eastern Arabic (`٠-٩`) and Persian (`۰-۹`) digits normalize to ASCII (`٣٠١٠٥١٥٠١٠١٢٣٤` and `30105150101234` -> same `NID_<32hex>`).
- Local Egyptian mobiles (`01012345678`, `010-1234-5678`, `٠١٠١٢٣٤٥٦٧٨`, `002010...`) normalize to `+201012345678`.
- `force_mask_columns` hashes under a column-independent domain, so `users.customer_name` and `orders.buyer_name` produce the same `FIELD_<32hex>` token.

Tokens are 36 to 47 characters long (`NID_<32hex>` = 36, `CARD_`/`IBAN_` = 37, `PHONE_` = 38, `u_<32hex>@anon.invalid` = 47). Downstream fixed-width columns such as `CHAR(14)` or `VARCHAR(20)` must be widened to at least `VARCHAR(64)`.

> Upgrading from `v0.5.0`: `v0.6.0+` switched from 40/48-bit tokens to 128-bit tokens and unified phone/force-mask canonicalization. Datasets masked with `v0.5.0` will not join with `v0.6.0+`. Similarly, rotating `PIISM_KEY` intentionally produces new digests, so joined tables must be re-masked together under the new key.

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

## Architecture

Data flows through five decoupled layers with no shared mutable state across workers:

```text
cmd/piism          CLI parsing, env-only key loading (PIISM_KEY), exit codes (0/1/2)
    │
    ▼
internal/source    Local files, Postgres (read-only), S3/GCS/Azure (HTTP 206 Range + ETag)
internal/reader    Unified Stream interface (CSV ReuseRecord, JSONL >64KB, Parquet row groups)
    │
    ▼
internal/engine    Bounded goroutine worker pool, .gz streaming, piism.yaml policy & --sample
    │
    ▼
internal/detector  Arabic/Persian digit map -> O(1) fuzz-verified preCheck -> regex + math guards
    │
    ├──► internal/report   SARIF 2.1.0, Markdown & offline HTML compliance reports
    └──► internal/masker   Canonicalize -> 128-bit HMAC-SHA256 -> surgical UTF-8 / Parquet 50K RG write
```

| Package | Responsibility |
| :--- | :--- |
| `cmd/piism` | Subcommands (`scan`, `mask`, `init`, `rules`, `version`) and flag handling |
| `internal/source` | Pure-Go AWS SigV4, GCS, Azure Blob, HTTP Range `io.ReaderAt`, and read-only Postgres sampler |
| `internal/reader` | Streaming row readers (`CSV`, nested `JSONL`, `Text`, schema-aware `Parquet`) |
| `internal/engine` | Concurrent file worker pool, column header capture, deterministic report sorting |
| `internal/detector` | 14 built-in rules, stack-allocated Luhn/IBAN validators, Arabic/Persian digit offset mapping |
| `internal/masker` | Join-safe canonicalization, 128-bit HMAC pseudonymization, schema-preserving Parquet writer |
| `internal/config` | `piism.yaml` loader, custom regex compilation, English/Arabic KYC column-name heuristics |
| `internal/report` | SARIF 2.1.0 and XSS-escaped HTML/Markdown compliance audit generators |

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
