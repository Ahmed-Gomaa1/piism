<p align="left">
  <img src="docs/assets/logo.svg" alt="piism logo" width="44" height="44" align="absmiddle" />
  <strong style="font-size: 2rem;"> piism</strong>
</p>

[![CI](https://github.com/Ahmed-Gomaa1/piism/actions/workflows/ci.yml/badge.svg)](https://github.com/Ahmed-Gomaa1/piism/actions/workflows/ci.yml)
[![Go 1.26+](https://img.shields.io/badge/Go-1.26+-00ADD8.svg)](https://go.dev/)
[![Pure Go Static Binary](https://img.shields.io/badge/binary-static%20single%20file-10b981.svg)](Dockerfile)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Offline-first pure-Go CLI for banking & MENA/EU PII discovery, compliance auditing, and join-safe pseudonymization across Parquet, CSV, JSONL, Cloud Storage (`s3://`, `gs://`, `az://`), PostgreSQL, SQL Server, and Oracle.**

*Single static Linux/macOS/Windows binary (`CGO_ENABLED=0`) · Air-gapped capable · Eastern Arabic (`٠-٩`) & Persian (`۰-۹`) numerals · HTTP Range cloud Parquet · Smart KYC suggestions · Compliance HTML/Markdown reports.*

![piism terminal scan and join-safe mask demo](docs/assets/terminal-demo.svg)

---

## Why `piism`?

| Banking / Data Engineering Problem | How `piism` Handles It |
| :--- | :--- |
| **Plain `MD5` / `SHA256` fails privacy** — GPUs reverse phones & National IDs in `<1s`. | Keyed **128-bit `HMAC-SHA256` (`--mode hmac`)** via env-only secret key (`--key-env PIISM_KEY`) + `--key-id` rotation tags, or **fixed-width `--mode fpe`** for legacy `CHAR(14)` / `VARCHAR(16)` columns. |
| **Random masking breaks `JOIN`s** across Parquet, CSV, and database tables. | **Canonicalized deterministic tokens:** `Ahmed@NBK.com`/`ahmed@nbk.com`, `+20 10-1234-5678`/`01012345678`/`٠١٠١٢٣٤٥٦٧٨`, Egyptian NIDs in ASCII or Arabic/Persian digits (`٣٠١...`/`۳۰۱...`), and `force_mask_columns` (`customer_name` vs `buyer_name`) produce identical tokens. |
| **Banking data lives in SQL Server, Oracle, Postgres & Parquet.** | Pure-Go read-only scanning for **PostgreSQL**, **SQL Server (`sqlserver://`)**, **Oracle (`oracle://`)**, **Cloud Parquet (HTTP 206 Range + `ETag`)**, plus **PostgreSQL table-to-table masking** and `--sample N` dev/staging subsetting. |
| **Audit teams need inventories & KYC column coverage.** | `piism scan --report-md audit.md --report-html audit.html`, `piism init --from-scan <target>`, and `--auto-kyc` (English & Arabic KYC column heuristics: `customer_name`, `اسم_العميل`, `العنوان`, `date_of_birth`). |

---

## Quickstart

```bash
# Install with Go (or download a static binary from Releases)
go install github.com/Ahmed-Gomaa1/piism/cmd/piism@latest

# 1. Scan local folders, Parquet, .gz archives, or generate Markdown/HTML compliance reports
piism scan --report-md audit.md --report-html audit.html examples/
piism scan --sample 1000 s3://my-bucket/staging/users.parquet

# 2. Read-only scan across PostgreSQL, Microsoft SQL Server, or Oracle (0 CGO / no Instant Client)
piism scan --sample 500 postgres://ro:pass@host:5432/core
piism scan --sample 500 --table dbo.customers sqlserver://ro:pass@host:1433?database=core
piism scan --sample 500 oracle://ro:pass@host:1521/ORCLPDB1

# 3. Auto-generate piism.yaml from a real scan (suggests English/Arabic KYC force_mask_columns)
piism init --from-scan data/customers.parquet -o piism.yaml

# 4. Pseudonymize Parquet/CSV (128-bit HMAC + key-rotation tag + auto-KYC + subsetting)
export PIISM_KEY="your-staging-hmac-secret-key"
piism mask --mode hmac --key-id k2 --auto-kyc -o safe.parquet data/customers.parquet

# 5. Fixed-width legacy schema mode (--mode fpe) or dev/staging subsetting (--sample N)
piism mask --mode fpe --sample 5000 -o legacy_subset.csv prod_customers.csv

# 6. PostgreSQL table-to-table masking (creates/writes separate target table; never mutates source)
piism mask --mode hmac --table public.customers --out-table public.customers_safe postgres://user:pass@host/db
```

> **Token Modes & Key Rotation:**
> - **Default `--mode hmac` (recommended):** 128-bit prefixed string tokens (`36–47` chars: `NID_<32hex>` = 36, `CARD_`/`IBAN_` = 37, `PHONE_` = 38, `u_<32hex>@anon.invalid` = 47; collision risk `< 1.5 × 10⁻²⁵` at 10M distinct values). Widen fixed-width SQL columns (`CHAR(14)` / `VARCHAR(20)`) to `VARCHAR(64)`.
> - **Legacy `--mode fpe`:** Preserves exact widths (`14`-digit NID starting with `9`, `16`-digit non-Luhn Card starting with `99`, `11`-digit `019` EG mobile, `11`-char `9xx-xx-xxxx` SSN, `31`-char email) at the mathematical trade-off of lower entropy (`~43–46` bits vs `128` bits).
> - **Env-only keys & rotation (`--key-id`):** Secret keys are read only from env vars (`--key-env PIISM_KEY`; legacy `PIISM_SALT` / `--salt-env` aliases supported). Pass `--key-id k2` to embed a rotation tag (`CARD_k2_<32hex>`) and re-mask joined tables together when rotating keys.

---

## Architecture & Measured Performance

![piism streaming architecture](docs/assets/architecture.svg)

Median across 3 CLI runs on `Intel Core i7-7820HQ @ 2.90 GHz` (4-column synthetic banking datasets, all 14 rules active):

| CLI Workload | Rows | Input Size | Median Time | Median Throughput | Median OS Peak RAM |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `piism scan` (CSV) | 100,000 | 6.7 MB | `0.86s` | `115,768 rows/s` | `16.4 MB` |
| `piism scan` (CSV) | 1,000,000 | 66.7 MB | `9.23s` | `108,363 rows/s` | `31.6 MB` |
| `piism scan` (Parquet) | 1,000,000 | 64.8 MB | `10.61s` | `94,227 rows/s` | `39.1 MB` |
| `piism mask --mode hmac` (Parquet) | 1,000,000 | 64.8 MB | `10.18s` | `98,278 rows/s` | `29.1 MB` |

Full benchmark methodology (`BenchmarkScan100KRows` `B/op`, Parquet 50K row-group size/read trade-off, HTTP Range & `ETag` tests, `FuzzPreCheckLossless`, and the `v0.6.0` vs `v0.7.0+` synthetic baseline delta) lives in **[docs/BENCHMARKS.md](docs/BENCHMARKS.md)** and **[docs/eval/](docs/eval/)**.

---

## 14 Built-in Rules + Custom YAML Rules (`piism rules`)

Filter anytime with `--only PII001,PII002`, `--exclude PII014`, or a team `piism.yaml` policy.

| Category | Rules | Precision Guard |
| :--- | :--- | :--- |
| **Financial (PCI-DSS / Banking)** | `PII001` Card PAN (ASCII, `٠-٩`, `۰-۹`) · `PII002` IBAN (25 EU/UK/MENA countries) · `PII011` SWIFT/BIC | ISO 7812 IIN/BIN (incl. Egypt Meeza `5078`, Saudi Mada `9682`) + Luhn · ISO 7064 MOD-97 · ISO country + branch |
| **Personal Data (GDPR / Egypt Law 151)** | `PII003` Email · `PII004` Egyptian NID (ASCII, `٠-٩`, `۰-۹`) · `PII005` Phone (ASCII, `٠-٩`, `۰-۹`) · `PII009` UK NINO · `PII010` US SSN · `PII014` Public IPv4 | Skips `.invalid` · real DOB + gov codes · E.164 + Arabic/Persian digit canonicalization · HMRC/SSA rules · skips LAN/loopback/doc IPs |
| **Secrets & Credentials** | `PII006` AWS Keys · `PII007` JWT Tokens · `PII008` Stripe/GitHub/Google Keys · `PII012` Private Keys · `PII013` DB Connection URIs | Shannon Entropy + placeholder password filter |
| **Custom Org Rules & Smart KYC (`piism.yaml`)** | Internal IDs (e.g., `BANK001` CIF), `ignore_columns`, `ignore_patterns`, `force_mask_columns`, `auto_force_kyc_columns` (EN/AR names, addresses, DOB), `fail_on_categories` | Validated at startup with custom 128-bit HMAC prefixes |

---

## Limitations & Compliance Notes

- **Pseudonymization, not Anonymization:** Keyed `HMAC-SHA256` and `--mode fpe` outputs remain regulated personal data under **GDPR Art. 4(5)** and **Egypt PDPL (Law 151/2020)** while the secret key exists. Store keys outside masked datasets with strict access control.
- **No ML / NER for Free-Text Names & Addresses:** Plain Arabic or English customer names and street addresses in unstructured prose are **not** auto-detected. Use `--auto-kyc` / `force_mask_columns` for structured name/address columns or pair with an NER engine for free text.
- **Mode Trade-Off (`hmac` vs `fpe`):** `--mode hmac` produces non-format-preserving `36–47` char strings with 128-bit collision resistance; `--mode fpe` preserves legacy fixed column widths (`CHAR(14)` / `VARCHAR(16)`) with lower entropy (`~43–46` bits, suitable for smaller/medium tables where schema changes are blocked).
- **Payment Card BIN Scope (`PII001`):** Validates Luhn + major ISO/IEC 7812 networks + Egypt Meeza (`5078xx`) + Saudi Mada (`9682xx`). Other proprietary domestic BIN ranges require a `custom_rules` entry in `piism.yaml`.
- **`--sample N` Inspects Head Rows Only:** A clean sample of the first `N` rows does not guarantee rows `N+1..end` are leak-free.
- **Cloud & Database Test Scope:** Uncompressed remote Parquet streams via HTTP `206 Range` requests with `If-Match`/`ETag` overwrite protection (avoiding full downloads during `--sample`, while full scans read most/all row-group data); gzipped remote Parquet (`.parquet.gz`) buffers in memory. CI runs live pinned containers for **PostgreSQL 16.6** (scan + table-to-table masking), **RustFS 1.0.3 (S3)**, **`fake-gcs-server:1.52` (GCS)**, and **Azurite 3.34.0 (Azure Blob)**; **SQL Server** and **Oracle** pure-Go drivers are tested via mock `database/sql/driver` integration tests in CI.

---

<details>
<summary><strong>Click to expand: <code>piism.yaml</code> Example, Air-Gapped Docker (<code>FROM scratch</code>) &amp; GitHub Actions SARIF</strong></summary>

### Example `piism.yaml` (`piism init --from-scan data/`)
```yaml
fail_on_categories: [FINANCIAL, SECRET]   # Warn on PII, fail CI on Financial/Secret leaks
auto_force_kyc_columns: true              # Auto-pseudonymize EN/AR name, address & DOB columns
ignore_columns: [merchant_support_email, "*_hash"]
ignore_patterns: ["*@company.internal"]
force_mask_columns: [customer_name, buyer_name, اسم_العميل]
custom_rules:
  - id: BANK001
    name: bank-cif-number
    category: FINANCIAL
    pattern: '\bCIF-\d{8}\b'
    mask_prefix: "CIF_"
```

### Run inside an air-gapped Docker container (`FROM scratch`, `--network=none`)
```bash
docker build -t piism .
docker run --rm --network=none -v "$PWD:/data:ro" piism scan /data
```

### Add a GDPR / Secret Gate to GitHub Actions (with SARIF upload)
```yaml
- name: Scan data fixtures for PII & secrets
  run: |
    go install github.com/Ahmed-Gomaa1/piism/cmd/piism@latest
    piism scan --sarif ./data > piism.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: piism.sarif
```

</details>

---

## License

MIT — see [LICENSE](LICENSE).
