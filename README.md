<p align="left">
  <img src="docs/assets/logo.svg" alt="piism logo" width="44" height="44" align="absmiddle" />
  <strong style="font-size: 2rem;"> piism</strong>
</p>

[![CI](https://github.com/Ahmed-Gomaa1/piism/actions/workflows/ci.yml/badge.svg)](https://github.com/Ahmed-Gomaa1/piism/actions/workflows/ci.yml)
[![Go 1.26+](https://img.shields.io/badge/Go-1.26+-00ADD8.svg)](https://go.dev/)
[![Pure Go Static Binary](https://img.shields.io/badge/binary-static%20single%20file-10b981.svg)](Dockerfile)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Offline-first pure-Go CLI for banking & MENA/EU PII discovery and join-safe 128-bit `HMAC-SHA256` pseudonymization across Parquet, CSV, JSONL, Cloud Storage (`s3://`, `gs://`, `az://`), and PostgreSQL.**

*Built for air-gapped & regulated data pipelines (GDPR · PCI-DSS · Egypt PDPL Law 151/2020) · Single static Linux/macOS/Windows binary · Bounded streaming memory · `piism.yaml` governance policies.*

![piism terminal scan and join-safe mask demo](docs/assets/terminal-demo.svg)

---

## Why `piism`?

| The Real Problem | How `piism` Solves It |
| :--- | :--- |
| **Plain `MD5(email)` / `SHA256(nid)` breaks privacy** — GPUs reverse phones & National IDs in `<1s`. | Keyed **128-bit `HMAC-SHA256` pseudonymization** via env-only secret key (`--key-env PIISM_KEY`) — irreversible without the key, with collision risk `< 1.5 × 10⁻²⁵` at 10M distinct values. |
| **Random masking breaks `JOIN`s** across Parquet and CSV tables. | **Canonicalized deterministic tokens:** `Ahmed@NBK.com` / `ahmed@nbk.com`, `+20 10-1234-5678` / `01012345678`, spaced vs compact IBANs, and `force_mask_columns` (`customer_name` vs `buyer_name`) produce identical 128-bit tokens. |
| **PII hides in free-text notes & nested structures** (`SWIFT` fields, JSON, `LIST<string>`). | **Surgical span replacement:** masks only verified PII spans while preserving Parquet schemas (`DATE`, `TIMESTAMP`, `DECIMAL(12,2)`, `DECIMAL(38,2)`, `UUID`, `NULL`, Structs, `LIST<string>`) and JSON syntax. |
| **Regex-only scanners flood CI with false positives** on order & batch IDs. | **3-stage detection (fuzz-verified lossless pre-filter → regex → math guard):** ISO 7812 IIN/BIN + Luhn (incl. Egypt Meeza `5078` & Saudi Mada `9682`), ISO 7064 MOD-97 (25 EU/UK/MENA IBANs), Egyptian NID calendar + governorate checks, HMRC/SSA rules, and Shannon Entropy. |

---

## Quickstart

```bash
# Install with Go (or grab a single Linux/macOS/Windows binary from Releases)
go install github.com/Ahmed-Gomaa1/piism/cmd/piism@latest

# 1. Scan local folders, Parquet, .gz archives, or stdin (exits 1 on leak for CI)
piism scan examples/
piism scan --sample 1000 data/customers.parquet

# 2. Pseudonymize Parquet or CSV with join-safe 128-bit HMAC-SHA256 (preserves Parquet types!)
export PIISM_KEY="your-staging-hmac-secret-key"
piism mask --mode hmac -o safe.parquet data/customers.parquet

# 3. Sample Cloud Storage (S3 SigV4 / GCS / Azure Blob) or read-only PostgreSQL
piism scan --sample 500 s3://my-bucket/staging/users.parquet
piism scan --sample 500 --table public.customers postgres://ro_user:pass@host:5432/db

# 4. Scaffold piism.yaml (custom org rules, allowlists, force_mask_columns, fail_on_categories)
piism init
```

> **Breaking Changes in `v0.6.0`:**
> 1. **Tokens changed from 40/48-bit to 128-bit (32 hex chars)**, Egyptian phone numbers now canonicalize to `+201...`, and `force_mask_columns` uses a column-independent domain. **Datasets masked with `v0.5.0` will NOT `JOIN` with datasets masked by `v0.6.0`** — re-mask all joined tables together on `v0.6.0`.
> 2. **Downstream column lengths:** 128-bit tokens are `36–47` characters long (`NID_<32hex>` = 36, `CARD_<32hex>` / `IBAN_<32hex>` = 37, `PHONE_<32hex>` = 38, `u_<32hex>@anon.invalid` = 47). Widen fixed-width SQL columns (e.g. `CHAR(14)` / `VARCHAR(20)`) to at least `VARCHAR(64)` before loading masked data.
> 3. **Secret keys are env-only:** Inline CLI key flags (`--key` / `--salt`) were removed so keys never appear in shell history or process listings (`ps`). Pass keys via `--key-env PIISM_KEY` (legacy `PIISM_SALT` / `--salt-env` env vars remain supported as aliases).

---

## How It Works

![piism streaming architecture](docs/assets/architecture.svg)

---

## Verified Median Benchmarks, Peak RAM & Test Evidence

All measurements below report the **median across repeated runs** on **`Intel Core i7-7820HQ @ 2.90 GHz`** (Windows x64, Go 1.27, single-file runs with all 14 built-in rules enabled, 4-column synthetic banking CSV & Parquet datasets with 2% PII density):

| Workload | Runs | Rows | File Size | Median Time | Median Throughput | Median OS Peak RAM |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: |
| `go test -bench=BenchmarkScan100KRows` | 5 | 100,000 | — | `0.62s` | **`~161,500 rows/s`** | `47.4 MB` allocs/op |
| `piism scan` (CSV) | 3 | 100,000 | 6.7 MB | `1.05s` | `95,285 rows/s` | `16.4 MB` |
| `piism mask --mode hmac` (CSV) | 3 | 100,000 | 6.7 MB | `1.00s` | `100,074 rows/s` | `15.4 MB` |
| `piism scan` (Parquet) | 3 | 100,000 | 6.5 MB | `1.05s` | `95,359 rows/s` | `18.7 MB` |
| `piism mask --mode hmac` (Parquet) | 3 | 100,000 | 6.5 MB | `0.91s` | `109,733 rows/s` | `26.9 MB` |
| `piism scan` (CSV) | 3 | 1,000,000 | 66.7 MB | `9.60s` | `104,185 rows/s` | `33.9 MB` |
| `piism scan` (Parquet) | 3 | 1,000,000 | 64.8 MB | `10.30s` | `97,044 rows/s` | `39.2 MB` |
| `piism mask --mode hmac` (Parquet) | 3 | 1,000,000 | 64.8 MB | `8.69s` | `115,030 rows/s` | **`29.1 MB`** |

- **Parquet 50K Row-Group Trade-Off (1M rows):** Bounding writer row groups to `50,000` rows reduced `mask 1M Parquet` OS Peak RAM from `175.8 MB` to **`29.1 MB`** while keeping output file size (`64.80 MB` input → **`65.97 MB`** masked, `+1.8%` from 128-bit tokens) and PyArrow full-table read speed (`0.082s` → **`0.089s`** median across 3 reads) virtually unchanged.
- **Lossless Pre-Filter Fuzz Verification (`FuzzPreCheckLossless`):** `go test -fuzz=FuzzPreCheckLossless -fuzztime=10s ./internal/detector` executed **75,154 mutated inputs** across 8 workers comparing `preCheck`-enabled scanning against unconditional 14-regex scanning with **0 divergences**.
- **Synthetic Banking Regression Suite (`TestBankingSyntheticRegressionSuite`):** 52 synthetic Egyptian/MENA/EU banking regression fixtures (27 positive leaks incl. Egypt Meeza `5078`, Saudi Mada `9682`, Egyptian NID, IBAN, SWIFT, phones, secrets + 25 hard negatives) pass with `0` regressions. *(This is an internal regression test suite, not a real-world production precision/recall benchmark.)*
- **Parquet Schema Preservation (`TestParquetRichSchemaPreservationAndCrossFormatJoin` + PyArrow verification):** Confirmed exact preservation of `INT64`, `DATE`, `TIMESTAMP(us, UTC)`, `DECIMAL(12,2)`, `DECIMAL(38,2)` (`FixedLenByteArray`), `UUID`, `NULL` values, Nested Structs, and `LIST<string>`.

---

## 14 Built-in Rules + Custom YAML Rules (`piism rules`)

Filter anytime with `--only PII001,PII002`, `--exclude PII014`, or a team `piism.yaml` policy.

| Category | Rules | Precision Guard |
| :--- | :--- | :--- |
| **Financial (PCI-DSS / Banking)** | `PII001` Credit/Debit Card PAN · `PII002` IBAN (25 EU/UK/MENA countries) · `PII011` SWIFT/BIC | ISO 7812 IIN/BIN (incl. Egypt Meeza `5078` & Saudi Mada `9682`) + Luhn · ISO 7064 MOD-97 · ISO country + branch check |
| **Personal Data (GDPR / Egypt Law 151)** | `PII003` Email · `PII004` Egyptian National ID · `PII005` Phone (EU/UK/MENA) · `PII009` UK NINO · `PII010` US SSN · `PII014` Public IPv4 | Skips `.invalid` · real DOB + gov codes (beats 14-digit PAN) · E.164/local mobile canonicalization · HMRC/SSA rules · ignores LAN/loopback/doc IPs |
| **Secrets & Credentials** | `PII006` AWS Keys · `PII007` JWT Tokens · `PII008` Stripe/GitHub/Google Keys · `PII012` Private Keys · `PII013` DB Connection URIs | Shannon Entropy + placeholder/dummy password filter |
| **Custom Org Rules (`piism.yaml`)** | Add internal IDs (e.g., `BANK001` CIF numbers), `ignore_columns`, `ignore_patterns`, `force_mask_columns`, and `fail_on_categories` | Validated at startup with custom 128-bit HMAC prefixes |

---

## Limitations & Compliance Notes

- **Pseudonymization, not Anonymization:** `HMAC-SHA256` with a secret key is **deterministic pseudonymization**. Under **GDPR Art. 4(5)** and **Egypt PDPL (Law 151/2020)**, pseudonymized outputs remain regulated personal data as long as the secret key exists. Store keys separately from masked datasets and apply key access controls / rotation policies.
- **No ML / NER for Free-Text Names or Addresses:** `piism` uses deterministic pattern + mathematical validation rather than NLP/NER models. Plain Arabic or English customer names and street addresses inside free-text prose are **not** auto-detected — configure structured name/address columns under `force_mask_columns` in `piism.yaml`.
- **Payment Card BIN/IIN Scope (`PII001`):** To avoid flagging random 14–19 digit batch IDs, `PII001` validates Luhn + major ISO/IEC 7812 networks (Visa, Mastercard, Amex, Discover, UnionPay, JCB, Diners Club, Maestro) plus Egypt Meeza (`5078xx`) and Saudi Mada (`9682xx`). Proprietary domestic card schemes outside these prefixes will not match `PII001` unless added via `custom_rules` in `piism.yaml`.
- **`--sample N` Is a Partial Inspection:** Passing `--sample 1000` inspects only the first 1,000 rows for fast smoke checks; a clean sample does **not** prove rows `1001..end` are leak-free.
- **Memory Scaling by Input Format:** Local CSV, JSONL, and text stream row-by-row (`~15–34 MB` median Peak RAM on 1M rows). Local Parquet memory scales with row-group size (`~29–39 MB` median Peak RAM using 50K-row writer flushing). Remote cloud Parquet objects (`s3://`, `gs://`, `az://`) are currently buffered in memory to read the Parquet footer.
- **Cloud & PostgreSQL Test Scope:** S3 SigV4, GCS, Azure Blob, and PostgreSQL read-only adapters are verified via in-process HTTP and PostgreSQL v3 wire-protocol integration tests in CI rather than live cloud/database accounts.

---

<details>
<summary><strong>Click to expand: <code>piism.yaml</code> Example, Air-Gapped Docker (<code>FROM scratch</code>) &amp; GitHub Actions SARIF</strong></summary>

### Example `piism.yaml` (`piism init`)
```yaml
fail_on_categories: [FINANCIAL, SECRET]   # Warn on PII, fail CI on Financial/Secret leaks
ignore_columns: [merchant_support_email, "*_hash"]
ignore_patterns: ["*@company.internal"]
force_mask_columns: [customer_name, buyer_name, full_name]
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
