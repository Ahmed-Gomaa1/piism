<p align="left">
  <img src="docs/assets/logo.svg" alt="piism logo" width="44" height="44" align="absmiddle" />
  <strong style="font-size: 2rem;"> piism</strong>
</p>

[![CI](https://github.com/Ahmed-Gomaa1/piism/actions/workflows/ci.yml/badge.svg)](https://github.com/Ahmed-Gomaa1/piism/actions/workflows/ci.yml)
[![Go 1.26+](https://img.shields.io/badge/Go-1.26+-00ADD8.svg)](https://go.dev/)
[![Pure Go Static Binary](https://img.shields.io/badge/binary-static%20single%20file-10b981.svg)](Dockerfile)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Offline-first Go CLI for banking & MENA/EU PII scanning and join-safe 128-bit `HMAC-SHA256` pseudonymization across Parquet, CSV, JSONL, Cloud Storage (`s3://`, `gs://`, `az://`), and PostgreSQL.**

*Single static Linux/macOS/Windows binary · Air-gapped capable · Eastern Arabic (`٠-٩`) & Persian (`۰-۹`) numerals · HTTP Range cloud Parquet · Compliance HTML/Markdown reports · `piism init --from-scan`.*

![piism terminal scan and join-safe mask demo](docs/assets/terminal-demo.svg)

---

## Why `piism`?

| Problem | How `piism` Handles It |
| :--- | :--- |
| **Plain `MD5` / `SHA256` fails privacy** — GPUs reverse phones & National IDs in `<1s`. | Keyed **128-bit `HMAC-SHA256` pseudonymization** using an env-only secret key (`--key-env PIISM_KEY`) — collision risk `< 1.5 × 10⁻²⁵` at 10M distinct values. |
| **Random masking breaks `JOIN`s** across Parquet and CSV tables. | **Canonicalized deterministic tokens:** `Ahmed@NBK.com`/`ahmed@nbk.com`, `+20 10-1234-5678`/`01012345678`/`٠١٠١٢٣٤٥٦٧٨`, Egyptian NIDs in ASCII or Arabic digits (`٣٠١...`), and `force_mask_columns` (`customer_name` vs `buyer_name`) produce identical 128-bit tokens. |
| **PII hides in free-text notes & nested Parquet/JSON.** | **Surgical UTF-8 span replacement:** masks only verified tokens while preserving Parquet types (`INT64`, `DATE`, `TIMESTAMP`, `DECIMAL(12,2)`, `DECIMAL(38,2)`, `UUID`, `NULL`, Structs, `LIST<string>`) and JSON syntax. |
| **Regex-only scanners flood CI with false positives.** | **3-stage detection (fuzz-verified pre-filter → regex → math guard):** ISO 7812 IIN/BIN + Luhn (incl. Egypt Meeza `5078` & Saudi Mada `9682`), ISO 7064 MOD-97 (25 EU/UK/MENA IBANs), Egyptian NID DOB+governorate checks, HMRC/SSA rules, and Shannon Entropy. |

---

## Quickstart

```bash
# Install with Go (or download a static binary from Releases)
go install github.com/Ahmed-Gomaa1/piism/cmd/piism@latest

# 1. Scan local folders, Parquet, .gz archives, or generate Markdown/HTML compliance audit reports
piism scan --report-md audit.md --report-html audit.html examples/
piism scan --sample 1000 data/customers.parquet

# 2. Auto-generate piism.yaml from a real scan (suggests English/Arabic KYC name/address columns)
piism init --from-scan data/customers.parquet -o piism.yaml

# 3. Pseudonymize Parquet or CSV with join-safe 128-bit HMAC-SHA256 (+ --auto-kyc for name/address cols)
export PIISM_KEY="your-staging-hmac-secret-key"
piism mask --mode hmac --auto-kyc -o safe.parquet data/customers.parquet

# 4. Sample Cloud Storage (HTTP Range for Parquet on S3/GCS/Azure) or read-only PostgreSQL
piism scan --sample 500 s3://my-bucket/staging/users.parquet
piism scan --sample 500 --table public.customers postgres://ro_user:pass@host:5432/db
```

> **Breaking Changes (`v0.6.0+`) & Key Rotation:**
> - **Incompatible with `v0.5.0` tokens:** 128-bit tokens (`36–47` chars: `NID_<32hex>` = 36, `CARD_`/`IBAN_` = 37, `PHONE_` = 38, `u_<32hex>@anon.invalid` = 47) do not `JOIN` with `v0.5.0` outputs. Widen fixed-width downstream columns (`CHAR(14)` / `VARCHAR(20)`) to `VARCHAR(64)`.
> - **Env-only keys & rotation:** Inline `--key`/`--salt` CLI flags are not supported (pass `--key-env PIISM_KEY`; legacy `PIISM_SALT` / `--salt-env` env vars remain supported). Rotating `PIISM_KEY` intentionally changes all digests — re-mask all joined tables together under the new key.

---

## Architecture & Measured Performance

![piism streaming architecture](docs/assets/architecture.svg)

Median across 3 CLI runs of `piism v0.7.0` on `Intel Core i7-7820HQ @ 2.90 GHz` (4-column synthetic banking datasets, all 14 rules active):

| CLI Workload (`v0.7.0`) | Rows | Input Size | Median Time | Median Throughput | Median OS Peak RAM |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `piism scan` (CSV) | 100,000 | 6.7 MB | `0.86s` | `115,768 rows/s` | `16.4 MB` |
| `piism scan` (CSV) | 1,000,000 | 66.7 MB | `9.23s` | `108,363 rows/s` | `31.6 MB` |
| `piism scan` (Parquet) | 1,000,000 | 64.8 MB | `10.61s` | `94,227 rows/s` | `39.1 MB` |
| `piism mask --mode hmac` (Parquet) | 1,000,000 | 64.8 MB | `10.18s` | `98,278 rows/s` | `29.1 MB` |

Full benchmark methodology (`BenchmarkScan100KRows` `B/op`, Parquet 50K row-group size/read trade-off, HTTP Range & `ETag` tests, `FuzzPreCheckLossless`, and the `v0.6.0` vs `v0.7.0` synthetic baseline delta) lives in **[docs/BENCHMARKS.md](docs/BENCHMARKS.md)** and **[docs/eval/](docs/eval/)**.

---

## 14 Built-in Rules + Custom YAML Rules (`piism rules`)

Filter anytime with `--only PII001,PII002`, `--exclude PII014`, or a team `piism.yaml` policy.

| Category | Rules | Precision Guard |
| :--- | :--- | :--- |
| **Financial (PCI-DSS / Banking)** | `PII001` Card PAN (ASCII & `٠-٩`) · `PII002` IBAN (25 EU/UK/MENA countries) · `PII011` SWIFT/BIC | ISO 7812 IIN/BIN (incl. Egypt Meeza `5078`, Saudi Mada `9682`) + Luhn · ISO 7064 MOD-97 · ISO country + branch |
| **Personal Data (GDPR / Egypt Law 151)** | `PII003` Email · `PII004` Egyptian NID (ASCII & `٠-٩`) · `PII005` Phone (ASCII & `٠-٩`) · `PII009` UK NINO · `PII010` US SSN · `PII014` Public IPv4 | Skips `.invalid` · real DOB + gov codes · E.164 + Arabic-digit canonicalization · HMRC/SSA rules · skips LAN/loopback/doc IPs |
| **Secrets & Credentials** | `PII006` AWS Keys · `PII007` JWT Tokens · `PII008` Stripe/GitHub/Google Keys · `PII012` Private Keys · `PII013` DB Connection URIs | Shannon Entropy + placeholder password filter |
| **Custom Org Rules & KYC Column Heuristics (`piism.yaml`)** | Internal IDs (e.g., `BANK001` CIF), `ignore_columns`, `ignore_patterns`, `force_mask_columns`, `auto_force_kyc_columns` (EN/AR column-name matching for names/addresses/DOB), `fail_on_categories` | Validated at startup with custom 128-bit HMAC prefixes |

---

## Limitations & Compliance Notes

- **Pseudonymization, not Anonymization:** Keyed `HMAC-SHA256` output remains regulated personal data under **GDPR Art. 4(5)** and **Egypt PDPL (Law 151/2020)** while the secret key exists. Store keys outside masked datasets with strict access control.
- **No ML / NER for Free-Text Names & Addresses:** Plain Arabic or English customer names and street addresses in unstructured prose are **not** auto-detected. `--auto-kyc` / `auto_force_kyc_columns` is a **column-name heuristic** (matching common English & Arabic column headers like `customer_name`, `street_address`, `date_of_birth`, `اسم_العميل`, `العنوان`) — for structured tables use `--auto-kyc` or `force_mask_columns`, and for unstructured prose pair with an NER engine.
- **Not Format-Preserving (Prefixed String Tokens):** Masked outputs are `36–47` character prefixed strings (`CARD_...`, `NID_...`, `u_...@anon.invalid`), not same-length numeric values. Numeric columns or fixed-width `VARCHAR` validators must be widened to string / `VARCHAR(64)`.
- **Payment Card BIN Scope (`PII001`):** Validates Luhn + major ISO/IEC 7812 networks + Egypt Meeza (`5078xx`) + Saudi Mada (`9682xx`). Other proprietary domestic BIN ranges require a `custom_rules` entry in `piism.yaml`.
- **`--sample N` Inspects Head Rows Only:** A clean sample of the first `N` rows does not guarantee rows `N+1..end` are leak-free.
- **Cloud & Database Scope:** Uncompressed remote Parquet (`s3://`/`gs://`/`az://`) streams via HTTP `206 Range` requests with `If-Match`/`ETag` overwrite protection (avoiding full downloads during `--sample`, while full scans still read most/all row-group data); gzipped remote Parquet (`.parquet.gz`) buffers in memory. CI runs pinned emulator containers (`postgres:16.6-alpine`, `rustfs:1.0.3`, `fake-gcs-server:1.52`, `azurite:3.34.0`), not hosted production cloud accounts.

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
