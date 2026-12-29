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
| **Plain `MD5(email)` / `SHA256(nid)` breaks privacy** — GPUs reverse phones & National IDs in `<1s`. | Keyed **128-bit `HMAC-SHA256` pseudonymization** with a secret key (`--key-env PIISM_KEY`) — irreversible without the key, with collision risk `< 1.5 × 10⁻²⁵` at 10M distinct values. |
| **Random masking breaks `JOIN`s** across Parquet and CSV tables. | **Canonicalized deterministic tokens:** `Ahmed@NBK.com` / `ahmed@nbk.com`, `+20 10-1234-5678` / `01012345678`, spaced vs compact IBANs, and `force_mask_columns` (`customer_name` vs `buyer_name`) produce identical 128-bit tokens. |
| **PII hides in free-text notes & nested structures** (`SWIFT` fields, JSON, `LIST<string>`). | **Surgical span replacement:** masks only verified PII spans while preserving Parquet schemas (`DATE`, `TIMESTAMP`, `DECIMAL(12,2)`, `DECIMAL(38,2)`, `UUID`, `NULL`, Structs, `LIST<string>`) and JSON syntax. |
| **Regex-only scanners flood CI with false positives** on order & batch IDs. | **3-stage detection (lossless pre-filter → regex → math guard):** ISO 7812 IIN/BIN + Luhn (incl. Egypt Meeza `5078`), ISO 7064 MOD-97 (25 EU/UK/MENA IBANs), Egyptian NID calendar + governorate checks, HMRC/SSA rules, and Shannon Entropy. |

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

> Backwards compatibility: `--salt-env` / `PIISM_SALT` remain supported as aliases for `--key-env` / `PIISM_KEY`.

---

## How It Works

![piism streaming architecture](docs/assets/architecture.svg)

---

## Verified Benchmarks, Peak RAM & Accuracy

All measurements below were captured on **`Intel Core i7-7820HQ @ 2.90 GHz`** (Windows x64, Go 1.27, single-file runs with all 14 built-in rules enabled, 4-column banking CSV & Parquet datasets with 2% PII density):

| Workload | Rows | File Size | Wall Time | Throughput | Measured OS Peak RAM |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `go test -bench=BenchmarkScan100KRows` | 100,000 | — | `1.11s` | **`~90,000 rows/s`** | `47.5 MB` allocs/op |
| `piism scan` (CSV) | 100,000 | 6.7 MB | `1.84s` | `54,379 rows/s` | `16.6 MB` |
| `piism mask --mode hmac` (CSV) | 100,000 | 6.7 MB | `1.88s` | `53,161 rows/s` | `15.4 MB` |
| `piism scan` (Parquet) | 100,000 | 6.5 MB | `1.90s` | `52,562 rows/s` | `18.4 MB` |
| `piism mask --mode hmac` (Parquet) | 100,000 | 6.5 MB | `1.51s` | `66,231 rows/s` | `26.4 MB` |
| `piism scan` (CSV) | 1,000,000 | 66.7 MB | `14.86s` | `67,288 rows/s` | `34.8 MB` |
| `piism scan` (Parquet) | 1,000,000 | 64.8 MB | `17.01s` | `58,795 rows/s` | `38.5 MB` |
| `piism mask --mode hmac` (Parquet) | 1,000,000 | 64.8 MB | `18.74s` | `53,348 rows/s` | **`29.0 MB`** |

- **Synthetic Banking Golden Corpus (`go test -v -run TestBankingGoldenCorpus ./internal/detector`):** 50 labeled synthetic Egyptian/MENA/EU banking records (25 true leaks across PAN, IBAN, NID, phones, SWIFT, secrets + 25 hard negatives including non-Luhn 16-digit refs, invalid NID dates/governorates, dummy SSNs, private IPs, and already-masked 128-bit tokens) → **`TP=25, TN=25, FP=0, FN=0` (`Precision: 100.0%`, `Recall: 100.0%`)**.
- **Parquet Schema Preservation (`TestParquetRichSchemaPreservationAndCrossFormatJoin` + independent PyArrow verification):** Confirmed exact preservation of `INT64`, `DATE`, `TIMESTAMP(us, UTC)`, `DECIMAL(12,2)`, `DECIMAL(38,2)` (`FixedLenByteArray`), `UUID`, `NULL` values, Nested Structs, and `LIST<string>`.

---

## 14 Built-in Rules + Custom YAML Rules (`piism rules`)

Filter anytime with `--only PII001,PII002`, `--exclude PII014`, or a team `piism.yaml` policy.

| Category | Rules | Precision Guard |
| :--- | :--- | :--- |
| **Financial (PCI-DSS / Banking)** | `PII001` Credit/Debit Card PAN · `PII002` IBAN (25 EU/UK/MENA countries) · `PII011` SWIFT/BIC | ISO 7812 IIN/BIN (incl. Egypt Meeza `5078`) + Luhn · ISO 7064 MOD-97 · ISO country + branch check |
| **Personal Data (GDPR / Egypt Law 151)** | `PII003` Email · `PII004` Egyptian National ID · `PII005` Phone (EU/UK/MENA) · `PII009` UK NINO · `PII010` US SSN · `PII014` Public IPv4 | Skips `.invalid` · real DOB + gov codes (beats 14-digit PAN) · E.164/local mobile canonicalization · HMRC/SSA rules · ignores LAN/loopback/doc IPs |
| **Secrets & Credentials** | `PII006` AWS Keys · `PII007` JWT Tokens · `PII008` Stripe/GitHub/Google Keys · `PII012` Private Keys · `PII013` DB Connection URIs | Shannon Entropy + placeholder/dummy password filter |
| **Custom Org Rules (`piism.yaml`)** | Add internal IDs (e.g., `BANK001` CIF numbers), `ignore_columns`, `ignore_patterns`, `force_mask_columns`, and `fail_on_categories` | Validated at startup with custom 128-bit HMAC prefixes |

---

## Limitations & Compliance Notes

- **Pseudonymization, not Anonymization:** `HMAC-SHA256` with a secret key is **deterministic pseudonymization**. Under **GDPR Art. 4(5)** and **Egypt PDPL (Law 151/2020)**, pseudonymized outputs remain regulated personal data as long as the secret key exists. Store keys separately from masked datasets and apply key access controls / rotation policies.
- **No ML / NER for Free-Text Names or Addresses:** `piism` uses deterministic pattern + mathematical validation rather than NLP/NER models. Plain Arabic or English customer names and street addresses inside free-text prose are **not** auto-detected — configure structured name/address columns under `force_mask_columns` in `piism.yaml`.
- **`--sample N` Is a Partial Inspection:** Passing `--sample 1000` inspects only the first 1,000 rows for fast smoke checks; a clean sample does **not** prove rows `1001..end` are leak-free.
- **Memory Scaling by Input Format:** Local CSV, JSONL, and text stream row-by-row (`~15–35 MB` Peak RAM on 1M rows). Local Parquet memory scales with row-group size (`~29–39 MB` Peak RAM using 50K-row writer flushing). Remote cloud Parquet objects (`s3://`, `gs://`, `az://`) are currently buffered in memory to read the Parquet footer.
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
