<p align="left">
  <img src="docs/assets/logo.svg" alt="piism logo" width="44" height="44" align="absmiddle" />
  <strong style="font-size: 2rem;"> piism</strong>
</p>

[![CI](https://github.com/Ahmed-Gomaa1/piism/actions/workflows/ci.yml/badge.svg)](https://github.com/Ahmed-Gomaa1/piism/actions/workflows/ci.yml)
[![Go 1.26+](https://img.shields.io/badge/Go-1.26+-00ADD8.svg)](https://go.dev/)
[![Pure Go Static Binary](https://img.shields.io/badge/binary-static%20single%20file-10b981.svg)](Dockerfile)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Pure-Go streaming CLI that catches leaked PII & secrets across Parquet, CSV, JSONL, Cloud Storage (`s3://`, `gs://`, `az://`), and PostgreSQL — and masks them with join-safe `HMAC-SHA256` without breaking downstream pipelines.**

*100% offline-capable · Single static Linux/macOS/Windows binary · `O(1)` streaming memory · `piism.yaml` governance policies.*

![piism terminal scan and join-safe mask demo](docs/assets/terminal-demo.svg)

---

## Why `piism`?

| The Real Problem | How `piism` Solves It |
| :--- | :--- |
| **Plain `MD5(email)` fails GDPR** — GPUs reverse phone/NID/email hashes in `<1s`. | Keyed **`HMAC-SHA256`** with secret env salt (`--salt-env PIISM_SALT`) — irreversible without the key. |
| **Random masking breaks `JOIN`s** across Parquet and CSV tables. | **Canonicalized deterministic tokens:** `Ahmed@NBK.com` in `users.parquet` and `ahmed@nbk.com` in `orders.csv` hash to the exact same `u_394674f509@anon.invalid`. |
| **PII hides in free-text notes & nested JSON** (`SWIFT` fields, logs). | **Surgical span replacement:** masks only the sensitive tokens while preserving Parquet schemas, JSON structure, and prose. |
| **Regex-only scanners flood CI with false positives** on order/batch IDs. | **2-stage math validation:** Luhn (cards), ISO 7064 MOD-97 (25 EU/UK/MENA IBANs), calendar+gov checks, HMRC/SSA rules, and Shannon Entropy. |

---

## Quickstart

```bash
# Install with Go (or grab a single Linux/macOS/Windows binary from Releases)
go install github.com/Ahmed-Gomaa1/piism/cmd/piism@latest

# 1. Scan local folders, Parquet, .gz archives, or stdin (exits 1 on leak for CI)
piism scan examples/
piism scan --sample 1000 data/customers.parquet

# 2. Mask Parquet or CSV with join-safe HMAC-SHA256 (preserves Parquet schema & types!)
export PIISM_SALT="staging-secret-key"
piism mask --mode hmac -o safe.parquet data/customers.parquet

# 3. Sample Cloud Storage (S3 SigV4 / GCS / Azure Blob) or read-only PostgreSQL
piism scan --sample 500 s3://my-bucket/staging/users.parquet
piism scan --sample 500 --table public.customers postgres://ro_user:pass@host:5432/db

# 4. Scaffold piism.yaml (custom org rules, allowlists, force_mask_columns, fail_on_categories)
piism init
```

---

## How It Works

![piism streaming architecture](docs/assets/architecture.svg)

> **Verified Benchmark (`go test -bench=BenchmarkScan100KRows -benchmem ./internal/engine`):**
> **100,000 CSV rows (400,000 cells)** scanned across all rules in **`2.62s` single-threaded** (~`38,200 rows/sec`), scaling across CPU cores with `--workers N`.

---

## 14 Built-in Rules + Custom YAML Rules (`piism rules`)

Filter anytime with `--only PII001,PII002`, `--exclude PII014`, or a team `piism.yaml` policy.

| Category | Rules | Precision Guard |
| :--- | :--- | :--- |
| **Financial (PCI-DSS / Banking)** | `PII001` Credit Card (PAN) · `PII002` IBAN (25 EU/UK/MENA countries) · `PII011` SWIFT/BIC | Luhn mod-10 · ISO 7064 MOD-97 · ISO country + branch check |
| **Personal Data (GDPR / Identity)** | `PII003` Email · `PII004` Egyptian National ID · `PII005` Phone (EU/UK/MENA) · `PII009` UK NINO · `PII010` US SSN · `PII014` Public IPv4 | Skips `.invalid` · real DOB + gov codes · HMRC/SSA rules · ignores LAN/loopback IPs |
| **Secrets & Credentials** | `PII006` AWS Keys · `PII007` JWT Tokens · `PII008` Stripe/GitHub/Google Keys · `PII012` Private Keys · `PII013` DB Connection URIs | Shannon Entropy + placeholder/dummy password filter |
| **Custom Org Rules (`piism.yaml`)** | Add internal IDs (e.g., `BANK001` CIF numbers), `ignore_columns`, `ignore_patterns`, `force_mask_columns` (names/addresses), and `fail_on_categories` | Validated at startup with custom HMAC prefixes |

<details>
<summary><strong>Click to expand: <code>piism.yaml</code> Example, Air-Gapped Docker (<code>FROM scratch</code>) &amp; GitHub Actions SARIF</strong></summary>

### Example `piism.yaml` (`piism init`)
```yaml
fail_on_categories: [FINANCIAL, SECRET]   # Warn on PII, fail CI on Financial/Secret leaks
ignore_columns: [merchant_support_email, "*_hash"]
ignore_patterns: ["*@company.internal"]
force_mask_columns: [customer_name, full_name]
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
