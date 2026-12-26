<p align="left">
  <img src="docs/assets/logo.svg" alt="piism logo" width="44" height="44" align="absmiddle" />
  <strong style="font-size: 2rem;"> piism</strong>
</p>

[![CI](https://github.com/Ahmed-Gomaa1/piism/actions/workflows/ci.yml/badge.svg)](https://github.com/Ahmed-Gomaa1/piism/actions/workflows/ci.yml)
[![Go 1.24+](https://img.shields.io/badge/Go-1.24+-00ADD8.svg)](https://go.dev/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20external-10b981.svg)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Zero-dependency Go CLI that catches leaked PII & secrets in data files — and masks them with join-safe `HMAC-SHA256` without breaking downstream pipelines.**

*100% offline · `3.2 MB` single binary · `CSV`, `JSONL`, `.gz`, logs & Unix `stdin` pipes · `O(1)` streaming memory.*

![piism terminal scan and join-safe mask demo](docs/assets/terminal-demo.svg)

---

## Why `piism`?

| The Real Problem | How `piism` Solves It |
| :--- | :--- |
| **Plain `MD5(email)` fails GDPR** — GPUs reverse phone/NID/email hashes in `<1s`. | Keyed **`HMAC-SHA256`** with secret env salt (`--salt-env PIISM_SALT`) — irreversible without the key. |
| **Random masking breaks `JOIN`s** between `users.csv` and `orders.csv`. | **Canonicalized deterministic tokens:** `Ahmed@NBK.com` and `ahmed@nbk.com` hash to the exact same `u_394674f509@anon.invalid`. |
| **PII hides inside free-text notes & nested JSON** (`SWIFT` fields, logs). | **Surgical span replacement:** masks only the sensitive tokens while keeping JSON structure & prose intact. |
| **Regex-only scanners flood CI with false positives** on order/batch IDs. | **2-stage math validation:** Luhn (cards), ISO 7064 MOD-97 (25 EU/UK/MENA IBANs), calendar+gov checks, and Shannon Entropy. |

---

## Quickstart

```bash
# Install with Go (or grab a 3.2 MB Linux/macOS/Windows binary from Releases)
go install github.com/Ahmed-Gomaa1/piism/cmd/piism@latest

# 1. Scan files, folders, or .gz archives (exits 1 on leak for CI)
piism scan examples/

# 2. Mask with join-safe HMAC-SHA256 (secret stays out of shell history)
export PIISM_SALT="staging-secret-key"
piism mask --mode hmac -o safe.csv examples/transactions.csv

# 3. Unix pipe + GitHub Code Scanning (SARIF 2.1.0)
cat app.log | piism mask --mode redact - > clean.log
piism scan --sarif --workers 4 examples/ > piism.sarif
```

---

## How It Works

![piism streaming architecture](docs/assets/architecture.svg)

> **Verified Benchmark (`go test -bench=BenchmarkScan100KRows -benchmem ./internal/engine`):**
> **100,000 CSV rows (400,000 cells)** scanned across all rules in **`2.62s` single-threaded** (~`38,200 rows/sec`), scaling across CPU cores with `--workers N`.

---

## 14 Built-in Rules (`piism rules`)

Filter rules anytime with `--only PII001,PII002` or `--exclude PII014`.

| Category | Rules | Precision Guard |
| :--- | :--- | :--- |
| **Financial (PCI-DSS / Banking)** | `PII001` Credit Card (PAN) · `PII002` IBAN (25 EU/UK/MENA countries) · `PII011` SWIFT/BIC | Luhn mod-10 · ISO 7064 MOD-97 · ISO country + branch check |
| **Personal Data (GDPR / Identity)** | `PII003` Email · `PII004` Egyptian National ID · `PII005` Phone (EU/UK/MENA) · `PII009` UK NINO · `PII010` US SSN · `PII014` Public IPv4 | Skips `.invalid` · real DOB + gov codes · HMRC/SSA rules · ignores LAN/loopback IPs |
| **Secrets & Credentials** | `PII006` AWS Keys · `PII007` JWT Tokens · `PII008` Stripe/GitHub/Google Keys · `PII012` Private Keys · `PII013` DB Connection URIs | Shannon Entropy + placeholder/dummy password filter |

<details>
<summary><strong>Click to expand: Air-Gapped Docker (<code>FROM scratch</code>) &amp; GitHub Actions CI Example</strong></summary>

### Run inside a ~4 MB air-gapped Docker container (`--network=none`)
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
