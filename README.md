# piism — Streaming PII Scanner & Join-Safe Anonymizer

[![CI](https://github.com/Ahmed-Gomaa1/piism/actions/workflows/ci.yml/badge.svg)](https://github.com/Ahmed-Gomaa1/piism/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.24+-00ADD8.svg)](https://go.dev/)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-0%20external-10b981.svg)](go.mod)

Fast, **zero-dependency**, 100% offline **Go** CLI for detecting PII & leaked secrets (GDPR / PCI-DSS / EU & MENA Banking) and applying **deterministic, join-safe `HMAC-SHA256` pseudonymization** across `CSV`, `JSONL`, `.gz` archives, raw logs, and Unix `stdin` pipes.

---

## Why `piism`?

1. **Zero False Positives (Math Validators, Not Dumb Regex):** Verifies Credit Cards with **Luhn**, IBANs across 25 EU/UK/MENA countries with **ISO 7064 MOD-97**, Egyptian National IDs with real calendar + governorate checks, and API keys with **Shannon Entropy**.
2. **Join-Safe & Format-Preserving (`HMAC-SHA256`):** Canonicalizes emails/IBANs before keyed hashing so `Ahmed@NBK.com` in `users.csv` and `ahmed@nbk.com` in `orders.csv` produce the **exact same pseudonym** (`u_394674f509@anon.invalid`) — keeping `JOIN`s and downstream email validators working while blocking GPU/rainbow-table reversal.
3. **Surgical In-Place Masking:** Finds and replaces PII buried inside free-text banking notes (`SWIFT` remittance fields) and deeply nested JSON payloads without breaking surrounding text or JSON structure.
4. **Constant-Memory Streaming + Go Worker Pool:** Streams arbitrarily wide lines (`>64 KB`), `.gz` archives, and multi-GB files row by row across concurrent Goroutines (`--workers N`).
5. **Zero External Dependencies & ~3 MB Static Binary:** Pure Go standard library — compile offline or run inside a `FROM scratch` Docker container with `--network=none`.

---

## See It in 10 Seconds

```bash
# 1. Scan a folder of CSV, JSONL, Logs, or .gz files (exits 1 on leak for CI)
piism scan examples/

# 2. Mask with join-safe deterministic HMAC-SHA256 (secret read from env var, never CLI history)
export PIISM_SALT="staging-secret-key"
piism mask --mode hmac -o safe.csv examples/transactions.csv

# 3. Verify 0 leaks remain (exit code 0)
piism scan safe.csv

# 4. Unix piping + GitHub Code Scanning SARIF 2.1.0
cat app.log | piism mask --mode redact - > clean.log
piism scan --sarif examples/ > piism.sarif
```

**Before (`examples/transactions.csv`):**
```csv
TX-1003,sara@fintech.de,8900.00,"Card 4532-0151-1283-0366 phone 01012345678 NID 30105150101234"
```
**After (`piism mask --mode hmac`):**
```csv
TX-1003,u_99693be08f@anon.invalid,8900.00,Card CARD_8ecd50c5b68f phone PHONE_bdcabebfced0 NID NID_e63e06f896d1
```

---

## Built-in Rules (`piism rules`)

| Rule | Name | Category | Validation |
| :--- | :--- | :---: | :--- |
| `PII001` | `credit-card-pan` | `FINANCIAL` | Luhn mod-10 checksum + rejects all-same digits |
| `PII002` | `iban-account` | `FINANCIAL` | Official length (25 EU/UK/MENA countries) + ISO 7064 MOD-97 |
| `PII003` | `email-address` | `PII` | RFC-practical match (skips `.invalid` for idempotency) |
| `PII004` | `egyptian-national-id` | `PII` | Century (`2`/`3`) + valid calendar date + official governorate code |
| `PII005` | `phone-number` | `PII` | International E.164 (`+20`, `+44`, `+49`, `+966`, `+971`, etc.) & EG mobile |
| `PII006` | `aws-access-key` | `SECRET` | `AKIA`/`ASIA` pattern + Shannon Entropy + placeholder filter |
| `PII007` | `jwt-token` | `SECRET` | 3-segment base64url JWT structure |
| `PII008` | `api-secret-token` | `SECRET` | Stripe (`sk_live_`), GitHub PAT (`ghp_`), Google API (`AIza`) + Entropy |

---

## Install & Run

### Option 1: Install with Go
```bash
go install github.com/Ahmed-Gomaa1/piism/cmd/piism@latest
```

### Option 2: Prebuilt Static Binaries (Linux, macOS, Windows)
Download from [GitHub Releases](https://github.com/Ahmed-Gomaa1/piism/releases) — single binary, zero runtime needed.

### Option 3: Air-Gapped Docker (`FROM scratch`)
```bash
docker build -t piism .
docker run --rm --network=none -v "$PWD:/data:ro" piism scan /data
```

---

## Architecture & Benchmark

```text
cmd/piism/            CLI entrypoint (`scan`, `mask`, `rules`, Unix exit codes, stdout/stderr separation)
internal/detector/    2-stage detection engine (pre-compiled regex + Luhn, MOD-97, NID, Shannon Entropy)
internal/reader/      Implicit Go `Stream` interface + O(1) RAM readers (CSV, nested JSONL, Text >64KB)
internal/masker/      Surgical span masker (`hmac`, `redact`, `partial`) + canonicalization for JOIN safety
internal/engine/      Bounded Goroutine worker pool + transparent `.gz` streaming + deterministic sorting
internal/report/      SARIF 2.1.0 output for GitHub Code Scanning
```

- **Benchmark (`go test -bench=BenchmarkScan100KRows -benchmem ./internal/engine`):**
  Scanned **100,000 CSV rows (400,000 cells)** across all 8 regex + mathematical validators in **~2.6s single-threaded** (~38,000 rows/sec on a laptop CPU), scaling linearly across files with `--workers N`.

---

## License

MIT — see [LICENSE](LICENSE).
