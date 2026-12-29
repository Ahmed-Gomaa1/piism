# Benchmarks, Peak RAM, Fuzzing & Evaluation Methodology

This document records the reproducible performance, memory, Parquet row-group, HTTP Range, fuzzing, and accuracy evaluations for `piism`.

---

## 1. CLI Throughput & OS Peak RAM (Repeated-Run Medians)

Measured on **`Intel Core i7-7820HQ @ 2.90 GHz`** (Windows x64, Go 1.27, single-file runs with all 14 built-in rules active, 4-column synthetic banking CSV & Parquet datasets with 2% PII density, secret key supplied via `PIISM_KEY` env var):

| CLI Workload | Runs | Rows | Input Size | Median Wall Time | Median Throughput | Median OS Peak RAM (`PeakWorkingSetSize`) |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: |
| `piism scan` (CSV) | 3 | 100,000 | 6.7 MB | `1.05s` | `95,285 rows/s` | `16.4 MB` |
| `piism mask --mode hmac` (CSV) | 3 | 100,000 | 6.7 MB | `1.00s` | `100,074 rows/s` | `15.4 MB` |
| `piism scan` (Parquet) | 3 | 100,000 | 6.5 MB | `1.05s` | `95,359 rows/s` | `18.7 MB` |
| `piism mask --mode hmac` (Parquet) | 3 | 100,000 | 6.5 MB | `0.91s` | `109,733 rows/s` | `26.9 MB` |
| `piism scan` (CSV) | 3 | 1,000,000 | 66.7 MB | `9.60s` | `104,185 rows/s` | `33.9 MB` |
| `piism scan` (Parquet) | 3 | 1,000,000 | 64.8 MB | `10.30s` | `97,044 rows/s` | `39.2 MB` |
| `piism mask --mode hmac` (Parquet) | 3 | 1,000,000 | 64.8 MB | `8.69s` | `115,030 rows/s` | **`29.1 MB`** |

### Go Microbenchmark (Cumulative Heap Allocations, Separate from OS Peak RAM)
- Command: `go test -run=^$ -bench=BenchmarkScan100KRows -benchmem -count=5 ./internal/engine`
- **5-run median:** **`0.62s`** (`~161,500 rows/s` single-threaded), **`47.4 MB/op`** cumulative heap allocations (`1,224,084 allocs/op`).
- *Note:* `B/op` measures total garbage-collected heap allocations across the run, not live resident RAM (`PeakWorkingSetSize`).

> **Scaling note:** On 4-column records at `~100K rows/s` single-file throughput, scanning 100M rows in a single file takes roughly 16–17 minutes on one core; multi-file partitioned lakehouse exports scale horizontally across CPU cores via `--workers N`.

---

## 2. Parquet 50K Row-Group Trade-Off (`MaskParquet`)

Bounding writer row groups with `parquet.MaxRowsPerRowGroup(50_000)` reduced `mask 1M Parquet` OS Peak RAM from **`175.8 MB` → `29.1 MB`** (`6.0×` lower) with minimal impact on file size or analytical read speed:

| 1M-Row Parquet File | Size on Disk | Row Groups | PyArrow Full-Table Read (3-run median) |
| :--- | ---: | :---: | ---: |
| Input `bench_1000000.parquet` | `64.80 MB` | `20` | `0.082s` |
| Masked output (50K row-group flush) | `65.97 MB` (`+1.8%`) | `20` | `0.089s` (`+7ms`) |

---

## 3. Remote Cloud Parquet HTTP Range Proof (`206 Partial Content`)

Uncompressed remote Parquet objects (`s3://`, `gs://`, `az://`, `http(s)://`) are read via `RemoteRangeReader` (`HEAD` + `GET Range: bytes=...` with a 64 KB chunk cache) rather than downloading the full file:

- Test: `go test -v -run TestRemoteParquetHTTPRangeReaderPartialFetch ./internal/source`
- Result on a `1,031,088`-byte (`1.03 MB`), 20-row-group Parquet object sampled for 5 rows:
  - **Bytes fetched:** `196,608` bytes (**`19.1%`** of total object size) across **3 HTTP `206 Partial Content`** requests.
- Verified in CI against live **PostgreSQL 16**, **RustFS** (S3-compatible), **`fake-gcs-server`** (GCS), and **Azurite** (Azure Blob) containers (`internal/source/integration_test.go`).

---

## 4. Lossless Pre-Filter Fuzz Verification

To prove that the `preCheck` fast-path never drops or alters findings compared to running all 14 regexes unconditionally:

- Command: `go test -fuzz=FuzzPreCheckLossless -fuzztime=10s ./internal/detector`
- Coverage: **100,000+ cumulative mutated inputs** across ASCII, Eastern Arabic (`٠-٩`), and Persian (`۰-۹`) seeds, comparing `eng.scan(input, true)` vs `eng.scan(input, false)` with **`0` divergences**.

---

## 5. 200-Case Synthetic Banking Evaluation (`docs/eval/`)

[`docs/eval/banking_eval_200.jsonl`](eval/banking_eval_200.jsonl) contains **200 labeled synthetic MENA/EU banking & KYC records**:
- **90 in-scope structured positives:** Visa, Mastercard, Amex, Egypt Meeza (`5078`), Saudi Mada (`9682`), 25-country IBANs, Egyptian National IDs (ASCII + Eastern Arabic `٠-٩`), MENA/EU phones (ASCII + `٠-٩`), emails, UK NINOs, US SSNs, SWIFT/BICs, secrets/DB URIs, and public IPv4s.
- **10 out-of-scope unstructured positives:** Plain Arabic & English personal names and street addresses in free text (intentionally included to measure the honest NER gap).
- **100 hard negatives:** Non-Luhn 16-digit SWIFT refs, Arabic-Indic invoice/reference numbers, invalid IBAN MOD-97 checksums, invalid Egyptian NID dates/governorates, uppercase banking terms (`CUSTOMER`, `SETTLEMENT`, `TRANSFER`), private/doc IPs, placeholder secrets, and already-masked 128-bit `piism` tokens.

Reproduce (and optionally compare head-to-head against Microsoft Presidio):

```bash
go build -o piism ./cmd/piism
python docs/eval/run_eval.py --piism ./piism
# Optional Presidio comparison (requires: pip install presidio-analyzer spacy):
python docs/eval/run_eval.py --piism ./piism --with-presidio
```

### Measured Results on `banking_eval_200.jsonl`

| Evaluation Slice | Records | TP | TN | FP | FN | Precision | Recall | F1 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **In-scope structured banking PII (incl. `٠-٩`)** | 190 (90 pos / 100 neg) | 90 | 100 | 0 | 0 | `100.0%` | `100.0%` | `100.0%` |
| **Overall incl. free-text names & addresses** | 200 (100 pos / 100 neg) | 90 | 100 | 0 | 10 | `100.0%` | `90.0%` | `94.7%` |

*Author-bias disclosure:* This dataset was authored alongside the detector rules as a reproducible baseline and regression suite — not an unbiased third-party accuracy study on production banking data. Independent practitioner-contributed test cases are welcome. When run with `--with-presidio`, `run_eval.py` reports a fair shared-entity-types-only comparison (`card`, `iban`, `email`, `phone`, `us_ssn`, `uk_nino`, `public_ip`) separately from Egypt-specific rules and free-text NER cases. The 10 false negatives in the overall slice are all free-text Arabic/English names and addresses that require `force_mask_columns` (for structured tables) or an external NER engine (for unstructured prose).
