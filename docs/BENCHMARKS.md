# Benchmarks, Peak RAM, Fuzzing & Evaluation Methodology (`v0.8.0`)

This document records the reproducible performance, memory, Parquet row-group, HTTP Range, fuzzing, and synthetic baseline-delta measurements for **`piism`** (core detector/streaming hot-path unchanged between `v0.7.0` and `v0.8.0`).

---

## 1. CLI Throughput & OS Peak RAM (`v0.7.0`, Repeated-Run Medians)

Measured on **`piism v0.7.0`**, **`Intel Core i7-7820HQ @ 2.90 GHz`** (Windows x64, Go 1.27, single-file runs with all 14 built-in rules active including Eastern Arabic / Persian digit checks, 4-column synthetic banking CSV & Parquet datasets with 2% PII density, secret key supplied via `PIISM_KEY` env var):

| CLI Workload (`v0.7.0`) | Runs | Rows | Input Size | Median Wall Time | Median Throughput | Median OS Peak RAM (`PeakWorkingSetSize`) |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: |
| `piism scan` (CSV) | 3 | 100,000 | 6.7 MB | `0.86s` | `115,768 rows/s` | `16.4 MB` |
| `piism mask --mode hmac` (CSV) | 3 | 100,000 | 6.7 MB | `1.05s` | `94,828 rows/s` | `15.6 MB` |
| `piism scan` (Parquet) | 3 | 100,000 | 6.5 MB | `1.11s` | `89,947 rows/s` | `18.8 MB` |
| `piism mask --mode hmac` (Parquet) | 3 | 100,000 | 6.5 MB | `1.05s` | `95,346 rows/s` | `26.9 MB` |
| `piism scan` (CSV) | 3 | 1,000,000 | 66.7 MB | `9.23s` | `108,363 rows/s` | `31.6 MB` |
| `piism scan` (Parquet) | 3 | 1,000,000 | 64.8 MB | `10.61s` | `94,227 rows/s` | `39.1 MB` |
| `piism mask --mode hmac` (Parquet) | 3 | 1,000,000 | 64.8 MB | `10.18s` | `98,278 rows/s` | **`29.1 MB`** |

### Go Microbenchmark (Cumulative Heap Allocations, Separate from OS Peak RAM)
- Command: `go test -run=^$ -bench=BenchmarkScan100KRows -benchmem -count=5 ./internal/engine`
- **`v0.7.0` 5-run median:** **`0.58s`** (`~173,700 rows/s` single-threaded), **`47.4 MB/op`** cumulative heap allocations (`1,224,081 allocs/op`).
- *Note:* `B/op` measures total garbage-collected heap allocations across the run, not live resident RAM (`PeakWorkingSetSize`).

> **Scaling note:** On 4-column records at `~100K rows/s` single-file throughput, scanning 100M rows in a single file takes roughly 16–17 minutes on one core; multi-file partitioned lakehouse exports scale horizontally across CPU cores via `--workers N`.

---

## 2. Parquet 50K Row-Group Trade-Off (`MaskParquet`)

Bounding writer row groups with `parquet.MaxRowsPerRowGroup(50_000)` reduced `mask 1M Parquet` OS Peak RAM from `175.8 MB` (`v0.5.0`) to **`29.1 MB`** (`v0.7.0`) with minimal impact on file size or analytical read speed:

| 1M-Row Parquet File | Size on Disk | Row Groups | PyArrow Full-Table Read (3-run median) |
| :--- | ---: | :---: | ---: |
| Input `bench_1000000.parquet` | `64.80 MB` | `20` | `0.095s` |
| Masked output (50K row-group flush) | `65.97 MB` (`+1.8%`) | `20` | `0.104s` (`+9ms`) |

---

## 3. Remote Cloud Parquet HTTP Range (`206 Partial Content`) & `ETag` Consistency

Uncompressed remote Parquet objects (`s3://`, `gs://`, `az://`, `http(s)://`) are read via `RemoteRangeReader` (`HEAD` + `GET Range: bytes=...` with a 64 KB chunk cache and `If-Match` / `ETag` mutation checking):

- **Sampling case (`TestRemoteParquetHTTPRangeReaderPartialFetch`):** On a single `1,031,088`-byte (`1.03 MB`), 20-row-group Parquet test object sampled for 5 rows, `RemoteRangeReader` fetched `196,608` bytes (`19.1%`) in 3 HTTP `206` requests.
- **Full-scan caveat:** The `19.1%` reduction applies specifically to `--sample N` head sampling. A full scan of all rows still reads most/all row-group data across the object (using bounded chunk reads rather than buffering the entire file at once).
- **Concurrent overwrite protection (`TestRemoteParquetETagMismatchFails`):** `RemoteRangeReader` records the `ETag` returned by `HEAD`, sends `If-Match` on subsequent `Range` requests, and returns an error if the server responds with `HTTP 412 Precondition Failed` or a changed `ETag` header.
- **CI emulator matrix:** Configured in `.github/workflows/ci.yml` against pinned containers: `postgres:16.6-alpine` (both read-only scan and table-to-table masking), `rustfs/rustfs:1.0.3` (S3), `fsouza/fake-gcs-server:1.52` (GCS), and `mcr.microsoft.com/azure-storage/azurite:3.34.0` (Azure Blob). SQL Server (`go-mssqldb`) and Oracle (`go-ora/v2`) pure-Go drivers are tested via mock `database/sql/driver` tests (`internal/source/databases_test.go`).
- **Test coverage & pure-Go verification (`v0.8.0`):** `73.7%` total statement coverage across all 8 packages; `CGO_ENABLED=0` cross-compilation verified for `linux/amd64` (`32.9 MB`), `darwin/arm64` (`31.9 MB`), and `windows/amd64`.

---

## 4. Lossless Pre-Filter Fuzz Verification

- Command: `go test -fuzz=FuzzPreCheckLossless -fuzztime=10s ./internal/detector`
- Coverage: **100,000+ cumulative mutated inputs** across ASCII, Eastern Arabic (`٠-٩`), and Persian (`۰-۹`) seeds, comparing `eng.scan(input, true)` vs `eng.scan(input, false)` with **`0` divergences**.

---

## 5. Synthetic Baseline Comparison: `v0.6.0` vs `v0.7.0` (`docs/eval/`)

[`docs/eval/banking_eval_200.jsonl`](eval/banking_eval_200.jsonl) is an author-authored 200-case synthetic banking regression/baseline fixture:
- **90 structured banking positives** (including 13 cases using Eastern Arabic digits `٠-٩`: 3 cards, 6 Egyptian NIDs, 4 phones)
- **10 free-text unstructured name/address positives** (included specifically to demonstrate the NER gap)
- **100 hard negatives** (non-Luhn refs, Arabic-Indic invoice numbers, invalid IBANs/NIDs, English uppercase banking terms, private/doc IPs, placeholder secrets, and already-masked 128-bit tokens)

### Measured Version Delta (`v0.6.0` Baseline → `v0.7.0`)

| Version | Structured Slice (`N=190`: 90 pos / 100 neg) | All 200 Cases (incl. 10 chosen free-text NER cases) |
| :--- | :--- | :--- |
| **`v0.6.0` (baseline)** | `TP=77, TN=100, FP=0, FN=13` (missed all 13 `٠-٩` cases) | `TP=77, TN=100, FP=0, FN=23` |
| **`v0.7.0` (current)** | `TP=90, TN=100, FP=0, FN=0` (`+13` `٠-٩` cases caught) | `TP=90, TN=100, FP=0, FN=10` (all 10 misses are free-text names/addresses) |

### Important Caveats
- **Not a production accuracy benchmark:** Because these 200 synthetic cases were written alongside the detector rules, passing `90/90` structured cases is a **regression & version-delta check**, not proof of real-world precision/recall on unseen production banking data. Likewise, `90/100` on the 200-case slice directly reflects choosing 10 free-text name/address examples.
- **Presidio comparison not yet run:** [`docs/eval/run_eval.py`](eval/run_eval.py) provides an optional `--with-presidio` flag (including a shared-entity-types-only slice), but no Presidio comparison results have been executed or reported in this document yet.

```bash
go build -o piism ./cmd/piism
python docs/eval/run_eval.py --piism ./piism
```
