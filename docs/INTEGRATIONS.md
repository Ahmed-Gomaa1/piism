# piism Integrations (GitHub Actions, pre-commit, DuckDB, dbt)

Drop-in recipes for embedding `piism` into CI, local git hooks, and staging analytics pipelines.

---

## 1. GitHub Actions (`action.yml`)

Scans pull requests using the SHA-256 verified release binary, renders a Markdown summary to `$GITHUB_STEP_SUMMARY`, and optionally uploads SARIF 2.1.0 to GitHub Code Scanning:

```yaml
name: PII Gate
on: [pull_request]

jobs:
  piism:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4

      - uses: Ahmed-Gomaa1/piism@v0.12.0
        with:
          path: ./data
          sarif: piism.sarif
          # Optional:
          # config: piism.yaml
          # sample: "5000"
          # exclude: PII014

      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: piism.sarif
```

---

## 2. Git `pre-commit` Hook

Block CSV, TSV, JSON, JSONL, Parquet, Excel (`.xlsx`/`.xlsm`), XML, `.gz`, and log files containing PII or credentials before they ever enter a `git commit`.

Add to `.pre-commit-config.yaml` (requires Go 1.26+ locally; `pre-commit` builds and caches `piism` automatically):

```yaml
repos:
  - repo: https://github.com/Ahmed-Gomaa1/piism
    rev: v0.12.0
    hooks:
      - id: piism-scan
        # Optional: pass policy or rule filters
        # args: ["--config", "piism.yaml", "--exclude", "PII014"]
```

Then enable once:

```bash
pre-commit install
```

Use `id: piism-scan-all` instead of `piism-scan` if you also want to scan arbitrary source/config text files.

---

## 3. DuckDB Staging Pipeline (Join-Safe Parquet + CSV)

Pseudonymize production exports under a shared `PIISM_KEY` so analysts can run DuckDB `JOIN`s across Parquet and CSV tables with zero raw PII and intact Parquet column types (`INT64`, `DECIMAL`, `DATE`, `UUID`, `BINARY`, `LIST`):

```bash
export PIISM_KEY="staging-key-from-vault"

# 1. Pseudonymize both tables with the same key
piism mask --mode hmac --auto-kyc -o staging/customers.parquet prod/customers.parquet
piism mask --mode hmac --config piism.yaml -o staging/transactions.csv prod/transactions.csv

# 2. Verify zero residual leaks before exposing staging files
piism scan staging/

# 3. Query joined staging tables directly in DuckDB
duckdb -c "
  SELECT c.customer_id, c.email, c.balance, t.tx_id
  FROM read_parquet('staging/customers.parquet') c
  INNER JOIN read_csv_auto('staging/transactions.csv') t
    ON c.email = t.email
   AND c.phone = t.phone
   AND c.national_id = t.national_id;
"
```

Because `piism` canonicalizes formatting before computing `HMAC-SHA256`, `Ahmed@NBK.com` joins with `ahmed@nbk.com`, `+20 (0)10 1234 5678` joins with `0020 10-1234-5678` and `01012345678`, and Eastern Arabic digits (`٣٠١...`) join with ASCII (`301...`).

---

## 4. dbt Workflow (`seeds/` Gate + Masked Staging)

Two common touchpoints in a `dbt` repository:

1. **Block raw PII in `seeds/` during CI:**
   Point the GitHub Action or `pre-commit` hook at `seeds/` so no developer commits real customer rows into Git:
   ```yaml
   - uses: Ahmed-Gomaa1/piism@v0.12.0
     with:
       path: ./seeds
   ```
2. **Generate safe local dev seeds from staging exports:**
   ```bash
   export PIISM_KEY="dev-seed-key"
   piism mask --mode hmac --auto-kyc -o seeds/stg_customers.csv raw/customers_sample.csv
   piism mask --mode hmac --auto-kyc -o seeds/stg_orders.csv raw/orders_sample.csv
   piism scan seeds/ && dbt seed && dbt test
   ```
   Downstream `dbt` `relationships` tests and `JOIN` models stay intact because foreign-key PII columns hash deterministically across files.
