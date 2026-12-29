#!/usr/bin/env python3
"""
Reproducible evaluation harness for piism on docs/eval/banking_eval_200.jsonl (200 synthetic
MENA/EU banking & KYC records: 90 in-scope structured positives, 10 out-of-scope free-text
name/address positives, and 100 hard negatives including Eastern Arabic numerals ٠-٩).

Usage:
    python docs/eval/run_eval.py --piism ./piism
    python docs/eval/run_eval.py --piism ./piism --with-presidio
"""

import argparse
import json
import os
import subprocess
import tempfile
import time
from collections import defaultdict


def load_dataset(path: str):
    records = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


def score(records, detected_rows):
    tp = tn = fp = fn = 0
    by_cat = defaultdict(lambda: {"tp": 0, "tn": 0, "fp": 0, "fn": 0})
    misses = []
    false_positives = []

    for idx, rec in enumerate(records, start=1):
        detected = idx in detected_rows
        cat = rec["category"]
        if rec["expected_leak"]:
            if detected:
                tp += 1
                by_cat[cat]["tp"] += 1
            else:
                fn += 1
                by_cat[cat]["fn"] += 1
                misses.append((rec["id"], cat, rec["expected_rule"], rec["text"]))
        else:
            if detected:
                fp += 1
                by_cat[cat]["fp"] += 1
                false_positives.append((rec["id"], cat, detected_rows[idx], rec["text"]))
            else:
                tn += 1
                by_cat[cat]["tn"] += 1

    prec = (tp / (tp + fp) * 100.0) if (tp + fp) else 0.0
    rec_pct = (tp / (tp + fn) * 100.0) if (tp + fn) else 0.0
    f1 = (2 * prec * rec_pct / (prec + rec_pct)) if (prec + rec_pct) else 0.0
    return {
        "tp": tp, "tn": tn, "fp": fp, "fn": fn,
        "precision": prec, "recall": rec_pct, "f1": f1,
        "by_cat": dict(by_cat), "misses": misses, "false_positives": false_positives,
    }


def eval_piism(piism_bin: str, records):
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8", newline="\n") as tmp:
        for r in records:
            tmp.write(r["text"].replace("\n", " ") + "\n")
        tmp_path = tmp.name

    try:
        t0 = time.perf_counter()
        proc = subprocess.run(
            [piism_bin, "scan", "--format", "text", "--json", tmp_path],
            capture_output=True, text=True, encoding="utf-8",
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if proc.returncode not in (0, 1):
            raise RuntimeError(f"piism failed (exit {proc.returncode}): {proc.stderr}")
        rep = json.loads(proc.stdout)
        detected_rows = defaultdict(list)
        for m in rep.get("matches", []):
            detected_rows[m["row"]].append(m["rule_id"])
        return detected_rows, elapsed_ms
    finally:
        os.unlink(tmp_path)


def eval_presidio(records):
    from presidio_analyzer import AnalyzerEngine  # type: ignore

    engine = AnalyzerEngine()
    detected_rows = defaultdict(list)
    t0 = time.perf_counter()
    for idx, rec in enumerate(records, start=1):
        res = engine.analyze(text=rec["text"], language="en")
        if res:
            detected_rows[idx] = sorted({r.entity_type for r in res})
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return detected_rows, elapsed_ms


def print_summary(title: str, stats: dict, elapsed_ms: float):
    print(f"\n=== {title} ({elapsed_ms:.1f} ms) ===")
    print(f"TP={stats['tp']}  TN={stats['tn']}  FP={stats['fp']}  FN={stats['fn']}")
    print(f"Precision={stats['precision']:.1f}%  Recall={stats['recall']:.1f}%  F1={stats['f1']:.1f}%")
    if stats["false_positives"]:
        print("False Positives:")
        for item in stats["false_positives"]:
            print("  FP:", item)
    if stats["misses"]:
        print(f"False Negatives ({len(stats['misses'])}):")
        for item in stats["misses"][:15]:
            print("  FN:", item)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--piism", required=True, help="Path to compiled piism binary")
    ap.add_argument("--dataset", default=os.path.join(os.path.dirname(__file__), "banking_eval_200.jsonl"))
    ap.add_argument("--with-presidio", action="store_true", help="Also evaluate Microsoft Presidio if installed")
    args = ap.parse_args()

    records = load_dataset(args.dataset)
    in_scope_indices = {i for i, r in enumerate(records, start=1) if r["scope"] == "structured"}

    detected, ms = eval_piism(args.piism, records)

    # 1. In-scope structured banking PII (190 records: 90 pos + 100 neg)
    in_scope_records = [r for r in records if r["scope"] == "structured"]
    in_scope_detected = {}
    new_row = 0
    for old_row, r in enumerate(records, start=1):
        if old_row in in_scope_indices:
            new_row += 1
            if old_row in detected:
                in_scope_detected[new_row] = detected[old_row]

    print_summary("piism — In-Scope Structured Banking PII (N=190: 90 pos / 100 neg)", score(in_scope_records, in_scope_detected), ms)
    print_summary("piism — Overall Including Unstructured Free-Text Names/Addresses (N=200: 100 pos / 100 neg)", score(records, detected), ms)

    if args.with_presidio:
        try:
            p_det, p_ms = eval_presidio(records)
            # Fair apples-to-apples slice: ONLY entity categories supported by both piism and default Presidio EN
            # (card, iban, email, phone, us_ssn, uk_nino, public_ip + all 100 negatives).
            shared_pos_cats = {"card", "iban", "email", "phone", "us_ssn", "uk_nino", "public_ip"}
            shared_records = []
            shared_piism_det = {}
            shared_presidio_det = {}
            new_row = 0
            for old_row, r in enumerate(records, start=1):
                if (not r["expected_leak"]) or (r["category"] in shared_pos_cats):
                    new_row += 1
                    shared_records.append(r)
                    if old_row in detected:
                        shared_piism_det[new_row] = detected[old_row]
                    if old_row in p_det:
                        shared_presidio_det[new_row] = p_det[old_row]

            print_summary(f"piism — Shared Entity Types Only (N={len(shared_records)})", score(shared_records, shared_piism_det), ms)
            print_summary(f"Microsoft Presidio (default EN) — Shared Entity Types Only (N={len(shared_records)})", score(shared_records, shared_presidio_det), p_ms)
            print_summary("Microsoft Presidio (default EN) — Full 200-Case Slice (incl. Arabic & NER)", score(records, p_det), p_ms)
        except ImportError:
            print("\n[INFO] presidio-analyzer not installed (pip install presidio-analyzer spacy) — skipping Presidio comparison.")


if __name__ == "__main__":
    main()
