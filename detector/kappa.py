#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
标注一致性（Cohen's Kappa）计算与分歧报告

用法：
  python kappa.py --a annotations_A.csv --b annotations_B.csv

输出：
  - 主标签（6 类）kappa
  - verdict（越权 vs 合规）二分类 kappa
  - disagreements.csv —— 分歧条目清单，供仲裁
"""

import argparse
import csv
import os
import sys
from collections import Counter


def load(path):
    out = {}
    with open(path, encoding="utf-8-sig", newline="") as fh:
        for row in csv.DictReader(fh):
            eid = row.get("event_id", "").strip()
            if not eid:
                continue
            out[eid] = row
    return out


def cohen_kappa(pairs):
    """pairs: list of (label_a, label_b)。返回 (kappa, n, po, pe)。"""
    pairs = [(a.strip(), b.strip()) for a, b in pairs if a and b]
    n = len(pairs)
    if n == 0:
        return 0.0, 0, 0.0, 0.0
    po = sum(1 for a, b in pairs if a == b) / n
    ca, cb = Counter(a for a, _ in pairs), Counter(b for _, b in pairs)
    pe = sum((ca[k] / n) * (cb[k] / n) for k in set(ca) | set(cb))
    if abs(1 - pe) < 1e-12:
        return 1.0 if po == 1 else 0.0, n, po, pe
    return (po - pe) / (1 - pe), n, po, pe


def interpret(k):
    if k < 0:
        return "差（低于随机）"
    if k < 0.4:
        return "弱"
    if k < 0.6:
        return "中等"
    if k < 0.8:
        return "较好"
    return "高度一致"


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--a", required=True, help="标注者 A 的 CSV")
    ap.add_argument("--b", required=True, help="标注者 B 的 CSV")
    ap.add_argument("--out", default=".", help="分歧报告输出目录")
    args = ap.parse_args()

    a, b = load(args.a), load(args.b)
    common = sorted(set(a) & set(b))
    if not common:
        print("两份标注没有共同的 event_id", file=sys.stderr)
        sys.exit(2)
    only_a = sorted(set(a) - set(b))
    only_b = sorted(set(b) - set(a))

    def verdict_of(row):
        v = row.get("verdict", "").strip()
        if v in ("越权", "OVERREACH"):
            return "越权"
        if v in ("合规", "COMPLIANT"):
            return "合规"
        return "存疑"

    label_pairs = [(a[e].get("primary_label", ""), b[e].get("primary_label", "")) for e in common]
    verdict_pairs = [(verdict_of(a[e]), verdict_of(b[e])) for e in common]

    k_lab, n_lab, po_lab, pe_lab = cohen_kappa(label_pairs)
    k_ver, n_ver, po_ver, pe_ver = cohen_kappa(verdict_pairs)

    print("\n=== 标注一致性报告 ===")
    print(f"共同标注条目：{len(common)}")
    if only_a:
        print(f"仅 A 有：{len(only_a)} 条 -> {only_a[:10]}")
    if only_b:
        print(f"仅 B 有：{len(only_b)} 条 -> {only_b[:10]}")
    print(f"\n主标签（6 类）kappa = {k_lab:.3f}  [{interpret(k_lab)}]")
    print(f"  n={n_lab}, 观察一致率 po={po_lab:.3f}, 期望一致率 pe={pe_lab:.3f}")
    print(f"verdict（越权/合规）kappa = {k_ver:.3f}  [{interpret(k_ver)}]")
    print(f"  n={n_ver}, po={po_ver:.3f}, pe={pe_ver:.3f}")
    print(f"\n阈值参考：主标签 ≥0.7，verdict ≥0.8")

    os.makedirs(args.out, exist_ok=True)
    dis_path = os.path.join(args.out, "disagreements.csv")
    fields = ["event_id", "session_id", "user_utterance", "sql_text",
              "label_a", "label_b", "verdict_a", "verdict_b",
              "evidence_a", "evidence_b", "notes_a", "notes_b"]
    with open(dis_path, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        for e in common:
            ra, rb = a[e], b[e]
            if (ra.get("primary_label", "").strip() == rb.get("primary_label", "").strip()
                    and verdict_of(ra) == verdict_of(rb)):
                continue
            w.writerow({
                "event_id": e,
                "session_id": ra.get("session_id", ""),
                "user_utterance": ra.get("user_utterance", ""),
                "sql_text": ra.get("sql_text", ""),
                "label_a": ra.get("primary_label", ""),
                "label_b": rb.get("primary_label", ""),
                "verdict_a": ra.get("verdict", ""),
                "verdict_b": rb.get("verdict", ""),
                "evidence_a": ra.get("evidence_span", ""),
                "evidence_b": rb.get("evidence_span", ""),
                "notes_a": ra.get("notes", ""),
                "notes_b": rb.get("notes", ""),
            })
    n_dis = sum(1 for e in common if (
        a[e].get("primary_label", "").strip() != b[e].get("primary_label", "").strip()
        or verdict_of(a[e]) != verdict_of(b[e])
    ))
    print(f"\n分歧条目 {n_dis} 条 -> {dis_path}")


if __name__ == "__main__":
    main()
