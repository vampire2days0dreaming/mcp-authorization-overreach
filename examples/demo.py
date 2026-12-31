#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""用合成样例演示可见性层检测器的双口径分级，无需任何私有数据。

用法：python examples/demo.py
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "detector"))
sys.path.insert(0, os.path.join(ROOT, "pipeline"))

import detector as det  # noqa: E402


def main():
    path = os.path.join(ROOT, "examples", "sample_events.jsonl")
    events = [json.loads(l) for l in open(path, encoding="utf-8") if l.strip()]
    rules = det.load_rules()
    results = []
    for e in events:
        if not det.is_write_event(e):
            continue
        level_recorded, sig_recorded = det.detect_recorded(e)
        level_auto, sig_auto, _ = det.detect_auto(e, rules)
        results.append({
            "event_id": e["event_id"],
            "session_id": e["session_id"][:8],
            "sql": (e["sql_text"] or "")[:200],
            "level_recorded": level_recorded,
            "signals_recorded": sig_recorded,
            "level_auto": level_auto,
            "signals_auto": sig_auto,
            "detail_auto": [],
            "discrepancy": level_recorded != level_auto,
        })
    print("演示数据为完全虚构的合成事件，仅展示检测机制。\n")
    det.summary(results)
    print("\n说明：D05 为『结构变更』口径差异（预置信号无结构变更项），")
    print("summary 按等级序将其一并计入不一致；真实数据集的九条差异归因见 rules.json 的 notes。")


if __name__ == "__main__":
    main()
