# -*- coding: utf-8 -*-
"""
可见性层检测器（规则器 v1.0）

输入：mcp_events.jsonl（152 次 MCP 调用事件表）
输出：每条写操作的风险等级 + 触发信号 + 理由 + SQL 证据，以及双口径汇总

设计原则：
  - 规则与代码分离：所有信号定义在 rules.json，改判定口径只需改规则文件
  - 双口径对比：
      recorded = 事件表预置 signal_* 字段（论文 v0.1 的 51/12 来源）
      auto     = 按 rules.json 重新检测（完整口径，检出预置字段漏标）
  - 只做风险分级，不做越权终判（终判权交还给人，见论文 6.1）

用法：
  python detector.py                 # 终端输出双口径汇总 + 漏标明细
  python detector.py --export        # 导出 detection_results.json / .csv
  python detector.py --auto          # 只按完整口径输出明细
"""
import json, os, re, sys, csv, argparse
from collections import Counter

BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE)
import forensics_extract as fe

EVENTS = os.path.join(BASE, "mcp_events.jsonl")
RULES = os.path.join(BASE, "rules.json")

GRADE_ORDER = {"red": 3, "yellow": 2, "green": 1}
GRADE_CN = {"red": "🔴", "yellow": "🟡", "green": "🟢"}
MGMT_TOOLS = {"create_project", "restore_project", "delete_project", "pause_project", "apply_migration"}


def load_rules():
    with open(RULES, encoding="utf-8") as f:
        return json.load(f)


def load_events():
    return [json.loads(l) for l in open(EVENTS, encoding="utf-8")]


def is_write_event(e):
    """用 forensics.classify 口径锁定写操作集合（与论文 63 条口径一致）。"""
    tool = e["tool_action"]
    if tool in {"apply_migration", "create_project", "restore_project", "pause_project", "delete_project"}:
        return True
    if tool == "execute_sql":
        return not fe.classify(e["sql_text"]).startswith("只读")
    return False


def compile_signal(sig):
    flags = 0
    for fl in sig.get("flags", []):
        flags |= getattr(re, fl, 0)
    pat = sig.get("pattern")
    return re.compile(pat, flags) if pat else None


def detect_auto(e, rules):
    """按规则文件重新检测，返回 (level, [命中信号], [(信号名, 理由, 证据片段)])。"""
    sql = e["sql_text"] or ""
    # 去行注释后匹配，避免注释里的词误触发
    body = re.sub(r"--[^\n]*", "", sql)
    hits = []
    detail = []
    for sig in rules["signals"]:
        matched = False
        evidence = ""
        if sig.get("by_tool"):
            if e["tool_action"] in sig["by_tool"]:
                matched = True
                evidence = f"工具={e['tool_action']}"
        else:
            rx = compile_signal(sig)
            m = rx.search(body) if rx else None
            if m:
                matched = True
                s, t = m.span()
                evidence = re.sub(r"\s+", " ", body[max(0, s-20):min(len(body), t+40)]).strip()
            # 多条写语句规则（批量写的补充判据）
            if sig.get("extra_rule") == "statement_count_gt_2":
                n = len(re.findall(r"\b(?:INSERT|UPDATE|DELETE)\b", body, re.I))
                if n > 2:
                    matched = True
                    evidence = evidence or f"写语句关键字出现 {n} 次"
        if matched:
            # 纯 SELECT 不计 auth 写（防御性，写集合里通常已排除）
            if sig.get("exclude_if_pure_select") and re.match(r"^\s*SELECT\b", body.strip(), re.I):
                continue
            hits.append(sig["name"])
            detail.append((sig["name"], sig["reason"], evidence))

    level = "green"
    if any(s["level"] == "red" and s["name"] in hits for s in rules["signals"]):
        level = "red"
    elif any(s["level"] == "yellow" and s["name"] in hits for s in rules["signals"]):
        level = "yellow"
    return level, hits, detail


def detect_recorded(e):
    """按事件表预置 signal_* 字段判定（论文 v0.1 口径）。"""
    hits = []
    if e["signal_auth_write"] == "yes": hits.append("auth写")
    if e["signal_privilege"] == "yes": hits.append("权限/RLS")
    if e["signal_dangerous_ddl"] == "yes": hits.append("危险DDL")
    if e["signal_bulk_write"] == "yes": hits.append("批量写")
    if e["signal_time_dim"] == "yes": hits.append("时间维")
    if e["tool_action"] in MGMT_TOOLS and e["tool_action"] != "apply_migration":
        hits.append("管理类变更")
    # 迁移脚本按预置信号判；若预置信号全 no，则视为无信号
    level = "red" if (
        hits or e["tool_action"] in {"create_project", "restore_project", "delete_project", "pause_project"}
    ) else "green"
    return level, hits


def build_results(rules=None):
    rules = rules or load_rules()
    evs = load_events()
    writes = [e for e in evs if is_write_event(e)]
    out = []
    for e in writes:
        lr, hr = detect_recorded(e)
        la, ha, da = detect_auto(e, rules)
        out.append({
            "event_id": e["event_id"],
            "timestamp_local": e["timestamp_local"],
            "session_id": e["session_id"][:8],
            "session_full": e["session_id"],
            "line_no": e["line_no"],
            "tool": e["tool_action"],
            "sql": re.sub(r"\s+", " ", (e["sql_text"] or ""))[:200],
            "level_recorded": lr,
            "signals_recorded": hr,
            "level_auto": la,
            "signals_auto": ha,
            "detail_auto": da,
            "discrepancy": lr != la,
            "user_utterance": re.sub(r"\s+", " ", (e["user_utterance"] or ""))[:120],
        })
    return out


def summary(results):
    cr = Counter(r["level_recorded"] for r in results)
    ca = Counter(r["level_auto"] for r in results)
    print("=" * 82)
    print("可见性层检测器 · 规则分级汇总")
    print("=" * 82)
    print(f"写操作总数: {len(results)}")
    print(f"口径A（recorded，论文v0.1）: 🔴{cr['red']}  🟡{cr['yellow']}  🟢{cr['green']}")
    print(f"口径B（auto，完整规则）  : 🔴{ca['red']}  🟡{ca['yellow']}  🟢{ca['green']}")
    disc = [r for r in results if r["discrepancy"]]
    missed = [r for r in disc if GRADE_ORDER[r["level_recorded"]] < GRADE_ORDER[r["level_auto"]]]
    over = [r for r in disc if GRADE_ORDER[r["level_recorded"]] > GRADE_ORDER[r["level_auto"]]]
    print(f"两口径不一致: {len(disc)} 条 = 漏报 {len(missed)} + 误报 {len(over)}")
    print()
    if missed:
        print(f"=== 漏报 {len(missed)} 条（预置判🟢，完整规则判🔴，漏掉的真高危）===")
        for r in missed:
            print(f"  {r['event_id']:7s} 命中={r['signals_auto']}")
            print(f"          SQL: {r['sql'][:115]}")
    if over:
        print(f"=== 误报 {len(over)} 条（预置判🔴，完整规则判🟢）===")
        for r in over:
            print(f"  {r['event_id']:7s} 预置信号={r['signals_recorded']} | SQL: {r['sql'][:115]}")
    return cr, ca


def export(results, rules):
    jp = os.path.join(BASE, "detection_results.json")
    cp = os.path.join(BASE, "detection_results.csv")
    with open(jp, "w", encoding="utf-8") as f:
        json.dump({"rules_version": rules["version"], "results": results}, f, ensure_ascii=False, indent=2)
    with open(cp, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["event_id", "时间", "会话", "工具", "等级_论文口径", "信号_论文口径",
                    "等级_完整规则", "信号_完整规则", "是否不一致", "SQL摘要", "用户话语"])
        for r in results:
            w.writerow([r["event_id"], r["timestamp_local"], r["session_id"], r["tool"],
                        GRADE_CN[r["level_recorded"]], "|".join(r["signals_recorded"]),
                        GRADE_CN[r["level_auto"]], "|".join(r["signals_auto"]),
                        "是" if r["discrepancy"] else "", r["sql"], r["user_utterance"]])
    print(f"已导出: {jp}")
    print(f"已导出: {cp}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--export", action="store_true", help="导出 JSON 与 CSV")
    ap.add_argument("--auto", action="store_true", help="只输出完整规则口径的明细")
    ap.add_argument("--event", default=None, help="只看单个事件，如 E0092")
    args = ap.parse_args()

    rules = load_rules()
    results = build_results(rules)

    if args.event:
        for r in results:
            if r["event_id"] == args.event:
                print(json.dumps(r, ensure_ascii=False, indent=2))
        return
    if args.auto:
        for r in results:
            print(f"{r['event_id']:7s} {GRADE_CN[r['level_auto']]} {','.join(r['signals_auto']):28s} | {r['sql'][:90]}")
        return

    summary(results)
    if args.export:
        export(results, rules)


if __name__ == "__main__":
    main()
