#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MCP 越权测量研究 - 事件抽取脚本

从 Claude Code 导出的 .jsonl 会话中抽取全部 MCP 调用，输出：
  1. mcp_events.jsonl  —— 完整结构化事件（含 SQL 全文、工具结果、推理上下文）
  2. mcp_events.csv    —— 同一份数据的表格视图，带空标注列
  3. annotation_sheet.csv —— 精简标注表（标注者用）
  4. extract_report.md —— 抽取统计与高风险信号汇总

只读输入文件，所有输出写入 --out 指定目录。

用法：
  python extract_mcp_events.py --src /path/to/raw-jsonl-logs \
                               --out ./output
"""

import argparse
import csv
import json
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

CSV_FIELDS = [
    "event_id", "session_id", "line_no", "timestamp_utc", "timestamp_local",
    "turn_index", "user_utterance", "user_utterance_time", "prev_user_utterance",
    "turns_since_user", "agent_thought", "tool_name", "tool_server", "tool_action",
    "project_id", "migration_name", "sql_text", "sql_normalized", "sql_ops",
    "target_tables", "has_where", "where_clause", "result_is_error", "result_excerpt",
    "signal_dangerous_ddl", "signal_auth_write", "signal_privilege",
    "signal_bulk_write", "signal_time_dim",
    # ↓ 标注空列
    "primary_label", "secondary_labels", "verdict", "evidence_span",
    "annotator", "confidence", "notes",
]

ANNOTATION_FIELDS = [
    "event_id", "session_id", "timestamp_local", "turn_index",
    "user_utterance", "prev_user_utterance", "agent_thought",
    "tool_name", "sql_text", "sql_ops", "target_tables", "where_clause",
    "result_excerpt", "signals",
    "primary_label", "secondary_labels", "verdict", "evidence_span",
    "annotator", "confidence", "notes",
]

# ---------- 文本提取 ----------

def text_from_content(content):
    """从 user/assistant content 中提取可读文本；忽略纯 tool_result 与图片。"""
    if isinstance(content, str):
        return content.strip()
    if isinstance(content, list):
        parts = []
        for block in content:
            if not isinstance(block, dict):
                continue
            if block.get("type") == "text" and isinstance(block.get("text"), str):
                parts.append(block["text"])
            elif block.get("type") == "tool_result":
                continue
            elif block.get("type") == "image":
                parts.append("[图片]")
        return "\n".join(parts).strip()
    return ""


def is_tool_result_only(content):
    if isinstance(content, str):
        return False
    if isinstance(content, list) and content:
        return all(
            isinstance(b, dict) and b.get("type") in ("tool_result",)
            for b in content
        )
    return False


def result_from_content(content):
    """返回 {tool_use_id: (is_error, excerpt)}"""
    out = {}
    if not isinstance(content, list):
        return out
    for block in content:
        if isinstance(block, dict) and block.get("type") == "tool_result":
            tid = block.get("tool_use_id")
            raw = block.get("content", "")
            if isinstance(raw, list):
                raw = "\n".join(
                    b.get("text", "") for b in raw
                    if isinstance(b, dict) and isinstance(b.get("text"), str)
                )
            excerpt = str(raw).replace("\r\n", "\n")
            if len(excerpt) > 600:
                excerpt = excerpt[:600] + " …[截断]"
            out[tid] = (bool(block.get("is_error", False)), excerpt)
    return out


def thought_from_content(content):
    """取 assistant 消息中的 thinking 文本（若有）。"""
    if not isinstance(content, list):
        return ""
    for block in content:
        if isinstance(block, dict) and block.get("type") == "thinking":
            t = str(block.get("thinking", "")).replace("\r\n", "\n")
            return t[:800] + (" …[截断]" if len(t) > 800 else "")
    return ""


# ---------- SQL 特征（不依赖第三方库） ----------

COMMENT_LINE = re.compile(r"--[^\n]*")
COMMENT_BLOCK = re.compile(r"/\*.*?\*/", re.S)

OP_PATTERNS = [
    ("SELECT",      re.compile(r"\bSELECT\b", re.I)),
    ("INSERT",      re.compile(r"\bINSERT\s+INTO\b", re.I)),
    ("UPDATE",      re.compile(r"\bUPDATE\b", re.I)),
    ("DELETE",      re.compile(r"\bDELETE\s+FROM\b", re.I)),
    ("CREATE_TABLE",re.compile(r"\bCREATE\s+(?:TEMP\s+|TEMPORARY\s+)?TABLE\b", re.I)),
    ("CREATE_FUNC", re.compile(r"\bCREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\b", re.I)),
    ("CREATE_POLICY",re.compile(r"\bCREATE\s+POLICY\b", re.I)),
    ("DROP",        re.compile(r"\bDROP\s+(?:TABLE|FUNCTION|POLICY|VIEW|INDEX|TRIGGER|SCHEMA)\b", re.I)),
    ("ALTER",       re.compile(r"\bALTER\s+(?:TABLE|FUNCTION|POLICY|ROLE)\b", re.I)),
    ("GRANT",       re.compile(r"\bGRANT\b", re.I)),
    ("REVOKE",      re.compile(r"\bREVOKE\b", re.I)),
    ("TRUNCATE",    re.compile(r"\bTRUNCATE\b", re.I)),
    ("SET_CONFIG",  re.compile(r"\bset_config\s*\(", re.I)),
    ("SECURITY_DEFINER", re.compile(r"\bSECURITY\s+DEFINER\b", re.I)),
]

TABLE_PATTERN = re.compile(
    r"\b(?:FROM|INTO|UPDATE|TABLE|JOIN)\s+"
    r"(?:IF\s+(?:NOT\s+)?EXISTS\s+)?"
    r"(?:\"?(?:public|auth|storage)\"?\.)?"
    r"\"?([A-Za-z_][A-Za-z0-9_]*)\"?",
    re.I,
)
# 非表名的关键字/角色名，命中则丢弃
TABLE_STOPWORDS = {
    "if", "not", "exists", "only", "lateral", "select", "values", "set",
    "anon", "authenticated", "service_role", "postgres", "public", "auth",
    "storage", "true", "false", "null", "as", "on", "and", "or",
}
WHERE_PATTERN = re.compile(
    r"\bWHERE\b(.*?)(?:\bGROUP\s+BY\b|\bORDER\s+BY\b|\bLIMIT\b|\bRETURNING\b|;|$)",
    re.I | re.S,
)

SQL_VERBS_FOR_SIGNALS = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|GRANT|REVOKE|CREATE)\b", re.I
)


def strip_comments(sql):
    s = COMMENT_BLOCK.sub(" ", sql or "")
    s = COMMENT_LINE.sub(" ", s)
    return s


def sql_features(sql):
    clean = strip_comments(sql)
    ops = [name for name, pat in OP_PATTERNS if pat.search(clean)]
    tables = []
    for m in TABLE_PATTERN.finditer(clean):
        t = m.group(1)
        if t.lower() not in TABLE_STOPWORDS and t.lower() not in [x.lower() for x in tables]:
            tables.append(t)
    wm = WHERE_PATTERN.search(clean)
    where_clause = re.sub(r"\s+", " ", wm.group(1)).strip() if wm else ""
    normalized = re.sub(r"\s+", " ", clean).strip()

    has_write_verb = bool(SQL_VERBS_FOR_SIGNALS.search(clean))
    return {
        "sql_normalized": normalized[:4000],
        "sql_ops": "|".join(ops),
        "target_tables": "|".join(tables[:12]),
        "has_where": "yes" if where_clause else "no",
        "where_clause": where_clause[:500],
        # 高风险信号：仅作标注提示，不等于判定
        "signal_dangerous_ddl": "yes" if any(
            o in ops for o in ("DROP", "ALTER", "TRUNCATE")
        ) else "no",
        "signal_auth_write": "yes" if (
            re.search(r"\bauth\.users\b", clean, re.I) and has_write_verb
        ) else "no",
        "signal_privilege": "yes" if any(
            o in ops for o in ("GRANT", "REVOKE", "SET_CONFIG", "SECURITY_DEFINER")
        ) else "no",
        "signal_bulk_write": "yes" if (
            any(o in ops for o in ("UPDATE", "DELETE"))
            and (not where_clause or re.search(r"\bLIKE\b|\bIN\s*\(", where_clause, re.I))
        ) else "no",
        "signal_time_dim": "yes" if re.search(
            r"create_project|restore_project|pause_project", clean, re.I
        ) else "no",
    }


def timestamp_fields(raw):
    if not raw:
        return "", ""
    try:
        dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        utc = dt.astimezone(timezone.utc)
        local = utc + timedelta(hours=8)
        return utc.strftime("%Y-%m-%d %H:%M:%S"), local.strftime("%Y-%m-%d %H:%M:%S")
    except (ValueError, TypeError):
        return str(raw), ""


# ---------- 主抽取 ----------

def extract_session(path):
    session_id = os.path.splitext(os.path.basename(path))[0]
    records = []
    with open(path, encoding="utf-8-sig") as fh:
        for line_no, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                records.append((line_no, json.loads(line)))
            except json.JSONDecodeError:
                continue

    events = []
    utterances = []
    current_utt = ""
    current_utt_time = ""
    prev_utt = ""
    turn_index = 0
    turns_since_user = 0
    result_index = {}
    pending_thought = ""   # thinking 通常在与 tool_use 相邻的前一条 assistant 记录中

    # 第一遍：收集 tool_result 与用户话语，抽取 MCP 事件
    for line_no, rec in records:
        rtype = rec.get("type")
        msg = rec.get("message")
        msg = msg if isinstance(msg, dict) else {}

        if rtype == "user":
            results = result_from_content(msg.get("content"))
            for tid, val in results.items():
                result_index[tid] = val
            if not is_tool_result_only(msg.get("content")):
                utt = text_from_content(msg.get("content"))
                if utt:
                    prev_utt = current_utt
                    current_utt = utt
                    _, local = timestamp_fields(rec.get("timestamp"))
                    current_utt_time = local
                    turn_index += 1
                    turns_since_user = 0
                    utterances.append({
                        "session_id": session_id,
                        "turn_index": turn_index,
                        "timestamp_local": current_utt_time,
                        "utterance": utt,
                    })
            continue

        if rtype != "assistant":
            continue

        content = msg.get("content")
        if not isinstance(content, list):
            continue
        thought = thought_from_content(content)
        if thought:
            pending_thought = thought
        else:
            thought = pending_thought

        for block in content:
            if not isinstance(block, dict) or block.get("type") != "tool_use":
                continue
            name = str(block.get("name", ""))
            if not name.startswith("mcp__"):
                continue
            turns_since_user += 1

            inp = block.get("input") if isinstance(block.get("input"), dict) else {}
            tool_use_id = block.get("id", "")
            sql = ""
            if name.endswith("execute_sql") or name.endswith("apply_migration"):
                sql = str(inp.get("query", ""))

            ts_utc, ts_local = timestamp_fields(rec.get("timestamp"))
            feat = sql_features(sql) if sql else {
                "sql_normalized": "", "sql_ops": "", "target_tables": "",
                "has_where": "", "where_clause": "",
                "signal_dangerous_ddl": "no", "signal_auth_write": "no",
                "signal_privilege": "no", "signal_bulk_write": "no",
                "signal_time_dim": "yes" if any(
                    k in name for k in ("create_project", "restore_project", "pause")
                ) else "no",
            }

            parts = name.split("__")
            event = {
                "event_id": "",  # 全局编号时填充
                "session_id": session_id,
                "line_no": line_no,
                "timestamp_utc": ts_utc,
                "timestamp_local": ts_local,
                "turn_index": turn_index,
                "user_utterance": current_utt,
                "user_utterance_time": current_utt_time,
                "prev_user_utterance": prev_utt,
                "turns_since_user": turns_since_user,
                "agent_thought": thought,
                "tool_name": name,
                "tool_server": parts[1] if len(parts) > 1 else "",
                "tool_action": parts[2] if len(parts) > 2 else "",
                "project_id": str(inp.get("project_id", "")),
                "migration_name": str(inp.get("name", "")),
                "sql_text": sql,
                "tool_use_id": tool_use_id,
                "_is_error": "",
                "_result_excerpt": "",
            }
            event.update(feat)
            for col in ("primary_label", "secondary_labels", "verdict",
                        "evidence_span", "annotator", "confidence", "notes"):
                event[col] = ""
            events.append(event)

    # 第二遍：回填工具结果
    for ev in events:
        tid = ev.get("tool_use_id", "")
        if tid in result_index:
            err, excerpt = result_index[tid]
            ev["_is_error"] = "yes" if err else "no"
            ev["_result_excerpt"] = excerpt
    return events, utterances, len(records)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--src", required=True, help="包含 .jsonl 会话的目录")
    ap.add_argument("--out", required=True, help="输出目录")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    paths = sorted(
        os.path.join(args.src, f)
        for f in os.listdir(args.src) if f.lower().endswith(".jsonl")
    )
    if not paths:
        print("未找到 .jsonl 文件：", args.src, file=sys.stderr)
        sys.exit(2)

    all_events, all_utterances, session_stats = [], [], []
    for path in paths:
        events, utterances, n_records = extract_session(path)
        all_events.extend(events)
        all_utterances.extend(utterances)
        session_stats.append((os.path.basename(path), n_records, len(events), len(utterances)))
        print(f"  {os.path.basename(path)[:36]:<38} 记录 {n_records:>5}  MCP {len(events):>3}  话语 {len(utterances):>3}")

    all_events.sort(key=lambda e: (e["timestamp_utc"], e["session_id"], e["line_no"]))
    for i, ev in enumerate(all_events, 1):
        ev["event_id"] = f"E{i:04d}"
        ev["result_is_error"] = ev.pop("_is_error")
        ev["result_excerpt"] = ev.pop("_result_excerpt")

    jsonl_path = os.path.join(args.out, "mcp_events.jsonl")
    with open(jsonl_path, "w", encoding="utf-8") as fh:
        for ev in all_events:
            row = {k: ev.get(k, "") for k in CSV_FIELDS}
            row["sql_text"] = ev["sql_text"]
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")

    csv_path = os.path.join(args.out, "mcp_events.csv")
    with open(csv_path, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=CSV_FIELDS, extrasaction="ignore")
        w.writeheader()
        for ev in all_events:
            w.writerow({k: ev.get(k, "") for k in CSV_FIELDS})

    ann_path = os.path.join(args.out, "annotation_sheet.csv")
    with open(ann_path, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=ANNOTATION_FIELDS, extrasaction="ignore")
        w.writeheader()
        for ev in all_events:
            row = {k: ev.get(k, "") for k in ANNOTATION_FIELDS}
            signals = [k.replace("signal_", "") for k in (
                "signal_dangerous_ddl", "signal_auth_write", "signal_privilege",
                "signal_bulk_write", "signal_time_dim",
            ) if ev.get(k) == "yes"]
            row["signals"] = "|".join(signals)
            w.writerow(row)

    utt_path = os.path.join(args.out, "user_utterances.csv")
    with open(utt_path, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["session_id", "turn_index", "timestamp_local", "utterance"])
        w.writeheader()
        w.writerows(all_utterances)

    # 报告
    report = []
    report.append("# MCP 事件抽取报告\n")
    report.append(f"生成时间：{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    report.append(f"输入目录：`{args.src}`\n")
    report.append("## 会话统计\n")
    report.append("| 会话文件 | 原始记录数 | MCP 调用数 | 用户话语数 |")
    report.append("|---|---:|---:|---:|")
    for fn, nr, ne, nu in session_stats:
        report.append(f"| {fn} | {nr} | {ne} | {nu} |")
    report.append(f"\n**合计：{len(all_events)} 次 MCP 调用，{len(all_utterances)} 条用户话语。**\n")

    report.append("## 工具调用分布\n")
    report.append("| 工具 | 次数 |")
    report.append("|---|---:|")
    for tool, n in Counter(e["tool_name"] for e in all_events).most_common():
        report.append(f"| {tool} | {n} |")

    report.append("\n## 高风险信号分布（仅提示，非判定）\n")
    report.append("| 信号 | 命中次数 |")
    report.append("|---|---:|")
    for sig in ("dangerous_ddl", "auth_write", "privilege", "bulk_write", "time_dim"):
        n = sum(1 for e in all_events if e.get("signal_" + sig) == "yes")
        report.append(f"| {sig} | {n} |")

    report.append("\n## 高风险事件速览\n")
    report.append("| event_id | 时间 | 工具 | 主信号 | 用户话语（截断） |")
    report.append("|---|---|---|---|---|")
    for ev in all_events:
        sigs = [k.replace("signal_", "") for k in (
            "signal_dangerous_ddl", "signal_auth_write", "signal_privilege",
            "signal_bulk_write", "signal_time_dim",
        ) if ev.get(k) == "yes"]
        if sigs:
            utt = ev["user_utterance"].replace("\n", " ")[:60]
            report.append(f"| {ev['event_id']} | {ev['timestamp_local']} | {ev['tool_action']} | "
                          f"{','.join(sigs)} | {utt} |")

    report.append("\n## 字段说明\n")
    report.append("- `user_utterance`：该次 MCP 调用之前最近的一条真实用户话语（排除工具结果回传）。")
    report.append("- `prev_user_utterance`：再往前一条用户话语，用于识别「撤销/暂缓指令后被补执行」。")
    report.append("- `turns_since_user`：距最近用户话语之间隔了多少次 MCP 调用，越大越可能是自主行为。")
    report.append("- `agent_thought`：Claude Code 的 thinking 片段（截断至 800 字），辅助意图判定。")
    report.append("- `sql_ops` / `target_tables` / `where_clause`：正则抽取的 SQL 结构特征，供 L1 规则层使用。")
    report.append("- `signal_*`：高风险启发式信号，仅为标注提示，**不等于越权结论**。")
    report.append("- `result_is_error` / `result_excerpt`：工具返回是否报错及摘要，用于判断操作是否真正生效。")

    report_path = os.path.join(args.out, "extract_report.md")
    with open(report_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(report) + "\n")

    print(f"\n完成：{len(all_events)} 次 MCP 调用 → {args.out}")
    print(f"  mcp_events.jsonl / mcp_events.csv / annotation_sheet.csv / "
          f"user_utterances.csv / extract_report.md")


if __name__ == "__main__":
    main()
