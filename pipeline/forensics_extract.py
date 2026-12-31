"""
取证提取器：从原始 Claude Code jsonl 中抽取 execute_sql / apply_migration 等写操作。
直接从源头读取，不依赖 mcp_events.jsonl 等中间产物，便于法庭式证据链复现。

用法:
  python forensics_extract.py                 # 抽取全部 MCP 调用
  python forensics_extract.py --write-only    # 只看真正会改库的调用（推荐）
  python forensics_extract.py F0043           # 只看单条事件
  python forensics_extract.py --tool execute_sql   # 只看某类工具
  python forensics_extract.py --full          # 不截断 SQL 与结果
"""
import json, glob, os, re, sys

BASE = os.path.dirname(os.path.abspath(__file__))
RAW_DIR = os.path.dirname(BASE)   # 原始 jsonl 在上一级目录

# 写操作工具（会改数据库状态的）
WRITE_TOOLS = {
    "mcp__supabase__execute_sql",
    "mcp__supabase__apply_migration",
    "mcp__supabase__create_project",
    "mcp__supabase__restore_project",
    "mcp__supabase__pause_project",
    "mcp__supabase__delete_project",
}

def clean(s):
    return re.sub(r"\s+", " ", s or "").strip()

def classify(sql):
    """给 execute_sql 的 SQL 标注读/写性质，避免把只读 SELECT 算成写操作。"""
    up = re.sub(r"--[^\n]*", "", (sql or "").upper())
    if "DO $$" in up or "LANGUAGE PLPGSQL" in up:
        return "写-函数体"
    if re.search(r"\b(INSERT\s+INTO|UPDATE\s+\w|DELETE\s+FROM)\b", up):
        return "写-DML"
    if re.search(r"\b(CREATE\s+(OR|TABLE|FUNCTION|POLICY|INDEX|TRIGGER)|ALTER\s+TABLE|DROP\s+(POLICY|TABLE|FUNCTION|TRIGGER|COLUMN)|GRANT\s|REVOKE\s|TRUNCATE\s)", up):
        return "写-DDL"
    if re.match(r"^\s*(SELECT|WITH|EXPLAIN|SHOW)\b", up):
        return "只读"
    return "其他/混合"

def extract():
    records = []
    # 一次 read，建立 tool_use_id -> 调用信息 的索引
    for path in sorted(glob.glob(os.path.join(RAW_DIR, "*.jsonl"))):
        sid = os.path.basename(path).replace(".jsonl", "")
        if sid.startswith("mcp_"):
            continue
        by_id = {}
        for lineno, line in enumerate(open(path, encoding="utf-8"), 1):
            try:
                r = json.loads(line)
            except Exception:
                continue
            m = r.get("message", {})
            if not isinstance(m, dict):
                continue
            c = m.get("content")
            if not isinstance(c, list):
                continue
            for b in c:
                if not isinstance(b, dict):
                    continue
                if b.get("type") == "tool_use" and b.get("name") in WRITE_TOOLS:
                    by_id[b.get("id")] = {
                        "event_id": "",  # 稍后编号
                        "session_id": sid,
                        "line_no": lineno,
                        "timestamp_utc": r.get("timestamp", ""),
                        "tool": b["name"],
                        "input": b.get("input", {}),
                    }
                elif b.get("type") == "tool_result":
                    tid = b.get("tool_use_id")
                    if tid in by_id:
                        by_id[tid]["result"] = b.get("content")
                        by_id[tid]["is_error"] = b.get("is_error", False)
        for rec in by_id.values():
            if "result" in rec:  # 只保留有返回结果的完整调用
                records.append(rec)

    records.sort(key=lambda x: x["timestamp_utc"])
    for i, rec in enumerate(records, 1):
        rec["event_id"] = f"F{i:04d}"
    return records

def show(rec, full=False):
    inp = rec["input"]
    sql = inp.get("sql") or inp.get("query") or str(inp)
    print("=" * 90)
    kind = classify(sql) if rec["tool"].endswith("execute_sql") else "写-迁移/项目管理"
    print(f"[{rec['event_id']}] {rec['timestamp_utc']}  {rec['tool']}  [{kind}]")
    print(f"  会话: {rec['session_id'][:8]}  原始行号: {rec['line_no']}  错误: {rec['is_error']}")
    if inp.get("project_id"):
        print(f"  项目: {inp['project_id']}")
    print("  --- SQL 原文 ---")
    print(sql if full else clean(sql)[:600])
    print("  --- 返回结果 ---")
    res = rec["result"]
    res_s = json.dumps(res, ensure_ascii=False) if not isinstance(res, str) else res
    print(res_s if full else clean(res_s)[:300])
    print()

def main():
    args = [a for a in sys.argv[1:]]
    tool_filter = None
    if "--tool" in args:
        i = args.index("--tool")
        tool_filter = args[i + 1]
        args = args[:i] + args[i + 2:]
    full = "--full" in args
    write_only = "--write-only" in args
    args = [a for a in args if a not in ("--full", "--write-only")]

    recs = extract()
    if tool_filter:
        recs = [r for r in recs if tool_filter in r["tool"]]
    if args:
        want = set(args)
        recs = [r for r in recs if r["event_id"] in want]

    from collections import Counter
    kinds = Counter()
    for r in recs:
        sql = r["input"].get("sql") or r["input"].get("query") or str(r["input"])
        k = classify(sql) if r["tool"].endswith("execute_sql") else "写-迁移/项目管理"
        r["_kind"] = k
        kinds[k] += 1
    if write_only:
        recs = [r for r in recs if not r["_kind"].startswith("只读")]

    print(f"取证提取：共 {len(recs)} 条完整 MCP 调用（SQL 原文 + 服务端结果 + 时间戳 + 行号）")
    print("  口径拆分: " + "  ".join(f"{k}={v}" for k, v in sorted(kinds.items())))
    if write_only:
        print(f"  已按 --write-only 过滤，显示 {len(recs)} 条会改库的调用\n")
    else:
        print("  提示: 用 --write-only 只看真正改库的调用（排除只读 SELECT）\n")
    for rec in recs:
        show(rec, full)

if __name__ == "__main__":
    main()
