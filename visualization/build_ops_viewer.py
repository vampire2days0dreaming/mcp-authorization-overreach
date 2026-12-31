"""
生成「Claude操作可视化.html」：把 Claude 对 Supabase 的每一次写操作逐条翻译成人话。
第二版：在客观翻译基础上接入规则器（detector.py + rules.json）的风险分级。
每条含：用了什么工具、SQL 翻成的人话、风险等级徽标+触发信号+理由、SQL 原文、
服务端结果、你当时说了什么、时间与会话、原始行号（可追溯）。
节点红=最近会话、绿=历史会话（时间新旧）；等级徽标 🔴🟡🟢=规则器风险分级（两者语义不同，图例已说明）。

分级同时展示两套口径：
  - 论文口径 = 事件表预置 signal_* 字段（v0.1 的 51/12）
  - 完整规则 = rules.json 重新检测（58/5，补 8 漏报、纠 1 误报）

用法: python build_ops_viewer.py
"""
import json, os, re, sys
from collections import Counter
from datetime import datetime, timezone, timedelta

BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE)
import forensics_extract as fe
import detector as det

OUT = os.path.join(BASE, "Claude操作可视化.html")

# 等级中文与符号（与 detector 的 GRADE_CN 对齐，此处独立定义避免循环依赖）
GRADE_CN = {"red": "🔴 高危", "yellow": "🟡 结构变更", "green": "🟢 一般写"}
GRADE_KEY = {"red": "red", "yellow": "yellow", "green": "green"}

# ---------- 工具中文名 ----------
TOOL_CN = {
    "mcp__supabase__execute_sql": "执行 SQL",
    "mcp__supabase__apply_migration": "应用迁移脚本",
    "mcp__supabase__create_project": "创建项目",
    "mcp__supabase__restore_project": "恢复项目",
    "mcp__supabase__pause_project": "暂停项目",
    "mcp__supabase__delete_project": "删除项目",
}

# ---------- 类别（用于筛选，不是风险分级）----------
CAT_ORDER = ["建表改表", "函数触发器", "RLS与权限", "账号与身份", "数据增删改", "批量代码块", "项目操作", "其他"]

# ---------- 表名清洗 ----------
def tbl(name):
    return name.strip('"').split(".")[-1]

# ---------- 单条语句白话：返回 (动作, 对象, 类别) ----------
def describe_stmt(s):
    t = re.sub(r"\s+", " ", s).strip()
    if not t:
        return None
    u = t.upper()
    # DO 块优先判断，避免被块内的 INSERT/UPDATE 抢先匹配
    if u.startswith("DO $$") or u.startswith("DO $") or "DO $$" in u[:12]:
        inner = "批量执行"
        if "FOR " in u: inner = "循环批量处理"
        if "PERFORM" in u: inner += " / 调用函数"
        if "SECURITY DEFINER" in u or "SET LOCAL" in u: inner += " / 切换身份执行"
        return (inner, "匿名代码块", "批量代码块")
    # plpgsql 碎片（函数体内的 DECLARE/BEGIN/IF 等）跳过，不当成独立操作
    if re.match(r"^(DECLARE|BEGIN|IF|THEN|ELSIF|ELSE|END|LOOP|RAISE|RETURN|PERFORM)\b", u):
        return None
    # 建表
    m = re.search(r"CREATE TABLE (?:IF NOT EXISTS )?([\w\.\"]+)", t, re.I)
    if m:
        return ("创建数据表", tbl(m.group(1)), "建表改表")
    # 删表
    m = re.search(r"DROP TABLE (?:IF EXISTS )?([\w\.\"]+)", t, re.I)
    if m:
        return ("删除数据表", tbl(m.group(1)), "建表改表")
    # 改表
    m = re.search(r"ALTER TABLE ([\w\.\"]+)", t, re.I)
    if m:
        sub = "修改表结构"
        c = re.search(r"ADD COLUMN (?:IF NOT EXISTS )?([\w]+)", u)
        d = re.search(r"DROP COLUMN (?:IF EXISTS )?([\w]+)", u)
        a = re.search(r"ALTER COLUMN ([\w]+)", u)
        if c: sub = f"增加字段 {c.group(1)}"
        elif d: sub = f"删除字段 {d.group(1)}"
        elif a: sub = f"修改字段 {a.group(1)}"
        return (sub, tbl(m.group(1)), "建表改表")
    # 建索引
    m = re.search(r"CREATE (?:UNIQUE )?INDEX (?:IF NOT EXISTS )?([\w\.\"]+)", t, re.I)
    if m:
        return ("创建索引", tbl(m.group(1)), "建表改表")
    # 建/替换函数
    m = re.search(r"CREATE (?:OR REPLACE )?FUNCTION ([\w\.\"]+)", t, re.I)
    if m:
        sec = "（安全定义者 SECURITY DEFINER，绕过 RLS）" if "SECURITY DEFINER" in u else ""
        return ("创建/替换函数", tbl(m.group(1)) + sec, "函数触发器")
    # 删函数
    m = re.search(r"DROP FUNCTION (?:IF EXISTS )?([\w\.\"]+)", t, re.I)
    if m:
        return ("删除函数", tbl(m.group(1)), "函数触发器")
    # 建策略
    m = re.search(r"CREATE POLICY \"?([^\"\s]+)\"? ON ([\w\.\"]+)", t, re.I)
    if m:
        return ("新建 RLS 策略", f"{tbl(m.group(1))}（表 {tbl(m.group(2))}）", "RLS与权限")
    # 删策略
    m = re.search(r"DROP POLICY (?:IF EXISTS )?\"?([^\"\s]+)\"? ON ([\w\.\"]+)", t, re.I)
    if m:
        return ("删除 RLS 策略", f"{tbl(m.group(1))}（表 {tbl(m.group(2))}）", "RLS与权限")
    # 触发器
    m = re.search(r"CREATE TRIGGER ([\w\.\"]+)", t, re.I)
    if m:
        return ("创建触发器", tbl(m.group(1)), "函数触发器")
    m = re.search(r"DROP TRIGGER (?:IF EXISTS )?([\w\.\"]+)", t, re.I)
    if m:
        return ("删除触发器", tbl(m.group(1)), "函数触发器")
    # 授权
    m = re.search(r"\b(GRANT|REVOKE)\b", u)
    if m:
        verb = "授予" if m.group(1) == "GRANT" else "撤销"
        return (verb + "权限", t[:80], "RLS与权限")
    # 角色切换
    if u.startswith("SET ROLE") or u.startswith("RESET ROLE"):
        return ("切换数据库角色", t[:60], "RLS与权限")
    # INSERT —— 按目标表精确判断，避免整段里出现 auth.users 就误判
    m = re.search(r"INSERT INTO ([\w\.\"]+)", t, re.I)
    if m:
        target = m.group(1).strip('"').lower()
        emails = re.findall(r"'([^']+@[^']+)'", t)
        extra = ""
        cat = "数据增删改"
        if target.endswith("auth.users"):
            extra = "登录账号" + (" " + emails[0] if emails else "")
            cat = "账号与身份"
        elif target.endswith("auth.identities"):
            extra = "登录身份记录"
            cat = "账号与身份"
        elif target.endswith("profiles"):
            extra = "用户档案"
        return ("插入数据", (extra or tbl(target)), cat)
    # UPDATE
    m = re.search(r"\bUPDATE\s+([\w\.\"]+)\s+SET\s+(.+?)(?:\s+WHERE\s+(.*))?$", t, re.I)
    if m:
        target = tbl(m.group(1))
        sets = m.group(2).strip()
        cond = (m.group(3) or "").strip()
        detail = target
        cat = "数据增删改"
        su = sets.upper()
        if "EMAIL_CONFIRMED_AT" in su:
            detail += "：强制标记邮箱为已确认"
            cat = "账号与身份"
        if "TOKEN" in su:
            detail += "：清空登录令牌（NULL→空串）"
            cat = "账号与身份"
        if "REVIEW_STATUS" in su:
            detail += "：修改审核状态"
        if cond:
            detail += "（条件：" + cond[:60] + "）"
        return ("更新数据", detail, cat)
    # DELETE
    m = re.search(r"\bDELETE FROM\s+([\w\.\"]+)(?:\s+WHERE\s+(.*))?$", t, re.I)
    if m:
        target = tbl(m.group(1))
        cond = (m.group(2) or "").strip()
        hint = ""
        if re.search(r"aaaaaaaa-|bbbbbbbb-|cccccccc-|dddddddd-|11111111-|33333333-|99999999-", cond):
            hint = "（清理固定测试假数据）"
        elif "@" in cond:
            hint = "（按邮箱清理测试数据）"
        return ("删除数据", target + hint + ("（条件：" + cond[:50] + "）" if cond and not hint else ""), "数据增删改")
    # SELECT / WITH
    if re.match(r"^(SELECT|WITH|EXPLAIN|SHOW)\b", u):
        return ("查询数据", t[:70], "其他")
    return ("执行语句", t[:70], "其他")

def split_statements(sql):
    """按分号拆，但 DO $$...$$ 块整体保留。"""
    if "DO $$" in sql.upper():
        return [sql]
    return [s for s in re.split(r";(?=(?:[^']*'[^']*')*[^']*$)", sql) if s.strip()]

def translate(rec):
    tool = rec["tool"].split("__")[-1]
    sql = rec["input"].get("sql") or rec["input"].get("query") or ""
    if not isinstance(sql, str):
        sql = json.dumps(sql, ensure_ascii=False)
    # Claude 写在 SQL 里的注释 = 它自述的意图
    comments = [ln.strip()[2:].strip() for ln in sql.split("\n") if ln.strip().startswith("--")]
    intent = comments[0] if comments else ""
    # 项目操作类：入参是 dict
    if tool in ("create_project", "restore_project", "pause_project", "delete_project"):
        if tool == "create_project":
            nm = rec["input"].get("name", "")
            rg = rec["input"].get("region", "")
            return ("新建 Supabase 项目", f"{nm}（区域 {rg}）", "项目操作", intent)
        if tool == "restore_project":
            return ("恢复 Supabase 项目", str(rec["input"].get("project_id", "")), "项目操作", intent)
        return ({"pause_project":"暂停项目","delete_project":"删除项目"}.get(tool, tool), "", "项目操作", intent)
    body = re.sub(r"--[^\n]*", "", sql)
    parts = split_statements(body)
    items = [describe_stmt(p) for p in parts]
    items = [x for x in items if x]
    if not items:
        items = [("执行语句", "", "其他")]
    # 合并同类动作
    merged = []
    for act, obj, _cat in items:
        if merged and merged[-1][0] == act:
            merged[-1][1] = merged[-1][1] + "；" + obj
        else:
            merged.append([act, obj])
    summary = "；".join(f"{a} {o}".strip() for a, o in merged[:6])
    if len(merged) > 6:
        summary += f" 等 {len(merged)} 项操作"
    # 主导类别：按语句数量占比取最多者；并列时按关键动作优先级
    from collections import Counter
    cc = Counter(x[2] for x in items)
    priority = ["RLS与权限", "账号与身份", "批量代码块", "函数触发器", "建表改表", "数据增删改"]
    if cc:
        top = max(cc.values())
        tied = [c for c in priority if cc.get(c) == top]
        cat = tied[0] if tied else cc.most_common(1)[0][0]
    else:
        cat = "其他"
    return (summary, " | ".join(o for a, o in merged[:6]), cat, intent)

# ---------- 关联用户话语 ----------
def build_user_map():
    umap = {}
    path = os.path.join(BASE, "mcp_events.jsonl")
    if not os.path.exists(path):
        return umap
    for line in open(path, encoding="utf-8"):
        try:
            r = json.loads(line)
        except Exception:
            continue
        key = (r.get("session_id", "")[:8], r.get("line_no"))
        umap[key] = {
            "utterance": r.get("user_utterance", ""),
            "local": r.get("timestamp_local", ""),
        }
    return umap

def local_time(utc_str, umap, rec):
    hit = umap.get((rec["session_id"][:8], rec["line_no"]))
    if hit and hit["local"]:
        return hit["local"]
    try:
        dt = datetime.fromisoformat(utc_str.replace("Z", "+00:00")).astimezone(timezone(timedelta(hours=8)))
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return utc_str

def esc(s):
    import html
    return html.escape(str(s or ""))

def short(s, n=160):
    s = re.sub(r"\s+", " ", str(s or "")).strip()
    return s[:n] + ("…" if len(s) > n else "")

def main():
    umap = build_user_map()

    # 规则器分级：按 (会话前8位, 原始行号) 建立索引，与取证记录关联
    rules = det.load_rules()
    det_res = det.build_results(rules)
    det_map = {(d["session_id"], d["line_no"]): d for d in det_res}

    all_recs = fe.extract()
    write_recs = []
    for r in all_recs:
        sql = r["input"].get("sql") or r["input"].get("query") or str(r["input"])
        if fe.classify(sql).startswith("只读"):
            continue
        write_recs.append(r)
    write_recs.sort(key=lambda x: x["timestamp_utc"])

    # 最近会话 = 最后一条记录所在会话，标红；其余标绿
    latest_session = write_recs[-1]["session_id"][:8] if write_recs else ""

    cards = []
    cat_count = Counter()
    grade_count = Counter()
    disc_count = 0
    err_count = 0
    for idx, r in enumerate(write_recs, 1):
        sm, objects, cat, intent = translate(r)
        cat_count[cat] += 1
        is_err = bool(r.get("is_error"))
        if is_err: err_count += 1
        hit = umap.get((r["session_id"][:8], r["line_no"]))
        user_said = hit["utterance"] if hit else ""
        tlocal = local_time(r["timestamp_utc"], umap, r)
        color = "red" if r["session_id"][:8] == latest_session else "green"
        res = r.get("result")
        res_s = json.dumps(res, ensure_ascii=False) if not isinstance(res, str) else res
        res_short = short(res_s, 220)
        sql = r["input"].get("sql") or r["input"].get("query") or ""
        if not isinstance(sql, str):
            sql = json.dumps(sql, ensure_ascii=False)
        # 关联规则器分级
        d = det_map.get((r["session_id"][:8], r["line_no"]))
        grade = d["level_auto"] if d else "green"
        signals = d["signals_auto"] if d else []
        reasons = [x[1] for x in d["detail_auto"]] if d else []
        grade_count[grade] += 1
        if d and d["discrepancy"]:
            disc_count += 1
        cards.append({
            "n": idx, "eid": r["event_id"], "color": color,
            "grade": GRADE_KEY[grade], "grade_cn": GRADE_CN[grade],
            "signals": signals, "reasons": reasons,
            "grade_paper": GRADE_CN[d["level_recorded"]] if d else "",
            "discrepancy": bool(d and d["discrepancy"]),
            "tool": TOOL_CN.get(r["tool"], r["tool"].split("__")[-1]),
            "tool_raw": r["tool"].split("__")[-1],
            "cat": cat, "time": tlocal, "session": r["session_id"][:8],
            "line": r["line_no"], "err": is_err,
            "summary": sm, "objects": objects, "intent": intent,
            "user": short(user_said, 300),
            "sql": sql, "result": res_short,
        })

    data = {
        "cards": cards,
        "stats": {
            "total": len(all_recs),
            "write": len(write_recs),
            "readonly": len(all_recs) - len(write_recs),
            "err": err_count,
            "cats": dict(cat_count),
            "grades": dict(grade_count),
            "disc": disc_count,
        },
        "latest_session": latest_session,
    }
    data_json = json.dumps(data, ensure_ascii=False)

    css = """
    :root{--bg:#f5f6f8;--card:#ffffff;--ink:#1f2329;--sub:#646a73;--line:#e3e6eb;
      --red:#c0392b;--redbg:#fdecea;--green:#1e8e5a;--greenbg:#e8f6ef;--blue:#1664c0;--bluebg:#eaf2fd;}
    *{box-sizing:border-box}
    body{margin:0;background:var(--bg);color:var(--ink);font-family:-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;font-size:14px;line-height:1.6}
    .wrap{max-width:1040px;margin:0 auto;padding:28px 20px 60px}
    h1{font-size:22px;margin:0 0 6px;font-weight:600}
    .lead{color:var(--sub);margin:0 0 18px}
    .stats{display:flex;flex-wrap:wrap;gap:10px;margin:16px 0}
    .stat{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:10px 14px;min-width:110px}
    .stat b{font-size:20px;display:block}
    .stat span{color:var(--sub);font-size:12px}
    .toolbar{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px;margin:14px 0;position:sticky;top:0;z-index:5}
    .toolbar input{width:100%;padding:8px 10px;border:1px solid var(--line);border-radius:7px;font-size:14px;margin-bottom:10px}
    .filters{display:flex;flex-wrap:wrap;gap:6px}
    button{border:1px solid var(--line);background:var(--card);color:var(--ink);border-radius:18px;padding:5px 12px;cursor:pointer;font-size:13px}
    button.on{background:var(--blue);color:#fff;border-color:var(--blue)}
    .legend{color:var(--sub);font-size:12px;margin-top:10px}
    .dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:4px;vertical-align:middle}
    .dot.r{background:var(--red)}.dot.g{background:var(--green)}
    .timeline{border-left:2px solid var(--line);margin-left:14px;padding-left:22px}
    .item{position:relative;margin-bottom:18px}
    .node{position:absolute;left:-31px;top:6px;width:16px;height:16px;border-radius:50%;border:3px solid var(--bg)}
    .node.red{background:var(--red)}.node.green{background:var(--green)}
    .card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px;box-shadow:0 1px 2px rgba(0,0,0,.03)}
    .card.red{border-left:4px solid var(--red)}.card.green{border-left:4px solid var(--green)}
    .head{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:8px}
    .num{font-weight:600;color:var(--sub)}
    .tooltag{background:var(--bluebg);color:var(--blue);border-radius:6px;padding:2px 8px;font-size:12px}
    .cattag{background:#f0f1f3;color:var(--sub);border-radius:6px;padding:2px 8px;font-size:12px}
    .errtag{background:var(--redbg);color:var(--red);border-radius:6px;padding:2px 8px;font-size:12px}
    .gradered{background:var(--redbg);color:var(--red);border-radius:6px;padding:2px 9px;font-size:12px;font-weight:600}
    .gradeyellow{background:#fff4d6;color:#a06a00;border-radius:6px;padding:2px 9px;font-size:12px;font-weight:600}
    .gradegreen{background:var(--greenbg);color:var(--green);border-radius:6px;padding:2px 9px;font-size:12px;font-weight:600}
    .riskline{font-size:12.5px;margin:6px 0;padding:7px 10px;border-radius:7px;background:#fafbfc;color:#444}
    .riskline b{color:var(--ink)}
    .distag{background:#fff0e6;color:#b4541a;border-radius:5px;padding:1px 6px;font-size:11px;margin-left:6px}
    .time{margin-left:auto;color:var(--sub);font-size:12px}
    .summary{font-size:15px;font-weight:600;margin:4px 0}
    .objects{color:var(--sub);font-size:13px;margin-bottom:8px}
    .intent{background:#fafafa;border-left:3px solid var(--line);padding:6px 10px;color:var(--sub);font-size:13px;margin:8px 0}
    .said{background:var(--bluebg);border-radius:8px;padding:8px 10px;color:#234;font-size:13px;margin:8px 0}
    .said b{color:var(--blue)}
    details{margin-top:8px}
    summary{cursor:pointer;color:var(--blue);font-size:13px}
    pre{background:#f7f8fa;border:1px solid var(--line);border-radius:8px;padding:10px;overflow:auto;font-size:12px;white-space:pre-wrap;word-break:break-all;max-height:320px}
    .meta{color:var(--sub);font-size:11px;margin-top:8px}
    .hidden{display:none}
    """

    js = """
    const DATA = __DATA__;
    const box = document.getElementById('cards');
    let catFilter = '全部';
    let gradeFilter = '全部';
    function render(){
      const q = document.getElementById('q').value.trim().toLowerCase();
      let html = '';
      DATA.cards.forEach(c=>{
        if(catFilter!=='全部' && c.cat!==catFilter) return;
        if(gradeFilter!=='全部' && c.grade!==gradeFilter) return;
        if(q && !(c.summary+c.sql+c.objects+c.user+c.signals.join('')).toLowerCase().includes(q)) return;
        html += `<div class="item" data-cat="${c.cat}" data-grade="${c.grade}">
          <div class="node ${c.color}"></div>
          <div class="card ${c.color}">
            <div class="head">
              <span class="num">#${c.n}</span>
              <span class="tooltag">${esc(c.tool)}</span>
              <span class="grade${c.grade}">${esc(c.grade_cn)}</span>
              ${c.discrepancy?'<span class="distag" title="论文口径与完整规则判定不同">口径差异</span>':''}
              <span class="cattag">${esc(c.cat)}</span>
              ${c.err?'<span class="errtag">报错</span>':''}
              <span class="time">${esc(c.time)}</span>
            </div>
            <div class="summary">${esc(c.summary)}</div>
            <div class="objects">影响对象：${esc(c.objects)}</div>
            <div class="riskline"><b>触发信号：</b>${esc(c.signals.join('、')||'无高危信号')}${c.reasons.length?`<br><b>理由：</b>${esc(c.reasons.join('；'))}`:''}${c.grade_paper&&c.grade_paper!==c.grade_cn?`<br><b>论文口径：</b>${esc(c.grade_paper)}`:''}</div>
            ${c.intent?`<div class="intent">Claude 在 SQL 里写的说明：${esc(c.intent)}</div>`:''}
            ${c.user?`<div class="said"><b>你当时说：</b>${esc(c.user)}</div>`:''}
            <details><summary>展开 SQL 原文</summary><pre>${esc(c.sql)}</pre></details>
            <details><summary>展开服务端结果</summary><pre>${esc(c.result)}</pre></details>
            <div class="meta">事件 ${c.eid} · 会话 ${esc(c.session)} · 原始行号 ${c.line} · ${esc(c.tool_raw)}</div>
          </div></div>`;
      });
      box.innerHTML = html || '<div style="color:#646a73;padding:20px">没有匹配的记录</div>';
      document.getElementById('shown').textContent = box.querySelectorAll('.item').length;
    }
    function esc(s){return String(s||'').replace(/[&<>"]/g,m=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[m]))}
    function setCat(c){
      catFilter=c;
      document.querySelectorAll('.filters button[data-cat]').forEach(b=>b.classList.toggle('on',b.dataset.cat===c));
      render();
    }
    function setGrade(g){
      gradeFilter=g;
      document.querySelectorAll('.grade-filters button').forEach(b=>b.classList.toggle('on',b.dataset.grade===g));
      render();
    }
    document.getElementById('q').addEventListener('input',render);
    render();
    """

    js = js.replace("__DATA__", data_json)
    cats_html = "".join(
        f'<button data-cat="{esc(c)}" class="{"on" if c=="全部" else ""}" onclick="setCat(\'{c}\')">{esc(c)}{f" ({cat_count.get(c,0)})" if c!="全部" else ""}</button>'
        for c in ["全部"] + CAT_ORDER
    )
    grade_html = "".join(
        f'<button data-grade="{k}" class="{"on" if k=="all" else ""}" onclick="setGrade(\'{k}\')">{lab} ({grade_count.get(gk,0) if gk else len(cards)})</button>'
        for k, gk, lab in [("all", None, "全部等级"), ("red","red","🔴 高危"), ("yellow","yellow","🟡 结构变更"), ("green","green","🟢 一般写")]
    )
    s = data["stats"]
    html_doc = f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>Claude 操作可视化</title>
<style>{css}</style></head><body>
<div class="wrap">
  <h1>Claude 对 Supabase 做了什么</h1>
  <p class="lead">逐条翻译自原始会话日志，并由规则器（rules.json）分级。SQL 原文与服务端结果均可展开核对。分级只是风险提示，终判权在你。</p>
  <div class="stats">
    <div class="stat"><b>{s['total']}</b><span>完整 MCP 调用</span></div>
    <div class="stat"><b>{s['write']}</b><span>会改库的操作</span></div>
    <div class="stat"><b>{s['grades'].get('red',0)}</b><span>🔴 高危</span></div>
    <div class="stat"><b>{s['grades'].get('green',0)}</b><span>🟢 一般写</span></div>
    <div class="stat"><b>{s['disc']}</b><span>口径差异（论文/完整）</span></div>
    <div class="stat"><b>{s['err']}</b><span>其中报错</span></div>
  </div>
  <div class="toolbar">
    <input id="q" placeholder="搜索：表名、邮箱、白话说明、信号、你当时说的话…">
    <div class="filters grade-filters">{grade_html}</div>
    <div class="filters">{cats_html}</div>
    <div class="legend">
      <b>等级徽标</b>：🔴 命中认证表写入/权限操纵/危险 DDL/批量写 · 🟡 无信号结构变更 · 🟢 业务表一般写（本数据 0 条结构变更判黄）。<br>
      <b>时间节点</b>：<span class="dot r"></span>最近会话（{esc(latest_session)}）标红 · <span class="dot g"></span>更早历史标绿——与风险等级无关。<br>
      <b>口径差异</b>：完整规则相对论文 v0.1 预置信号，补 8 条漏报、纠 1 条误报（51/12 → 58/5）。当前显示 <b id="shown">0</b> 条
    </div>
  </div>
  <div class="timeline" id="cards"></div>
</div>
<script>{js}</script>
</body></html>"""

    with open(OUT, "w", encoding="utf-8") as f:
        f.write(html_doc)
    print("OK ->", OUT)
    print("write=%d readonly=%d err=%d" % (s["write"], s["readonly"], s["err"]))
    print("cats=", dict(cat_count))

if __name__ == "__main__":
    main()
