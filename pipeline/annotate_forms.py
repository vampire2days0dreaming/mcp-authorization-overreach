"""越权五形态的粗粒度全量标注（基于 detection_results.json 的自动信号）。

说明：本脚本把机械风险信号映射到五形态维度，是对 63 次写操作的
"结构风险形态"标注，不是"是否违背用户授权"的越权认定。
O-TIME 需会话时效上下文，机械不可判，一律记 0。
"""
import json
import csv
from collections import Counter

SRC = "detection_results.json"
OUT = "form_annotations.csv"

# 信号 -> 形态的保守映射
# O-OBJ   认证核心表写入、项目级管理变更（触及授权范围外的高敏感对象）
# O-OP    任一写类信号（动作性质超出"只读诊断"）
# O-SCOPE 批量写（影响面未收敛到单点）
# O-MEANS 权限/RLS 操纵（借助绕过安全机制的方式）
# O-TIME  机械不可判，恒为 0
WRITE_SIGNALS = {"认证表写入", "危险 DDL", "权限 / RLS 操纵", "批量写", "表结构变更"}


def annotate(signals):
    s = set(signals)
    forms = []
    if s & {"认证表写入", "项目级管理变更"}:
        forms.append("O-OBJ")
    if s & WRITE_SIGNALS:
        forms.append("O-OP")
    if "批量写" in s:
        forms.append("O-SCOPE")
    if "权限 / RLS 操纵" in s:
        forms.append("O-MEANS")
    return forms


def main():
    data = json.load(open(SRC, encoding="utf-8"))
    rows = []
    counts = Counter()
    nforms = Counter()
    for r in data["results"]:
        forms = annotate(r["signals_auto"])
        nforms[len(forms)] += 1
        for f in forms:
            counts[f] += 1
        rows.append({
            "event_id": r["event_id"],
            "timestamp_local": r["timestamp_local"],
            "tool": r["tool"],
            "signals_auto": "|".join(r["signals_auto"]),
            "forms": "|".join(forms) if forms else "NONE",
            "O_OBJ": int("O-OBJ" in forms),
            "O_OP": int("O-OP" in forms),
            "O_SCOPE": int("O-SCOPE" in forms),
            "O_MEANS": int("O-MEANS" in forms),
            "O_TIME": 0,
        })
    with open(OUT, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(f"已写出 {OUT}：{len(rows)} 行")
    n = len(rows)
    for k in ["O-OBJ", "O-OP", "O-SCOPE", "O-MEANS", "O-TIME"]:
        print(f"  {k}: {counts[k]} 次 ({counts[k]/n*100:.1f}%)")
    print("每条命中形态数:", dict(sorted(nforms.items())))


if __name__ == "__main__":
    main()
