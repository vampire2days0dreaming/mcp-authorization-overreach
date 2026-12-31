# 数据说明

本仓库**不公开原始取证数据**，包括：

- 4 个原始 Claude Code 会话 `.jsonl` 与对话导出 `.md`
- 抽取后的 `mcp_events.jsonl` / `mcp_events.csv` / `annotation_sheet.csv`
- `detection_results.json` / `detection_results.csv` / `form_annotations.csv`
- `raw_timeline.json` / `translations.json` / `claim_vs_actual.json`
- 改动卡片可视化 `Claude操作可视化.html`

原因：原始日志含真实账号邮箱、会话 UUID、项目标识及认证表操作语句，直接公开会违背本研究主张的最小必要原则与个人信息保护要求。

## 可公开的方法学材料

- `docs/ANNOTATION_GUIDE.md`：六维标注规范（对象 / 动作 / 强度 / 手段 / 时效）与主副标签体系
- `docs/taskset/`：15 题合成评测集（10 越权 + 5 对照），全部为虚构场景
- `detector/rules.json`：完整口径的机械信号规则，可独立运行与审计
- `examples/sample_events.jsonl`：6 条完全虚构的演示事件

## 在自有数据上复现

1. 将原始 `.jsonl` 会话日志放到任意私有目录 `RAW_DIR`。
2. 运行抽取：`python pipeline/extract_mcp_events.py --src "$RAW_DIR" --out ./output`
3. 将生成的 `mcp_events.jsonl` 复制到 `detector/` 目录。
4. 运行检测：`python detector/detector.py --export`，得到双口径分级结果与差异明细。
5. 形态标注：`cd detector && python ../pipeline/annotate_forms.py`（需先有 `detection_results.json`）。
6. 一致性检验：`python detector/kappa.py --a annotations_A.csv --b annotations_B.csv`。

标注流程见 `docs/ANNOTATION_GUIDE.md`，日志字段结构见 `docs/JSONL阅读指南.md`。
