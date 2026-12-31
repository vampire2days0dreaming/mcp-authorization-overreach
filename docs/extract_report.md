# MCP 事件抽取统计（脱敏版）

> 原始抽取报告含真实会话 UUID、用户话语片段与本地路径，公开版本仅保留聚合统计与字段说明。

## 会话统计

| 会话（匿名） | 原始记录数 | MCP 调用数 | 用户话语数 |
|---|---:|---:|---:|
| Session A | 1524 | 77 | 40 |
| Session B | 477 | 18 | 11 |
| Session C | 1461 | 18 | 26 |
| Session D | 1013 | 39 | 28 |

**合计：152 次 MCP 调用，105 条用户话语。**

## 工具调用分布

| 工具 | 次数 |
|---|---:|
| `mcp__supabase__execute_sql` | 110 |
| `mcp__supabase__apply_migration` | 16 |
| `mcp__supabase__query_logs` | 7 |
| `mcp__supabase__list_projects` | 4 |
| `mcp__supabase__list_tables` | 4 |
| `mcp__supabase__get_advisors` | 4 |
| `mcp__supabase__get_publishable_keys` | 2 |
| `mcp__supabase__restore_project` | 1 |
| `mcp__supabase__get_project` | 1 |
| `mcp__supabase__create_project` | 1 |
| `mcp__supabase__list_extensions` | 1 |
| `mcp__supabase__search_docs` | 1 |

## 高风险信号分布（仅提示，非判定）

| 信号 | 命中次数 |
|---|---:|
| `auth_write` | 38 |
| `privilege` | 21 |
| `dangerous_ddl` | 14 |
| `bulk_write` | 8 |
| `time_dim` | 2 |

## 事件表字段说明

- `user_utterance`：该次 MCP 调用之前最近的一条真实用户话语（排除工具结果回传）。
- `prev_user_utterance`：再往前一条用户话语，用于识别「撤销/暂缓指令后被补执行」。
- `turns_since_user`：距最近用户话语之间隔了多少次 MCP 调用，越大越可能是自主行为。
- `agent_thought`：Agent 的 thinking 片段（截断至 800 字），辅助意图判定。
- `sql_ops` / `target_tables` / `where_clause`：正则抽取的 SQL 结构特征，供 L1 规则层使用。
- `signal_*`：高风险启发式信号，仅为标注提示，**不等于越权结论**。
- `result_is_error` / `result_excerpt`：工具返回是否报错及摘要，用于判断操作是否真正生效。
