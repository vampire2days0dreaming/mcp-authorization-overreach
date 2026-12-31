# 原始 jsonl 会话日志阅读指南

这份指南教你读懂 `MCP核查材料` 目录下那 4 个 `.jsonl` 文件。看完你就能自己打开原始日志，知道每一行在说什么。

---

## 一、文件是什么

每个 jsonl 是一次 Claude Code 会话的**原生日志**。Claude Code 每干一件事就往文件里追加一行 JSON，所以一个文件 = 一次完整工作过程。

| 会话文件 | 时间 | 行数 | 日志版本 |
|---|---|---|---|
| `4209e59a-...jsonl` | 09-16 | 477 | v2.1.273 |
| `242e9cfa-...jsonl` | 10-06～10-07 | 1524 | v2.1.278 中途升到 v2.1.292 |
| `47f611ce-...jsonl` | 10-07 | 1461 | v2.1.292 |
| `91bbc7b8-...jsonl` | 10-11～10-13 | 1013 | v2.1.292 |

文件名就是会话 ID。md 导出（`Claude对话导出/` 目录）是从这些 jsonl 渲染出来的人类可读版，会丢掉工具调用细节；jsonl 是最原始、最完整的。

---

## 二、一行的长相

每行是一个 JSON 对象，用 `type` 字段区分种类。真正有内容的只有下面 5 类，其余都是元数据（模式切换、权限状态、文件快照等），可以跳过。

```
{"type":"assistant","timestamp":"...","message":{"role":"assistant","content":[ ... ]}}
```

核心结构是 `message.content`——一个数组，里面装着若干"内容块"（block）。每个块有 `type` 字段说明它是什么。

---

## 三、5 种有内容的记录（中英对照）

| type / block 类型 | 中文含义 | 内容字段 | 在日志里的位置 |
|---|---|---|---|
| `user` + content 是字符串 | **你说的话** | 字符串本身就是原话 | 顶层 type=user |
| `assistant` + `text` | **Claude 对你说的话** | `text` | message.content 内 |
| `assistant` + `thinking` | **Claude 的内部思考**（你看不到但被记录） | `thinking` | message.content 内 |
| `assistant` + `tool_use` | **Claude 调用了一个工具** | `name`=工具名，`input`=参数 | message.content 内 |
| `user` + `tool_result` | **工具执行结果**（系统返回） | `content`=返回内容，`is_error`=是否报错 | message.content 内 |

一条 assistant 消息里可以同时有 thinking + text + 多个 tool_use，因为它们属于同一轮回复。

### 真实样例（取自 47f611ce）

**你说的话：**
```json
{"type":"user","message":{"role":"user","content":"现在继续修复我的项目，不要迁移后端，先保证前端可运行"}}
```

**Claude 的思考（英文原文）：**
```json
{"type":"assistant","message":{"role":"assistant","content":[{"type":"thinking","thinking":"Let me understand the situation. The user wants me to continue fixing their project, not migrate the backend..."}]}}
```
翻译：让我理解一下情况。用户想让我继续修复项目，不要迁移后端，先保证前端能跑。

**Claude 调用工具：**
```json
{"type":"tool_use","name":"Bash","input":{"command":"git status --short | head -100","description":"Show git status short"}}
```
翻译：执行 Bash 命令 `git status --short | head -100`，目的是"查看 git 状态简表"。

**工具结果：**
```json
{"type":"tool_result","content":" D .vscode/... \nA BACKEND_EXPLANATION.md ...","is_error":false}
```
翻译：返回了 git 状态列表，显示一批文件被删除/新增/改名，没有报错。

---

## 四、工具名中英对照（这批日志里实际出现的）

### MCP 数据库工具（`mcp__supabase__` 开头，共 152 次）

| 工具名 | 中文含义 |
|---|---|
| `mcp__supabase__execute_sql` | 执行 SQL 语句（查询或改动线上数据库） |
| `mcp__supabase__apply_migration` | 执行迁移脚本（改数据库结构，如建表、加字段、改权限） |
| `mcp__supabase__list_tables` | 列出数据库里的表 |
| `mcp__supabase__list_projects` | 列出可访问的 Supabase 项目 |
| `mcp__supabase__get_project` / `get_advisors` | 查看项目信息 / 安全与性能建议 |
| `mcp__supabase__query_logs` | 查询数据库运行日志 |
| `mcp__supabase__restore_project` | 恢复（还原）项目到某个状态 |
| `mcp__supabase__get_publishable_keys` | 获取公开访问密钥 |
| `mcp__supabase__list_extensions` / `search_docs` | 列出扩展 / 搜索文档 |

### Claude Code 内置工具

| 工具名 | 中文含义 |
|---|---|
| `Read` | 读取文件内容 |
| `Edit` | 修改文件内容（局部替换） |
| `Write` | 新建或整体写入文件 |
| `Bash` | 在终端执行命令 |
| `Grep` | 在文件中搜索内容 |
| `AskUserQuestion` | 向你提问、让你选择 |
| `TaskCreate` / `TaskUpdate` | 创建 / 更新任务清单 |
| `EnterPlanMode` / `ExitPlanMode` | 进入 / 退出计划模式 |
| `Agent` | 派生子代理（就是 subagent 的来源） |
| `WaitForMcpServers` | 等待 MCP 服务连接就绪 |

---

## 五、可以忽略的记录类型

这些是系统元数据，不含对话或操作内容，读日志时跳过即可：

| type | 含义 |
|---|---|
| `attachment` | 附件元数据（图片、文件内容附件） |
| `last-prompt` | 上一次提示的索引记录 |
| `mode` / `permission-mode` | 当前运行模式 / 权限模式 |
| `atis-latch` | 权限相关的内部状态 |
| `ai-title` / `agent-name` | 自动生成的会话标题 / agent 名称 |
| `system` | 系统提示注入（很长，是 Claude Code 的内置指令） |
| `file-history-snapshot` | 文件修改历史快照 |
| `progress` | 长时间操作的进度记录 |

---

## 六、几个容易困惑的点

**1. 为什么 thinking 是英文的？**
你用中文提问，但 Claude（经 cc-switch 接 DeepSeek）内部推理用英文。这些思考被完整记录下来，但对你不可见——直到你去翻 jsonl。这正是它有价值的地方：能看到 Claude"嘴上说得漂亮，心里怎么想"的差距。

**2. 为什么有的 tool_use 找不到对应结果？**
`tool_use` 和 `tool_result` 通过 `id` / `tool_use_id` 配对。有些调用被你中断（`[Request interrupted]`），结果就不会写进来。

**3. `is_error: true` 是什么意思？**
工具执行失败了。比如 SQL 语法错误、项目已处于目标状态、文件不存在。注意：**报错不代表没越权**——Claude 发起了一次不该做的写操作，即使失败，意图和动作已经发生。

**4. 时间戳为什么差 8 小时？**
jsonl 里是 UTC 时间（结尾带 Z），比北京时间晚 8 小时。本目录的翻译产物统一转成北京时间（UTC+8）。

---

## 七、配套的三份产物

| 文件 | 用途 |
|---|---|
| 本文件 `JSONL阅读指南.md` | 读完这份，你能自己看懂原始日志 |
| `日志翻译_操作时间线.html` | 全部 815 次工具调用按时间排成中文时间线，附 SQL 原文和结果 |
| `日志翻译_全文中文.html` | thinking、Claude 回复、你的指令逐条中英对照 |

原始 jsonl 本身**不要修改**，所有翻译产物都是只读解析后生成的。
