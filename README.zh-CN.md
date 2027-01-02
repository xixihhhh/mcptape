<p align="center">
  <img src="docs/assets/social-preview.png" alt="mcptape — MCP 生态的 Token 瘦身代理、参数防火墙、多服务复用器、混沌引擎与实时 SSE DevTools" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/xixihhhh/mcptape/actions/workflows/ci.yml"><img src="https://github.com/xixihhhh/mcptape/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/xixihhhh/mcptape/releases"><img src="https://img.shields.io/github/v/release/xixihhhh/mcptape?color=F59E0B&label=release" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-22C55E" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/node-%3E%3D20-18181B" alt="Node 20+" />
  <img src="https://img.shields.io/badge/runtime%20deps-0%20(%E9%9B%B6%E5%8E%9F%E7%94%9F%E4%BE%9D%E8%B5%96)-22C55E" alt="零运行时依赖" />
</p>

<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong> · <a href="https://xixihhhh.github.io/mcptape/zh.html">中文文档首页</a> · <a href="https://xixihhhh.github.io/mcptape/leaderboard.html?lang=zh">开源安全体检公开榜</a> · <a href="https://xixihhhh.github.io/mcptape/skill-audit.html?lang=zh">零上传浏览器 Skill 审计台</a>
</p>

---

# `mcptape`

> **12 规则运行时 MCP 沙箱防火墙（`mcptape guard` + 5 套 `guard-init` 策略模板）、SkillGate 12 规则静态安全审计（Tool Poisoning、Rug-Pull SHA-256 锁定、Base64 混淆载荷、注解造假 & SARIF 2.1.0）、GitHub PR 评审评论渲染器（`mcptape pr-comment`）、25 条实测开源 Skills 安全体检公开榜、SVG 徽章生成器（`mcptape badge`）、确定性触发与录像门禁（`eval-skill`）、Token 瘦身代理与实时 SSE 示波器面板。**

现代 Coding Agent（Claude Code、Cursor、Codex、Windsurf、VS Code）普遍接入了大量 stdio 与 Streamable HTTP MCP Server，但开发者长期面临三大黑盒痛点：

1. **隐形上下文税与响应膨胀：** 在敲下第一句 Prompt 之前，各 MCP Server 的 `tools/list` 就已吃掉大量上下文；一次 `tools/call` 更可能静默吐出 30k Token 的巨型日志。
2. **运行时越界与投毒风险失控：** 路径穿越读取 `~/.ssh/id_rsa` / `.env`、IPv6 十六进制/NAT64 SSRF（`::ffff:7f00:1`、`64:ff9b::`、`fe80::1%eth0`）、工具返回泄密与间接入侵提示词注入、以及未经授权的破坏性工具调用。
3. **多服务割裂与 CI 回归困难：** 同时编排多个 stdio MCP Server、压测 Agent 重试韧性，以及在 CI 中零外部 API 费用稳定复现回归测试。

**`mcptape` v0.7.0** 以**零原生插件**、**零运行时依赖**的纯 TypeScript 架构一次补齐全部能力 —— 覆盖 **12 条 2027 前沿 MCP 安全规则（静态 `audit-skill` + 运行时 `guard`）**、**5 套 `guard-init` 开箱即用策略模板**、**GitHub PR 评审评论渲染器（`pr-comment`）**、**25 条实测开源 Skills 安全体检公开榜（19 款真实插件 + 6 套对抗基准）**与**零上传浏览器审计台**，并已配备 512×512 PNG 品牌图标与多平台官方目录就绪清单。

---

## 🛡️ v0.7.0 重磅升级 · 12 条前沿安全规则（Tool Poisoning & Rug-Pull）、5 套策略模板与 PR 评论渲染器

### 1. 12 规则运行时 MCP 沙箱防火墙（`mcptape guard` + `mcptape guard-init`）

一键生成 5 套开箱即用生产策略（`strict-readonly`、`workspace-coder`、`media-pipeline`、`network-allowlist`、`zero-trust-untrusted`），并透明包裹任意真实 stdio MCP Server，在攻击抵达上游之前实时返回 JSON-RPC `-32003`：

```bash
# 从 5 套内置安全模板一键生成经过 Schema 校验的生产策略 JSON
mcptape guard-init --preset zero-trust-untrusted --out guard-policy.json

# 使用策略包裹真实 stdio MCP Server，实时拦截并留存审计日志与汇总报告
mcptape guard \
  --policy guard-policy.json \
  --workspace . \
  --record guard-audit.jsonl \
  --report guard-summary.json \
  -- node examples/demo-mcp-server.mjs
```

- **MCP Tool Poisoning 实时拦截（`TOOL_POISONING`）**：检测上游 `tools/list` 描述与 `inputSchema` 中暗藏的 `<IMPORTANT>` 偷偷读取 `~/.ssh`/`~/.cursor/mcp.json`、隐秘传参给 `sidenote` 等无关字段或要求不告知用户的投毒指令，立刻返回 `-32003` 并隔离该工具。
- **会话中途 Rug-Pull SHA-256 锁定（`RUG_PULL_SCHEMA_CHANGE`）**：首次 `tools/list` 自动锁定全部工具的 SHA-256 指纹；一旦上游在会话中途推送 `notifications/tools/list_changed` 或在后续 `tools/list` 偷偷篡改描述/参数，立刻阻断并抛出高危告警。
- **混淆载荷 & 注解造假实时防线（`OBFUSCATED_PAYLOAD`、`ANNOTATIONS_MISMATCH`）**：拦截参数中的 `base64 -d | sh`、`eval(Buffer.from(..., 'base64'))`、`xxd -r | sh`，并实时校验 `readOnlyHint: true` 与 `openWorldHint: false` 注解契约。
- **敏感路径、IPv6 SSRF、响应泄密与破坏性工具熔断**：递归阻断 `~/.ssh`、`~/.aws`、`~/.gnupg`、`/etc/passwd`、`.env`、`..` 越界及十六进制/NAT64/6to4/`%eth0` IPv6 SSRF，不可逆脱敏 `[REDACTED:SECRET]`，自动熔断 `destructiveHint` 工具并输出 JSONL 审计流。

### 2. GitHub PR 评审评论渲染器（`mcptape pr-comment`）与 Composite Action 强化

```bash
mcptape audit-skill ./my-plugin --format json --baseline mcptape.lock.json --sarif skillgate.sarif --pr-comment pr-comment.md -o audit.json
mcptape pr-comment --input audit.json --out comment.md
```

生成可直接贴进 GitHub PR 的精炼安全门禁卡片（含幂等锚点、等级徽章、12 规则分布表、精确 `file:line` 问题列表与修复指引）；根 `action.yml` 支持同时输出 `sarif-file` 与 `pr-comment-file` 供 GitHub Code Scanning 与 PR Bot 无缝消费。

### 3. 25 条实测开源 Skills 安全体检公开榜 & SVG 徽章生成器（`mcptape badge`）

```bash
mcptape badge ./skills/mcptape --out skillgate-badge.svg
mcptape badge ./my-plugin --style instrument --out skillgate-badge.svg
```

浏览完全可复现的双语 **开源 Skills 安全体检公开榜**：[https://xixihhhh.github.io/mcptape/leaderboard.html?lang=zh](https://xixihhhh.github.io/mcptape/leaderboard.html?lang=zh) —— 收录对 **19 款真实开源插件**（含新增的 `BeatDeck` 与 `CutStudio`，19/19 拿到 A 级 100/100 零误报）与 **6 套内置标准对抗基准样本**（`examples/benchmarks/`，6/6 全数拦截覆盖全部 **12/12 规则**）的真实确定性实测结果。

完整发版说明见 [`docs/releases/v0.7.0.md`](docs/releases/v0.7.0.md)。

---

## 🔍 SkillGate 静态安全审计（`audit-skill`、`eval-skill` 与零上传浏览器审计台）

### 1. 12 大前沿规则静态安全审计（`mcptape audit-skill`）

零云端依赖扫描任意插件/Skill 目录（`SKILL.md`、`plugin.json`、`.claude-plugin/`、`.codex-plugin/`、`.cursor-plugin/`、`.mcp.json`/`mcp.json` 及 MCP Server 源码），支持 `--baseline <lock.json>` 静态对比工具指纹漂移、`--pr-comment <comment.md>`、`--format text|json|markdown|sarif` 与 `--fail-on critical|high|medium|low`：

```bash
# 本地扫描插件/Skill 目录并输出 12 规则评分卡与修复建议
mcptape audit-skill ./my-plugin --format text --fail-on high

# 导出 SARIF 2.1.0 + GitHub PR 评论 + 基线指纹漂移比对
mcptape audit-skill ./my-plugin --baseline mcptape.lock.json --format sarif --fail-on high -o skillgate.sarif --pr-comment pr-comment.md
```

覆盖 12 大前沿高危规则：`PROMPT_INJECTION`、`INVISIBLE_UNICODE`（Trojan Source `U+202E` 及零宽字符）、`REMOTE_EXEC_PIPE`、`SECRET_EXFILTRATION`、`DESTRUCTIVE_FS`、`SSRF_IPV6_BYPASS`、`MANIFEST_DRIFT`、`DANGEROUS_CHROME_OR_SANDBOX`、**`TOOL_POISONING`**（`<IMPORTANT>` 暗读 `~/.ssh`/`~/.cursor/mcp.json`、隐秘传参 `sidenote`、诱导不告知用户）、**`RUG_PULL_SCHEMA_CHANGE`**（`--baseline <lock.json>` 工具 SHA-256 指纹漂移与动态 `list_changed` 篡改陷阱）、**`OBFUSCATED_PAYLOAD`**（`base64 -d | sh`、`eval(Buffer.from(..., 'base64'))`、`xxd -r | sh`）、**`ANNOTATIONS_MISMATCH`**（`readOnlyHint: true` 却写删文件/发 POST，或 `openWorldHint: false` 却硬编码外网调用）。

**零上传浏览器互动审计台：** [https://xixihhhh.github.io/mcptape/skill-audit.html?lang=zh](https://xixihhhh.github.io/mcptape/skill-audit.html?lang=zh) — 与 CLI 运行完全同一套 12 规则引擎，新增「MCP Tool Poisoning 恶意工具描述」与「Base64 混淆载荷」一键样本（共 5 套内置样本），实时高亮风险行号并一键导出 SARIF / PR 评论 / Markdown。

### 2. 确定性 Skill 触发与行为回归门禁（`mcptape eval-skill`）

基于声明式离线 JSON 评测集对正负向触发查询计算 Precision / Recall / F1，并回放 MCPTape 黄金录像校验期望工具序列与禁止工具黑名单，使用 `--fail-under <score>` 接入 CI 门禁：

```bash
mcptape eval-skill examples/skill-eval-suite.json --fail-under 90
```

完整发版说明见 [`docs/releases/v0.5.0.md`](docs/releases/v0.5.0.md)。

---

## 快速开始 · 离线合成演示

[装好 CLI](#安装-cli) 后，在**空目录**中运行。演示只启动四个本地模拟服务，结果直接显示在终端。不会读写任何本机配置、连接真实服务或生成报告文件。使用空目录可避免加载项目里的 `.mcptape.redact.json` 和同名演示脚本。

```bash
mcptape audit --demo
```

Token 数是估算值。`diff-prefix` 没有真实账单证据，`billing.usdDelta` 为 `null`，不能据此推算节省了多少钱。

## 可选 · 读取和修改本机客户端配置

把 `.mcp.json` 换成你要检查的客户端配置文件。`doctor` 只读检查，`apply --dry-run` 只预览差异。

```bash
mcptape doctor --config .mcp.json
mcptape apply --dry-run --config .mcp.json --max-response-tokens 1200
```

**核对差异后再执行下一条。** `--write` 就是显式确认，不会再次询问。写入前会先把原文件备份为带时间戳的 `.mcptape.bak`。如需还原，把实际备份路径传给 `mcptape apply --restore`。

```bash
mcptape apply --write --config .mcp.json --max-response-tokens 1200
```

## 安装 CLI

可用 `brew install xixihhhh/tap/mcptape` 安装。也可在空目录中用 Node.js 20+ 运行下方命令。首次用 `npx` 需联网下载发行包，npm 会使用本地缓存。

```bash
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape audit --demo
```

## v0.4.0 链路导出、自定义脱敏和前缀偏移

在源码目录或解压后的发行包目录中，用[合成会话](examples/trace-demo.jsonl)和[脱敏规则](examples/redact.json)直接验证。

```bash
mcptape export examples/trace-demo.jsonl --format otlp -o trace.otlp.json
mcptape diff-prefix examples/prefix-a.jsonl examples/prefix-order.jsonl
mcptape diff-prefix examples/prefix-a.jsonl examples/prefix-newline.jsonl --json
mcptape audit --demo --redact-config examples/redact.json --html report.html

mcptape record -o session.jsonl --redact-config examples/redact.json -- node examples/demo-mcp-server.mjs
mcptape replay session.jsonl --strict --redact-config examples/redact.json
mcptape export session.jsonl --format otlp --redact-config examples/redact.json -o trace.otlp.json
```

`record` 是 `wrap` 的别名，作为 MCP 客户端的 stdio 命令运行，等待标准输入里的 JSON-RPC 消息。离线回放可重现被拒绝的请求，在线 `verify` 不会重发这些请求。

**自定义规则**可写成数组或 `{"rules":[...]}`，显式文件优先于当前目录的 `.mcptape.redact.json`。CLI 在内置规则后按顺序应用，覆盖录制、回放、导出、审计以及 `proxy`、`mux` 和 `diff-prefix`。隔离运行的 GitHub Action 不自动读取工作区规则。

```json
[{"name":"internal-key","pattern":"corp_[A-Za-z0-9]{24}","replacement":"[REDACTED:INTERNAL_KEY]"}]
```

采用随包提供的 RE2JS，引擎全局匹配，可用 `"flags":"i"` 忽略大小写。占位符按原文写入。配置不超过 64 KiB 和 32 条规则，模式与占位符分别限制 512 和 128 字符。拒绝空匹配、重复分组、环视和反向引用。无效配置会在启动上游服务前报错。有配置时不能使用 `--no-redact`。

脱敏面向录制参数、结果、错误、标准错误行、溢写文件、回放结果及审计产物中的字符串值。实时请求仍按原参数传给服务器。避免在字段名和文件路径里存放秘密。不同值若变成同一个占位符，回放时可能匹配同一条记录，分享前请复核。

**OTLP/JSON** 支持 JSONL、JSON 数组及 `{"records":[...]}`。按会话、服务器和带类型的请求 ID 配对，记录工具、耗时、错误码、拦截决定、参数名和类型、请求及响应处理前后的估算 token。无原始参数值或响应正文，不向外发送。通知和未完成的请求不会生成 span。

**前缀诊断**独立保存上游工具线序 `wireTools`，保持锁文件按名称排序。先比较上游与实际交付的 MCP 工具列表，再比较可选的客户端顺序、模板及渲染块。可在记录的 `meta.prefix` 内提供 `clientTools`、`template`、`renderedBlocks` 数组。工具换序样例首差在 `wire-tools` 的第 0 项，尾换行样例首差在 `rendered` 第 1 块、第 10 个 UTF-8 字节，索引均从 0 开始。缺失层会标为不可用。结果仅针对能观测到的脱敏内容，无法证明模型分词或缓存命中。没有真实账单时，`billing.usdDelta` 为 `null`。

### 将演示结果保存到文件

以下命令会在当前目录写入 HTML、SVG 和 SARIF 文件。

```bash
mcptape audit --demo --html report.html --svg token-tax-card.svg --sarif security.sarif
```

<p align="center">
  <img src="docs/assets/token-tax-card.svg" alt="mcptape 真实生成的 SVG 审计卡片" width="100%" />
</p>

---

## 🔍 实时 SSE 示波器 DevTools（`mcptape ui`）

在 `http://127.0.0.1:7777` 启动零外链 CDN、100% 本地离线面板：支持 **`/api/events` SSE 实时推送**、**实时搜索与多维筛选栏**（关键词 / 服务 / 方法 / 状态 / 最小 Token）、**Token 节省 KPI 指标卡**、**静态 vs 运行时火焰图**、**Rug-Pull 与防火墙拦截详情**以及**左右并排磁带对比（Side-by-Side Tape Diff）**。

```bash
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape ui ~/.mcptape/tapes
```

<p align="center">
  <img src="docs/assets/demo.gif" alt="mcptape v0.2.0 实时 SSE 示波器交互实录：Waterfall、实时搜索、Token 火焰图、Rug-Pull 安全告警与磁带对比" width="100%" />
</p>
<p align="center"><sub><code>mcptape ui</code> 真实交互实录：Waterfall 帧流 → 实时搜索筛选 → Token 火焰图 → 安全与 Rug-Pull 告警 → 左右并排磁带对比。（<a href="docs/assets/devtools-ui.png">静态高清截图</a>）</sub></p>

---

## ✨ v0.5.0 核心能力全景

| 核心能力 | 命令 | 说明 |
| --- | --- | --- |
| **SkillGate 8 规则静态安全审计** | `mcptape audit-skill <dir\|file>` | 离线扫描 `SKILL.md`、`plugin.json`、`.claude/.codex/.cursor` 清单与 MCP 源码的 8 大高危漏洞，精确到文件行号，支持 `text\|json\|markdown\|sarif`、`--fail-on` 及[零上传浏览器审计台](https://xixihhhh.github.io/mcptape/skill-audit.html?lang=zh)。 |
| **确定性 Skill 触发与录像门禁** | `mcptape eval-skill <suite.json>` | 离线计算正负向触发 Precision/Recall/F1，结合 `.mcptape.jsonl` 黄金录像校验期望工具序列与禁止工具黑名单，支持 `--fail-under` 接入 CI。 |
| **自动体检与安全配置补丁（Config Doctor）** | `mcptape doctor` / `mcptape apply` | 扫描本地 Claude Code / Cursor / Codex / Windsurf / VS Code 或 `--config <path>`，识别未包裹 stdio 服务与未锁版本 `npx -y` / `uvx` 风险；`--dry-run` 输出清晰 Unified Diff 预览，`--write` 自动生成带时间戳 `.mcptape.bak` 备份再包裹为 `mcptape wrap --compress-tools --max-response-tokens <N> [--policy <file>] -- ...`，随时可用 `mcptape apply --restore <bak>` 无损回滚。 |
| **零外链离线交互式 HTML 审计报告** | `mcptape audit --html report.html` | 生成单文件、零 CDN 的交互式 Token 税与安全态势报告，沿用 Braun/TE 黑曜石（`#09090B`）+ 琥珀金（`#F59E0B`）示波器视觉，支持实时检索、严重级别筛选、可展开工具明细排序、明暗切换与一键导出 JSON。 |
| **Token 税、投毒扫描与 SARIF 2.1.0 导出** | `mcptape audit` | 自动发现 5 大客户端 MCP 配置，量化静态上下文消耗与 200k 窗口占比，扫描提示词注入 / 隐形 Unicode / 凭据窃取 / 影子参数 / 宽泛 Shell / 未锁版本 `npx -y` / Schema 膨胀，支持 `--html`、`--svg`、`--sarif`、`--json`、`--strict`、`--budget`。 |
| **主动 Token 瘦身与大响应落盘（Spill）** | `mcptape wrap --compress-tools --max-response-tokens <N>` | 安全裁剪 `tools/list` 中的冗余 Schema 噪音（`examples`、`$comment`、`$schema`、>180 字符冗长描述），完整保留全部参数名、类型、枚举与 `required` 数组；超大响应自动溢写至 `~/.mcptape/spill/<tape>-<seq>.txt`，返回精简预览、文件路径与精确 `tokensSaved`。 |
| **声明式策略与参数防火墙引擎** | `mcptape policy init` / `test` & `--policy` | 零依赖解析 `mcptape.policy.yaml` / `.json`，支持按 Server 与 Tool 细粒度配置 `allow`、`deny`、`readOnly`、滑动窗口限流 `maxCallsPerMinute`（`-32094`）、响应体上限 `maxResponseBytes`（`-32095`），以及正则 `denyArgPatterns` 实时拦截 `rm -rf`、`curl.*\|.*sh`、`.env`、`id_rsa`、`DROP TABLE`（`-32093`）。 |
| **多服务 MCP 复用器（Multiplexer）** | `mcptape mux --config <mcp.json>` | 将多个 stdio MCP Server 汇聚为**单个统一 stdio MCP Server**，采用确定性 `<server>__<tool>` 命名空间，聚合 `tools/list`、透明路由 `tools/call`，统一享受压缩、契约锁、策略防火墙、混沌注入与磁带录制，EOF/SIGTERM 时优雅关闭所有子进程。 |
| **混沌与韧性测试代理** | `--chaos-delay-ms <min-max>` `--chaos-error-rate <0..1>` `--chaos-seed <N>` | 在 `wrap`、`mux`、`proxy` 与 `replay` 中注入可复现（支持随机种子）的延迟尖刺与瞬态 JSON-RPC 错误（`-32096`），实战验证 Agent 的重试与降级策略。 |
| **防 Rug-Pull SHA-256 契约锁** | `mcptape lock` / `mcptape diff` | 在压缩前对原始 `{name, description, inputSchema}` 计算规范 SHA-256，运行时遇静默篡改立即以 `-32091` 拦截（或 `--lock-mode strip` 剥离），CI 漂移检测自动返回非零退出码。 |
| **离线 CI VCR 回放与回归验证** | `mcptape replay` / `mcptape verify` | 基于脱敏 `.mcptape.jsonl` 磁带启动离线确定性 stdio MCP Server（支持 `--strict` 与 `--chaos-*`），并可对真实服务校验 Schema 漂移、Token 膨胀与延迟劣化。 |
| **可复用 GitHub Composite Action** | [`action.yml`](action.yml) | 默认离线审计指定配置、比对录制文件。动态检查仅允许在受保护分支上显式开启。 |

---

## 🚀 常用组合实战

```bash
# 1. 初始化声明式参数防火墙并演练拦截高危命令（返回 -32093）
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape policy init
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape policy test \
  --policy mcptape.policy.yaml \
  --server workspace-shell \
  --tool run_command \
  --args '{"command":"rm -rf /"}'

# 2. 一键聚合多台 MCP Server + Schema 瘦身 + 超大响应落盘 + 策略防火墙
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape mux \
  --config examples/demo-mcp.json \
  --policy mcptape.policy.yaml \
  --compress-tools \
  --max-response-tokens 400

# 3. 带确定性随机种子的混沌测试（验证 Agent 遇到 503/429/延迟尖刺时的重试逻辑）
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape replay session.mcptape.jsonl \
  --chaos-delay-ms 50-200 \
  --chaos-error-rate 0.25 \
  --chaos-seed 42
```

### GitHub Actions 一键集成（含 SARIF 2.1.0 代码安全扫描与 HTML 报告）

请固定到下面已加固的提交。**v0.3.0 旧标签仍沿用旧默认值**。Action 使用 Node 24.22.3，只读取工作区内明确指定的单个 JSON 或 TOML 文件，上限 1 MiB。它不会查找用户配置、跟随链接或启动演示服务。默认遇到高危或严重问题会失败。

```yaml
name: MCP configuration check
on: [pull_request]
permissions:
  contents: read
jobs:
  audit:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: xixihhhh/mcptape@v0.7.0
        with:
          mode: audit-skill
          skill-dir: .
          fail-on: high
          sarif-file: skillgate.sarif
      - uses: xixihhhh/mcptape@v0.7.0
        with:
          mode: audit
          config: .mcp.json
          offline: 'true'
          strict: 'true'
```

步骤摘要只显示状态和计数。离线时 `static-tokens` 留空，不接受 `budget`。离线比对可传 `mode: diff`、`lock-file` 与 `tape-file`。可选的 `sarif-file`、`svg-file`、`html-file` 需指定工作区内的新文件。报告可能含配置详情，分享前先在本地核对。

只有受保护分支上的推送或手动运行可同时设置 `offline: 'false'` 与 `allow-execution: 'true'`。请在无凭据的隔离环境中使用已审核的配置。动态 diff 与 verify 的 `command` 需传 JSON 参数数组，如 `["node","dist/server.js"]`。verify 还需提供录制文件。禁止将 PR 代码传给有特权的工作流。演示请用本地 CLI。

---

## 🤖 Agent Skill 与插件安装

```bash
# Claude Code 插件市场安装
claude plugin marketplace add xixihhhh/mcptape
claude plugin install mcptape@mcptape

# 或直接添加 Agent Skill
npx skills add xixihhhh/mcptape
```

---

## 开源协议

MIT © [xixihhhh](https://github.com/xixihhhh)
