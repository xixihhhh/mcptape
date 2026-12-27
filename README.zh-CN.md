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
  <a href="README.md">English</a> · <strong>简体中文</strong> · <a href="https://xixihhhh.github.io/mcptape/">在线交互式文档与演示</a>
</p>

---

# `mcptape`

> **MCP（Model Context Protocol）生态的 Token 主动瘦身代理、声明式参数防火墙、多服务复用器（Mux）、混沌测试引擎、防 Rug-Pull 契约锁与实时 SSE 示波器面板。**

现代 Coding Agent（Claude Code、Cursor、Codex、Windsurf、VS Code）普遍接入了大量 stdio 与 Streamable HTTP MCP Server，但开发者长期面临三大黑盒痛点：

1. **隐形上下文税与响应膨胀：** 在敲下第一句 Prompt 之前，各 MCP Server 的 `tools/list` 就已吃掉大量上下文；一次 `tools/call` 更可能静默吐出 30k Token 的巨型日志。
2. **工具投毒（Rug-Pull）与危险参数失控：** 工具描述暗藏提示词注入（`<IMPORTANT>`、零宽 Unicode `U+200B`、窃取 `.env` / `~/.ssh/id_rsa`），或 Agent 误传入 `rm -rf`、`curl | sh`、`DROP TABLE` 等高危参数。
3. **多服务割裂与 CI 回归困难：** 同时编排多个 stdio MCP Server、压测 Agent 重试韧性，以及在 CI 中零外部 API 费用稳定复现回归测试。

**`mcptape` v0.3.0** 以**零原生插件**、**零运行时依赖**的纯 TypeScript 架构一次补齐全部能力 —— 支持 **Homebrew 一键安装**与跨 macOS / Linux / Windows、Node 20/22/24 开箱即用。

---

## ⚡ 10 秒快速体验

```bash
# Homebrew 安装（macOS / Linux）
brew install xixihhhh/tap/mcptape

# 配置体检：扫描 Claude Code / Cursor / Codex / Windsurf / VS Code 中未包裹 stdio 与未锁版本 npx -y 风险
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.3.0/mcptape-0.3.0.tgz mcptape doctor

# 预览标准 Unified Diff（--dry-run），确认后自动生成带时间戳 .bak 备份并一键包裹
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.3.0/mcptape-0.3.0.tgz mcptape apply --dry-run
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.3.0/mcptape-0.3.0.tgz mcptape apply --write --max-response-tokens 1200

# 运行内置 4-Server 演示并同时导出零外链交互式 HTML 报告 + 深色 SVG 审计卡 + SARIF 2.1.0
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.3.0/mcptape-0.3.0.tgz mcptape audit --demo --html report.html --svg docs/assets/token-tax-card.svg --sarif security.sarif
```

### 真实生成的 Token 税与安全审计卡片（`mcptape audit --demo --svg`）

<p align="center">
  <img src="docs/assets/token-tax-card.svg" alt="mcptape 真实生成的 SVG 审计卡片" width="100%" />
</p>

---

## 🔍 实时 SSE 示波器 DevTools（`mcptape ui`）

在 `http://127.0.0.1:7777` 启动零外链 CDN、100% 本地离线面板：支持 **`/api/events` SSE 实时推送**、**实时搜索与多维筛选栏**（关键词 / 服务 / 方法 / 状态 / 最小 Token）、**Token 节省 KPI 指标卡**、**静态 vs 运行时火焰图**、**Rug-Pull 与防火墙拦截详情**以及**左右并排磁带对比（Side-by-Side Tape Diff）**。

```bash
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.3.0/mcptape-0.3.0.tgz mcptape ui ~/.mcptape/tapes
```

<p align="center">
  <img src="docs/assets/demo.gif" alt="mcptape v0.2.0 实时 SSE 示波器交互实录：Waterfall、实时搜索、Token 火焰图、Rug-Pull 安全告警与磁带对比" width="100%" />
</p>
<p align="center"><sub><code>mcptape ui</code> 真实交互实录：Waterfall 帧流 → 实时搜索筛选 → Token 火焰图 → 安全与 Rug-Pull 告警 → 左右并排磁带对比。（<a href="docs/assets/devtools-ui.png">静态高清截图</a>）</sub></p>

---

## ✨ v0.3.0 核心能力全景

| 核心能力 | 命令 | 说明 |
| --- | --- | --- |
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
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.3.0/mcptape-0.3.0.tgz mcptape policy init
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.3.0/mcptape-0.3.0.tgz mcptape policy test \
  --policy mcptape.policy.yaml \
  --server workspace-shell \
  --tool run_command \
  --args '{"command":"rm -rf /"}'

# 2. 一键聚合多台 MCP Server + Schema 瘦身 + 超大响应落盘 + 策略防火墙
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.3.0/mcptape-0.3.0.tgz mcptape mux \
  --config examples/demo-mcp.json \
  --policy mcptape.policy.yaml \
  --compress-tools \
  --max-response-tokens 400

# 3. 带确定性随机种子的混沌测试（验证 Agent 遇到 503/429/延迟尖刺时的重试逻辑）
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.3.0/mcptape-0.3.0.tgz mcptape replay session.mcptape.jsonl \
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
      - uses: xixihhhh/mcptape@e3498c0f7b41cdd7aeb0e575a1301bd156aca777
        with:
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
