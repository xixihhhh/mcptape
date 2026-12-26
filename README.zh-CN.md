<p align="center">
  <img src="docs/assets/social-preview.png" alt="mcptape — MCP 生态的 Charles Proxy + Token 火焰图 + 防 Rug-Pull 契约锁 + CI 离线 VCR 回放" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/xixihhhh/mcptape/actions/workflows/ci.yml"><img src="https://github.com/xixihhhh/mcptape/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/xixihhhh/mcptape/releases"><img src="https://img.shields.io/github/v/release/xixihhhh/mcptape?color=22d3ee&label=release" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-34d399" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/node-%3E%3D20-818cf8" alt="Node 20+" />
  <img src="https://img.shields.io/badge/runtime%20deps-0%20(%E9%9B%B6%E5%8E%9F%E7%94%9F%E4%BE%9D%E8%B5%96)-10b981" alt="零运行时依赖" />
</p>

<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong> · <a href="https://xixihhhh.github.io/mcptape/">在线交互式文档与演示</a>
</p>

---

# `mcptape`

> **MCP（Model Context Protocol）生态的 Charles Proxy + Token 火焰图 + 防 Rug-Pull 契约锁 + 离线 CI VCR 回放工具。**

现代 Coding Agent（Claude Code、Cursor、Codex、Windsurf、VS Code）普遍接入了大量 stdio 与 Streamable HTTP MCP Server，但开发者几乎处于盲飞状态：

1. **隐形上下文税（Static Context Tax）：** 在敲下第一句 Prompt 之前，根本不知道各 MCP Server 的 `tools/list` 已经白白吃掉了多少 Token，也不知道哪次 `tools/call` 静默返回了 30k Token 的巨型 JSON。
2. **stdio 黑盒与工具投毒（Tool Poisoning / Rug-Pull）：** 静默报错、被吞掉的 `stderr`、未锁版本的 `npx -y` 供应链风险，以及工具描述中暗藏的提示词注入（`<IMPORTANT>`、零宽不可见 Unicode `U+200B`、窃取 `.env` / `~/.ssh/id_rsa`）。
3. **CI 测试昂贵且不稳定：** 在 CI 中测试 MCP Server 或 Agent 工作流往往要打真实外部 API，既烧费用又难以稳定复现。

**`mcptape`** 用**零原生插件（无 `node-gyp` / 无 SQLite 原生编译）**、**零运行时依赖**的纯 TypeScript 架构一次解决三大痛点 —— 在 macOS / Linux / Windows 及 Node 20/22/24 上秒级 `npx` 运行。

---

## ⚡ 10 秒快速体验

一键自动发现本机 Claude Code、Cursor、Codex、Windsurf、VS Code 的所有 MCP 配置并体检，或直接运行内置 4 服务真实演示套件：

```bash
# 自动发现本机所有客户端 MCP 配置并生成 Token 税与安全体检报告
npx mcptape audit

# 导出可分享的深色主题 MCP Token 税 & 安全评级 SVG 卡片
npx mcptape audit --svg token-tax-card.svg

# 运行内置 4-Server 演示（含 2,289 tok 膨胀 Schema、Rug-Pull 投毒、Shell 执行风险）
npx mcptape audit --demo --svg docs/assets/token-tax-card.svg
```

### 真实生成的 Token 税与安全审计卡片（`mcptape audit --demo --svg`）

<p align="center">
  <img src="docs/assets/token-tax-card.svg" alt="mcptape 真实生成的 SVG 审计卡片" width="100%" />
</p>

---

## 🔍 本地 DevTools 调试器（`mcptape ui`）

在 `http://127.0.0.1:7777` 启动零外链 CDN、100% 离线可用的深色/浅色 DevTools 面板，可视化查看 **JSON-RPC 瀑布流**、**静态 Schema 税 vs 运行时负载 Token 火焰图**、**安全与 Rug-Pull 告警**、**Schema Diff 对比**，并支持**一键导出脱敏 Cassette 磁带**。

```bash
npx mcptape ui ~/.mcptape/tapes
```

<p align="center">
  <img src="docs/assets/devtools-ui.png" alt="mcptape 本地 DevTools 调试界面截图" width="100%" />
</p>

---

## ✨ 核心功能一览

| 核心能力 | 命令 | 说明 |
| --- | --- | --- |
| **Token 税与工具投毒审计** | `mcptape audit` | 自动发现 Claude Code / Cursor / Codex / Windsurf / VS Code 配置，执行只读 `initialize` + `tools/list` 探测，量化静态 Token 消耗及 200k 窗口占比，扫描提示词注入、隐形 Unicode、凭据窃取、影子参数、宽泛 Shell 执行、未锁版本 `npx -y`、单工具 >1,500 Token 膨胀，支持 `--svg`、`--json`、`--offline`、`--strict`、`--budget`。 |
| **透明 stdio MITM 代理与录制** | `mcptape wrap -- <cmd>` | 无侵入包裹任意 stdio MCP Server（严格保证 `stdout` 零代理日志污染），自动适配 NDJSON 与 `Content-Length` 帧协议，优雅透传 `SIGINT`/`SIGTERM`/EOF 杜绝孤儿进程；落盘前自动脱敏 AWS/GitHub/OpenAI/Anthropic/JWT/Bearer/PEM 私钥，支持 `--read-only`/`--allow`/`--deny` 防火墙策略。 |
| **Streamable HTTP / SSE 代理** | `mcptape proxy --target <url>` | 代理远程 Streamable HTTP 与 `text/event-stream` MCP 服务，具备同等防火墙、脱敏、契约锁与磁带录制能力。 |
| **防 Rug-Pull 契约锁与 Diff** | `mcptape lock` / `mcptape diff` | 对每个工具的 `{name, description, inputSchema}` 计算规范 SHA-256 并生成 `mcptape.lock.json`。运行时发现工具被悄悄篡改或恶意新增即以 `-32091` 拦截（或 `--lock-mode strip` 剥离），CI 漂移检测直接返回非零退出码。 |
| **离线 CI VCR 回放服务器** | `mcptape replay <tape>` | 启动真实的离线 stdio MCP Server，基于脱敏 `.mcptape.jsonl` 磁带确定性回放 `initialize`、`tools/list` 与 `tools/call`（支持精确/归一化参数哈希匹配与 `--strict` 严格模式）。 |
| **CI 回归验证器** | `mcptape verify <tape> -- <cmd>` | 将录制好的工具调用回放至真实 MCP Server，自动检测 Schema 漂移、新增报错、Token 响应膨胀（`--max-token-growth`）与延迟劣化（`--max-latency-ms`）。 |
| **安全配置注入与恢复** | `mcptape inject` / `restore` | 自动为 `.mcp.json` 中的 MCP 服务套壳 `mcptape wrap`（默认 `--dry-run` 演习，`--apply` 写入前自动生成 `.mcptape.bak` 备份，`restore` 一键无损还原）。 |

---

## 🆚 竞品能力对比

| 维度 | **`mcptape`** | MCP Inspector | `mcp-proxy` | 企业级网关 |
| --- | :---: | :---: | :---: | :---: |
| 多客户端自动发现 + Token 税排行榜 + SVG 分享卡 | ✅ | ❌ | ❌ | ❌ |
| 透明 stdio MITM 代理（`stdout` 零污染） | ✅ | ❌ | ⚠️ 基础 | ❌ |
| Streamable HTTP & SSE 代理 | ✅ | ✅ | ✅ | ✅ |
| 工具投毒 / 隐形 Unicode / 窃密扫描 | ✅ | ❌ | ❌ | ⚠️ 付费/SaaS |
| SHA-256 防 Rug-Pull 运行时契约锁 | ✅ | ❌ | ❌ | ⚠️ 仅云端 |
| 自动密钥脱敏 + `--read-only` 策略防火墙 | ✅ | ❌ | ❌ | ✅ |
| 离线确定性 CI VCR 回放（`replay` + `verify`） | ✅ | ❌ | ❌ | ❌ |
| 零原生依赖 / 零数据库 / 100% 本地离线 DevTools | ✅ | ✅ | ✅ | ❌ |

---

## 🛡️ 防 Rug-Pull 契约锁与 CI 回归实战

```bash
# 1. 为干净版本的 MCP Server 生成 SHA-256 契约锁文件
npx mcptape lock --out mcptape.lock.json -- node examples/demo-mcp-server.mjs --profile slack

# 2. 开启契约锁 + 只读防火墙 + 自动密钥脱敏录制会话
npx mcptape wrap \
  --lock mcptape.lock.json \
  --lock-mode block \
  --read-only \
  --out session.mcptape.jsonl \
  -- node examples/demo-mcp-server.mjs --profile slack

# 3. 检测上游是否发生静默投毒 / Schema 漂移（有漂移自动退出码 1）
npx mcptape diff --lock mcptape.lock.json -- node examples/demo-mcp-server.mjs --profile slack --poison

# 4. 在 CI 中完全离线回放已录制磁带
npx mcptape replay session.mcptape.jsonl --strict

# 5. 对真实 MCP Server 执行回归校验（Schema 漂移或 Token 膨胀 >25% 即失败）
npx mcptape verify session.mcptape.jsonl --max-token-growth 25 -- node dist/server.js
```

---

## 🤖 Agent Skill 与插件安装

内置 `skills/mcptape/SKILL.md` 及 Claude Code / Agents 插件市场清单：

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
