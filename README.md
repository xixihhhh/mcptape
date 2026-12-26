<p align="center">
  <img src="docs/assets/social-preview.png" alt="mcptape — Charles Proxy + Token Flamegraph + Anti-Rug-Pull Lock + CI VCR for MCP" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/xixihhhh/mcptape/actions/workflows/ci.yml"><img src="https://github.com/xixihhhh/mcptape/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/xixihhhh/mcptape/releases"><img src="https://img.shields.io/github/v/release/xixihhhh/mcptape?color=F59E0B&label=release" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-22C55E" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/node-%3E%3D20-18181B" alt="Node 20+" />
  <img src="https://img.shields.io/badge/runtime%20deps-0%20(zero%20native)-22C55E" alt="Zero Runtime Dependencies" />
</p>

<p align="center">
  <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a> · <a href="https://xixihhhh.github.io/mcptape/">Interactive Docs &amp; Live Preview</a>
</p>

---

# `mcptape`

> **Charles Proxy + Token Flamegraph + Anti-Rug-Pull Contract Lock + CI VCR Replay for MCP (Model Context Protocol).**

Coding agents (Claude Code, Cursor, Codex, Windsurf, VS Code) connect to dozens of stdio and Streamable HTTP MCP servers — yet developers fly completely blind:

1. **Hidden Context Tax:** You have no idea how many tokens your MCP servers burn on `tools/list` **before you type Prompt #1**, or which `tools/call` silently returns a 30k-token JSON wall.
2. **Black-Box Stdio & Tool Poisoning (Rug-Pulls):** Silent errors, swallowed `stderr`, unpinned `npx -y` supply chains, and malicious hidden instructions (`<IMPORTANT>`, zero-width Unicode `U+200B`, `.env` / `~/.ssh/id_rsa` exfiltration) injected into tool descriptions.
3. **Flaky, Expensive MCP Tests in CI:** Testing MCP servers or agent workflows in CI hits live external APIs and fails non-deterministically.

**`mcptape`** fixes all three with **zero native addons** and **zero runtime dependencies** — instant `npx` execution across Node 20/22/24 on macOS, Linux, and Windows.

---

## ⚡ 10-Second Quick Start

Audit every MCP server configured across Claude Code, Cursor, Codex, Windsurf, and VS Code — or try the built-in realistic demo suite right now:

```bash
# Audit your local MCP setup (auto-discovers Claude Code, Cursor, Codex, Windsurf, VS Code)
npx mcptape audit

# Generate a shareable dark-theme SVG Token Tax & Security Card
npx mcptape audit --svg token-tax-card.svg

# Try the built-in 4-server demo (bloated schema + poisoned Rug-Pull + shell exec)
npx mcptape audit --demo --svg docs/assets/token-tax-card.svg
```

### Real Generated Token Tax & Security Card (`mcptape audit --demo --svg`)

<p align="center">
  <img src="docs/assets/token-tax-card.svg" alt="Real mcptape audit SVG card" width="100%" />
</p>

---

## 🔍 Local DevTools Inspector (`mcptape ui`)

Inspect every JSON-RPC frame, **Static Schema Tax vs. Runtime Response Bloat** flamegraph, Rug-Pull alerts, and Schema Diffs locally on `http://127.0.0.1:7777` — **100% offline, zero external CDN dependencies**, with **1-Click Export Redacted Cassette**.

```bash
npx mcptape ui ~/.mcptape/tapes
```

<p align="center">
  <img src="docs/assets/devtools-ui.png" alt="mcptape local DevTools Inspector UI" width="100%" />
</p>

---

## ✨ Core Capabilities

| Capability | Command | What It Does |
| --- | --- | --- |
| **Token Tax & Poisoning Audit** | `mcptape audit` | Auto-discovers MCP client configs, probes `initialize` + `tools/list`, computes exact static token burn (`%` of 200k window), scans for prompt injection / invisible Unicode / exfiltration / shadow params / broad shell exec / unpinned `npx -y` / >1.5k-token schema bloat, renders `--svg` & `--json`. |
| **Transparent Stdio MITM Proxy** | `mcptape wrap -- <cmd>` | Wraps any stdio MCP server with **strictly zero `stdout` noise**, preserves NDJSON or `Content-Length` framing, forwards `SIGINT`/`SIGTERM`/EOF cleanly, auto-redacts secrets (AWS, GitHub, OpenAI, Anthropic, JWT, Bearer, PEM, DB URLs), enforces `--read-only`/`--allow`/`--deny`, and records `.mcptape.jsonl`. |
| **Streamable HTTP / SSE Proxy** | `mcptape proxy --target <url>` | MITM proxy for remote Streamable HTTP & `text/event-stream` MCP servers with identical firewall, redaction, contract locking, and tape recording. |
| **Anti-Rug-Pull Contract Lock** | `mcptape lock` / `mcptape diff` | Pins canonical SHA-256 hashes of every tool's `{name, description, inputSchema}` into `mcptape.lock.json`. Blocks modified or newly injected tools at runtime (`-32091`) or strips them safely (`--lock-mode strip`), and fails CI on drift. |
| **Offline CI VCR Server** | `mcptape replay <tape>` | Launches a deterministic stdio MCP server replaying `initialize`, `tools/list`, and `tools/call` from a redacted `.mcptape.jsonl` cassette (supports exact or normalized arg-hash matching + `--strict` CI failure mode). |
| **Live CI Regression Verifier** | `mcptape verify <tape> -- <cmd>` | Replays recorded `tools/call` requests against a real MCP server and fails CI on schema drift, new tool errors, token payload bloat (`--max-token-growth`), or latency spikes (`--max-latency-ms`). |
| **Safe Config Injection** | `mcptape inject` / `restore` | Wraps servers in `.mcp.json` safely (`--dry-run` by default; `--apply` creates an automatic `.mcptape.bak` backup; `restore` reverts cleanly). |

---

## 🆚 How `mcptape` Compares

| Feature | **`mcptape`** | MCP Inspector | `mcp-proxy` | Enterprise Gateways |
| --- | :---: | :---: | :---: | :---: |
| Zero-config multi-client Token Tax Leaderboard + SVG Card | ✅ | ❌ | ❌ | ❌ |
| Transparent stdio MITM proxy (zero `stdout` pollution) | ✅ | ❌ | ⚠️ Basic | ❌ |
| Streamable HTTP & SSE proxy | ✅ | ✅ | ✅ | ✅ |
| Tool-Poisoning / Invisible Unicode / Exfil Scanner | ✅ | ❌ | ❌ | ⚠️ Paid/SaaS |
| SHA-256 Anti-Rug-Pull Runtime Lock (`mcptape.lock.json`) | ✅ | ❌ | ❌ | ⚠️ SaaS only |
| Automatic Secret Redaction + `--read-only` Policy Firewall | ✅ | ❌ | ❌ | ✅ |
| Deterministic Offline CI VCR Server (`replay` + `verify`) | ✅ | ❌ | ❌ | ❌ |
| Zero native deps / Zero DB / 100% Local & Offline DevTools UI | ✅ | ✅ | ✅ | ❌ |

---

## 🏗 Architecture

```text
Claude Code / Cursor / Codex / CI Runner
                  │  JSON-RPC 2.0 (NDJSON / Content-Length / HTTP+SSE)
                  ▼
┌──────────────────────────────────────────────────────────────────────┐
│                      mcptape wrap / proxy                            │
│  ┌────────────────┐  ┌─────────────────────┐  ┌───────────────────┐  │
│  │ Policy Firewall│  │ Anti-Rug-Pull Lock  │  │ Secret Redactor & │  │
│  │ --read-only    │  │ SHA-256 tools/list  │  │ BPE Token Meter   │  │
│  │ --allow/--deny │  │ (-32091 block/strip)│  │ (cl100k / o200k)  │  │
│  └───────┬────────┘  └──────────┬──────────┘  └─────────┬─────────┘  │
└──────────┼──────────────────────┼───────────────────────┼────────────┘
           │                      │                       │
           ▼                      ▼                       ▼
   Upstream MCP Server      JSON-RPC Errors       ~/.mcptape/tapes/*.jsonl
  (stdio or HTTP/SSE)       (-32090 / -32091)       + index.json (0 native)
                                                          │
                                          ┌───────────────┴───────────────┐
                                          ▼                               ▼
                                   mcptape ui                      mcptape replay
                             (Local DevTools :7777)             (Offline CI VCR Server)
```

---

## 🛡️ Anti-Rug-Pull Contract Lock & Firewall Workflow

```bash
# 1. Pin SHA-256 hashes of every tool's {name, description, inputSchema}
npx mcptape lock --out mcptape.lock.json -- node examples/demo-mcp-server.mjs --profile slack

# 2. Wrap the server with contract lock + read-only firewall + secret redaction
npx mcptape wrap \
  --lock mcptape.lock.json \
  --lock-mode block \
  --read-only \
  -- node examples/demo-mcp-server.mjs --profile slack

# 3. Inspect drift if an upstream server silently modifies tool metadata (exits 1 on drift)
npx mcptape diff --lock mcptape.lock.json -- node examples/demo-mcp-server.mjs --profile slack --poison
```

When a Rug-Pull occurs, `mcptape` immediately blocks `tools/list` with JSON-RPC error **`-32091`**, quarantines tampered tools, logs full forensic evidence to the tape, and alerts on `stderr` without corrupting `stdout`.

---

## 🧪 Deterministic Offline CI VCR Testing

Stop burning live API credits and hitting flaky third-party rate limits in CI:

```bash
# 1. Record a clean, auto-redacted cassette locally
npx mcptape wrap --out tests/fixtures/github.mcptape.jsonl -- node my-mcp-server.js

# 2. Replay deterministically offline in CI (zero network, instant 0ms responses, --strict fails on unexpected calls)
npx mcptape replay tests/fixtures/github.mcptape.jsonl --strict

# 3. Verify a live MCP server build against your baseline cassette for schema/token/latency regressions
npx mcptape verify tests/fixtures/github.mcptape.jsonl \
  --max-token-growth 20 \
  --max-latency-ms 500 \
  -- node dist/my-mcp-server.js
```

### GitHub Actions Snippet

```yaml
- name: MCP Token Budget, Security & Contract Gate
  run: |
    npx mcptape audit --config .mcp.json --strict --budget 12000 --svg mcp-audit.svg
    npx mcptape diff --lock mcptape.lock.json -- node dist/server.js
    npx mcptape verify tests/fixtures/session.mcptape.jsonl --max-token-growth 25 -- node dist/server.js
```

---

## 🤖 Agent Skill & Plugin Install

`mcptape` ships as an Agent-native skill (`skills/mcptape/SKILL.md`) with Claude Code & Agents marketplace manifests:

```bash
# Claude Code Plugin Marketplace
claude plugin marketplace add xixihhhh/mcptape
claude plugin install mcptape@mcptape

# Or copy the Agent Skill directly into Codex / Cursor / Claude skills
npx skills add xixihhhh/mcptape
```

---

## 📦 Local Development & Programmatic API

```bash
git clone https://github.com/xixihhhh/mcptape.git
cd mcptape
npm install
npm run typecheck && npm run build && npm test
```

You can also import core primitives (`runAudit`, `scanToolSecurity`, `redactPayload`, `hashToolContract`, `diffServerAgainstLock`, `loadCassette`, `renderAuditCardSvg`) directly from `mcptape` in TypeScript/ESM projects.

## License

MIT © [xixihhhh](https://github.com/xixihhhh)
