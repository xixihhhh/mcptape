---
name: mcptape
description: Audit MCP static token tax, detect Tool Poisoning & Rug-Pull attacks, record/redact stdio & HTTP MCP traffic, enforce SHA-256 tool contract locks, and replay MCP servers deterministically in CI.
---

# mcptape — Agent Skill

Use `mcptape` whenever you need to diagnose MCP server token bloat, scan MCP tools for hidden prompt-injection / Rug-Pull attacks, lock tool schemas with SHA-256 hashes, record MCP JSON-RPC traffic, or set up deterministic offline VCR tests for MCP servers.

## Quick Commands

### 1. Audit MCP Token Tax & Security Risks (10-second check)
```bash
# Auto-discover Claude Code, Cursor, Codex, Windsurf, and VS Code MCP configs
npx mcptape audit

# Audit a specific config and render a shareable SVG token tax card
npx mcptape audit --config .mcp.json --svg token-tax-card.svg

# Static config-only scan without launching servers
npx mcptape audit --offline

# CI gate: fail if critical/high risks exist or static tokens exceed budget
npx mcptape audit --config .mcp.json --strict --budget 15000 --json
```

### 2. Lock Tool Schemas Against Rug-Pulls
```bash
# Generate deterministic SHA-256 contract hashes for every tool
npx mcptape lock --out mcptape.lock.json -- <mcp-server-cmd> [args...]

# Detect schema or description drift in CI (exits 1 on drift)
npx mcptape diff --lock mcptape.lock.json -- <mcp-server-cmd> [args...]
```

### 3. Transparent MITM Proxy + Firewall + Tape Recorder
```bash
# Wrap a stdio MCP server (zero stdout noise, auto-redacts secrets)
npx mcptape wrap --lock mcptape.lock.json --read-only -- <mcp-server-cmd> [args...]

# Wrap a Streamable HTTP / SSE MCP server
npx mcptape proxy --target https://mcp.example.com/mcp --port 8787 --read-only
```

### 4. Deterministic Offline CI VCR Replay & Regression Verification
```bash
# Launch an offline stdio MCP server replaying recorded responses
npx mcptape replay session.mcptape.jsonl --strict

# Replay recorded calls against a live server and fail on schema/token/latency regressions
npx mcptape verify session.mcptape.jsonl --max-token-growth 25 -- <mcp-server-cmd> [args...]
```

### 5. Local DevTools Inspector UI
```bash
# Inspect JSON-RPC Waterfall, Token Flamegraph, Security Findings, and Schema Diff offline
npx mcptape ui ~/.mcptape/tapes
```

### 6. Safely Inject / Restore `.mcp.json`
```bash
# Preview changes safely (dry-run by default)
npx mcptape inject .mcp.json --lock mcptape.lock.json --read-only

# Apply with automatic .mcptape.bak backup, and restore anytime
npx mcptape inject .mcp.json --apply --lock mcptape.lock.json
npx mcptape restore .mcp.json
```
