---
name: mcptape
description: Audit MCP static token tax with SARIF 2.1.0 output, actively compress tool schemas and spill huge responses, enforce declarative YAML argument firewalls and rate limits, multiplex multiple stdio MCP servers, inject deterministic chaos, and replay MCP servers offline in CI.
---

# mcptape — Agent Skill (v0.2.0)

Use `mcptape` whenever you need to diagnose or reduce MCP server token bloat, scan MCP tools for hidden prompt-injection / Rug-Pull attacks (including SARIF 2.1.0 for GitHub Code Scanning), enforce declarative YAML/JSON argument & rate-limit firewalls, multiplex multiple stdio MCP servers, stress-test agent retries with chaos injection, or run deterministic offline VCR tests in CI.

## Quick Commands

### 1. Audit MCP Token Tax, Security Risks & SARIF 2.1.0
```bash
# Auto-discover Claude Code, Cursor, Codex, Windsurf, and VS Code MCP configs
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.2.0/mcptape-0.2.0.tgz mcptape audit

# Audit a specific config, render an SVG Token Tax card, and export SARIF 2.1.0 for GitHub Code Scanning
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.2.0/mcptape-0.2.0.tgz mcptape audit --config .mcp.json --svg token-tax-card.svg --sarif security.sarif

# CI gate: fail if critical/high risks exist or static tokens exceed budget
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.2.0/mcptape-0.2.0.tgz mcptape audit --config .mcp.json --strict --budget 15000 --sarif security.sarif --json
```

### 2. Active Token-Diet Compression & Response Spill Middleware
```bash
# Trim verbose JSON Schema noise on tools/list AND spill oversized responses (>400 tokens) to ~/.mcptape/spill/
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.2.0/mcptape-0.2.0.tgz mcptape wrap --compress-tools --max-response-tokens 400 -- <mcp-server-cmd> [args...]
```

### 3. Declarative Policy & Argument Firewall Engine
```bash
# Scaffold mcptape.policy.yaml (or .json) with per-server/per-tool allow/deny/readOnly, rate limits, and denyArgPatterns
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.2.0/mcptape-0.2.0.tgz mcptape policy init

# Dry-run test a tool call, arguments, sliding-window rate limit, or response byte cap
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.2.0/mcptape-0.2.0.tgz mcptape policy test --policy mcptape.policy.yaml --server workspace-shell --tool run_command --args '{"command":"rm -rf /"}'

# Enforce policy at runtime (blocks dangerous args with -32093, rate limits with -32094, oversized bytes with -32095)
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.2.0/mcptape-0.2.0.tgz mcptape wrap --policy mcptape.policy.yaml -- <mcp-server-cmd> [args...]
```

### 4. Multi-Server MCP Multiplexer
```bash
# Combine N stdio MCP servers behind ONE unified stdio MCP server (<server>__<tool> namespacing)
# with unified compression, contract locking, policy firewall, chaos, and tape recording
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.2.0/mcptape-0.2.0.tgz mcptape mux --config .mcp.json --policy mcptape.policy.yaml --compress-tools --max-response-tokens 500
```

### 5. Anti-Rug-Pull SHA-256 Contract Lock
```bash
# Pin deterministic SHA-256 contract hashes for every tool
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.2.0/mcptape-0.2.0.tgz mcptape lock --out mcptape.lock.json -- <mcp-server-cmd> [args...]

# Detect schema or description drift in CI (exits 1 on drift)
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.2.0/mcptape-0.2.0.tgz mcptape diff --lock mcptape.lock.json -- <mcp-server-cmd> [args...]
```

### 6. Chaos & Resilience Testing + Offline CI VCR Replay & Verification
```bash
# Inject deterministic latency spikes & transient JSON-RPC errors (-32096) in wrap or replay
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.2.0/mcptape-0.2.0.tgz mcptape wrap --chaos-delay-ms 50-250 --chaos-error-rate 0.2 --chaos-seed 42 -- <mcp-server-cmd>
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.2.0/mcptape-0.2.0.tgz mcptape replay session.mcptape.jsonl --strict --chaos-delay-ms 30-100 --chaos-error-rate 0.25 --chaos-seed 42

# Replay recorded calls against a live server build and fail on schema/token/latency regressions
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.2.0/mcptape-0.2.0.tgz mcptape verify session.mcptape.jsonl --max-token-growth 25 -- <mcp-server-cmd> [args...]
```

### 7. Live SSE DevTools Oscilloscope UI (:7777)
```bash
# Inspect live SSE traffic, Search & Filter frames, Token Savings KPI, Flamegraph, Security, and Side-by-Side Tape Diff
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.2.0/mcptape-0.2.0.tgz mcptape ui ~/.mcptape/tapes
```

### 8. Reusable GitHub Action
```yaml
- uses: xixihhhh/mcptape@v0.2.0
  with:
    mode: audit
    config: .mcp.json
    strict: 'true'
    budget: '15000'
    sarif-file: mcptape-security.sarif
    svg-file: mcptape-card.svg
```
