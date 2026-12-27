---
name: mcptape
description: Audit MCP static token tax with offline interactive HTML, SVG & SARIF 2.1.0 reports, run Config Doctor & auto-patch MCP configs safely with timestamped backups, actively compress tool schemas and spill huge responses, enforce declarative YAML argument firewalls and rate limits, multiplex multiple stdio MCP servers, inject deterministic chaos, and replay MCP servers offline in CI.
---

# mcptape — Agent Skill (v0.4.0)

Use `mcptape` whenever you need to diagnose or reduce MCP server token bloat, inspect local MCP configs for unwrapped stdio servers & unpinned `npx -y` risks (`doctor` / `apply`), generate standalone offline HTML / SVG / SARIF 2.1.0 audit reports, enforce declarative YAML/JSON argument & rate-limit firewalls, multiplex multiple stdio MCP servers, stress-test agent retries with chaos injection, or run deterministic offline VCR tests in CI.

## Install

```bash
# Homebrew (macOS & Linux)
brew install xixihhhh/tap/mcptape

# Or zero-install via v0.4.0 GitHub Release tarball
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.4.0/mcptape-0.4.0.tgz mcptape --help
```

## Quick Commands

Use a trusted synthetic session to inspect traces and ordered tool lists. Verify profile replacements locally before sharing files. Source paths and field names can be sensitive.

```bash
mcptape record --redact-config examples/redact.json -o session.jsonl -- node examples/demo-mcp-server.mjs
mcptape export session.jsonl --format otlp --redact-config examples/redact.json -o trace.otlp.json
mcptape diff-prefix examples/prefix-a.jsonl examples/prefix-order.jsonl --json
```

Use the recorded layer, zero-based block index and field byte offset to explain prefix drift. Keep unavailable layers explicit. Never turn tool token estimates into cache-hit or dollar claims.

### 1. Auto-Patch Config Doctor (`doctor` & `apply`)
```bash
# Scan Claude Code, Cursor, Codex, Windsurf, VS Code (or custom --config <path>) for unwrapped stdio & unpinned npx -y risks
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.4.0/mcptape-0.4.0.tgz mcptape doctor

# Preview clean unified diff before modifying anything (--dry-run is the default)
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.4.0/mcptape-0.4.0.tgz mcptape apply --dry-run --config .mcp.json --max-response-tokens 1200

# Create timestamped .mcptape.bak backup and wrap selected servers with Token-Diet & policy guard
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.4.0/mcptape-0.4.0.tgz mcptape apply --write --config .mcp.json --servers github --max-response-tokens 1200 --policy mcptape.policy.yaml

# Revert cleanly from any timestamped backup
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.4.0/mcptape-0.4.0.tgz mcptape apply --restore .mcp.json.20261226-150000.mcptape.bak
```

### 2. Audit MCP Token Tax, Security Risks, Offline HTML Report & SARIF 2.1.0
```bash
# Auto-discover local MCP configs and export a zero-CDN interactive offline HTML report
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.4.0/mcptape-0.4.0.tgz mcptape audit --html report.html

# Run 4-server demo with HTML report + SVG Token Tax card + GitHub Code Scanning SARIF 2.1.0
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.4.0/mcptape-0.4.0.tgz mcptape audit --demo --html report.html --svg token-tax-card.svg --sarif security.sarif

# CI gate: fail if critical/high risks exist or static tokens exceed budget
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.4.0/mcptape-0.4.0.tgz mcptape audit --config .mcp.json --strict --budget 15000 --sarif security.sarif --html report.html --json
```

### 3. Active Token-Diet Compression & Response Spill Middleware
```bash
# Trim verbose JSON Schema noise on tools/list AND spill oversized responses (>400 tokens) to ~/.mcptape/spill/
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.4.0/mcptape-0.4.0.tgz mcptape wrap --compress-tools --max-response-tokens 400 -- <mcp-server-cmd> [args...]
```

### 4. Declarative Policy & Argument Firewall Engine
```bash
# Scaffold mcptape.policy.yaml (or .json) with per-server/per-tool allow/deny/readOnly, rate limits, and denyArgPatterns
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.4.0/mcptape-0.4.0.tgz mcptape policy init

# Dry-run test a tool call, arguments, sliding-window rate limit, or response byte cap
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.4.0/mcptape-0.4.0.tgz mcptape policy test --policy mcptape.policy.yaml --server workspace-shell --tool run_command --args '{"command":"rm -rf /"}'

# Enforce policy at runtime (blocks dangerous args with -32093, rate limits with -32094, oversized bytes with -32095)
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.4.0/mcptape-0.4.0.tgz mcptape wrap --policy mcptape.policy.yaml -- <mcp-server-cmd> [args...]
```

### 5. Multi-Server MCP Multiplexer
```bash
# Combine N stdio MCP servers behind ONE unified stdio MCP server (<server>__<tool> namespacing)
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.4.0/mcptape-0.4.0.tgz mcptape mux --config .mcp.json --policy mcptape.policy.yaml --compress-tools --max-response-tokens 500
```

### 6. Anti-Rug-Pull SHA-256 Contract Lock
```bash
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.4.0/mcptape-0.4.0.tgz mcptape lock --out mcptape.lock.json -- <mcp-server-cmd> [args...]
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.4.0/mcptape-0.4.0.tgz mcptape diff --lock mcptape.lock.json -- <mcp-server-cmd> [args...]
```

### 7. Chaos & Resilience Testing + Offline CI VCR Replay & Verification
```bash
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.4.0/mcptape-0.4.0.tgz mcptape wrap --chaos-delay-ms 50-250 --chaos-error-rate 0.2 --chaos-seed 42 -- <mcp-server-cmd>
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.4.0/mcptape-0.4.0.tgz mcptape replay session.mcptape.jsonl --strict --chaos-delay-ms 30-100 --chaos-error-rate 0.25 --chaos-seed 42
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.4.0/mcptape-0.4.0.tgz mcptape verify session.mcptape.jsonl --max-token-growth 25 -- <mcp-server-cmd> [args...]
```

### 8. Live SSE DevTools Oscilloscope UI (:7777)
```bash
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.4.0/mcptape-0.4.0.tgz mcptape ui ~/.mcptape/tapes
```

### 9. Reusable GitHub Action

Use read-only permissions and a pinned checkout with credentials disabled. Never start servers from a PR configuration. Offline mode leaves the token count unmeasured.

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
