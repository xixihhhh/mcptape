---
name: mcptape
description: 12-rule runtime MCP sandbox firewall (`mcptape guard` + 5 `guard-init` presets), SkillGate 12-rule static security auditor (`audit-skill` with Tool Poisoning, Rug-Pull `--baseline`, Base64 obfuscation, Annotations Mismatch & SARIF 2.1.0), GitHub PR review comment renderer (`pr-comment`), SVG badge generator (`badge`), deterministic Skill trigger & golden-tape regression gate (`eval-skill`), MCP static token-tax auditor, Auto-Patch Config Doctor, active schema compression & response spill, declarative YAML argument firewall, multi-server MCP multiplexer, chaos injection, and offline CI VCR replay.
metadata:
  version: 0.7.0
---

# mcptape — Agent Skill (v0.7.0)

Use `mcptape` whenever you need to protect live MCP sessions with a 12-rule runtime sandbox firewall (`guard`: Tool Poisoning blocking, mid-session Rug-Pull SHA-256 fingerprint locking & `notifications/tools/list_changed` blocking, Base64/hex obfuscated payload blocking, tool annotations enforcement, workspace/sensitive-path isolation, IPv6/IPv4-mapped SSRF blocking, response secret redaction, indirect prompt injection blocking, and `destructiveHint` circuit breaking), scaffold production policies from 5 presets (`guard-init`), audit Agent Skills or MCP plugins offline across 12 high-impact security rules (`audit-skill`, with `--baseline <lock.json>` drift checks), render concise GitHub PR review comments (`pr-comment`), generate clean SkillGate SVG score badges (`badge`), run deterministic trigger precision/recall & golden-cassette tool-sequence gates (`eval-skill`), diagnose or reduce MCP server token bloat, inspect local MCP configs (`doctor` / `apply`), generate standalone offline HTML / SVG / SARIF 2.1.0 audit reports, enforce declarative YAML/JSON argument & rate-limit firewalls, multiplex multiple stdio MCP servers, stress-test agent retries with chaos injection, or run deterministic offline VCR tests in CI.

## Install

```bash
# Homebrew (macOS & Linux)
brew install xixihhhh/tap/mcptape

# Or zero-install via v0.7.0 GitHub Release tarball
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape --help
```

## Quick Commands

### 0. Runtime MCP Sandbox Firewall (`guard`, `guard-init`), 12-Rule SkillGate Audit (`audit-skill`), PR Comment (`pr-comment`), SVG Badges (`badge`) & Eval Gate (`eval-skill`)
```bash
# Generate a production-ready guard policy from 5 built-in presets:
# strict-readonly | workspace-coder | media-pipeline | network-allowlist | zero-trust-untrusted
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape guard-init --preset workspace-coder --out guard-policy.json

# Wrap any real stdio MCP server inside the 12-rule runtime sandbox firewall with JSONL audit recording & summary report
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape guard --policy guard-policy.json --workspace . --record guard-audit.jsonl --report guard-summary.json -- <mcp-server-cmd> [args...]

# Scan any Agent Skill / MCP plugin directory across all 12 security rules (+ optional --baseline Rug-Pull check)
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape audit-skill ./my-plugin --format json --fail-on high --sarif skillgate.sarif --pr-comment pr-comment.md -o audit-report.json

# Render a concise GitHub PR Review Comment Markdown card from any audit-skill / guard / audit JSON report
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape pr-comment --input audit-report.json --out pr-comment.md

# Generate a clean self-contained SkillGate SVG score badge (e.g. SkillGate | A · 100/100)
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape badge ./my-plugin --out skillgate-badge.svg

# Run deterministic Skill trigger precision/recall + golden MCPTape cassette tool-sequence gate
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape eval-skill examples/skill-eval-suite.json --fail-under 90
```

Try the 100% client-side zero-upload browser audit workbench at [https://xixihhhh.github.io/mcptape/skill-audit.html](https://xixihhhh.github.io/mcptape/skill-audit.html) and explore the reproducible Open-Source Skills Security Leaderboard at [https://xixihhhh.github.io/mcptape/leaderboard.html](https://xixihhhh.github.io/mcptape/leaderboard.html).

### 1. Traces, RE2 Redaction & Ordered Prefix Diagnostics
Use a trusted synthetic session to inspect traces and ordered tool lists. Verify profile replacements locally before sharing files. Source paths and field names can be sensitive.

```bash
mcptape record --redact-config examples/redact.json -o session.jsonl -- node examples/demo-mcp-server.mjs
mcptape export session.jsonl --format otlp --redact-config examples/redact.json -o trace.otlp.json
mcptape diff-prefix examples/prefix-a.jsonl examples/prefix-order.jsonl --json
```

Use the recorded layer, zero-based block index and field byte offset to explain prefix drift. Keep unavailable layers explicit. Never turn tool token estimates into cache-hit or dollar claims.

### 2. Auto-Patch Config Doctor (`doctor` & `apply`)
```bash
# Scan Claude Code, Cursor, Codex, Windsurf, VS Code (or custom --config <path>) for unwrapped stdio & unpinned npx -y risks
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape doctor

# Preview clean unified diff before modifying anything (--dry-run is the default)
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape apply --dry-run --config .mcp.json --max-response-tokens 1200

# Create timestamped .mcptape.bak backup and wrap selected servers with Token-Diet & policy guard
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape apply --write --config .mcp.json --servers github --max-response-tokens 1200 --policy mcptape.policy.yaml

# Revert cleanly from any timestamped backup
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape apply --restore .mcp.json.20261226-150000.mcptape.bak
```

### 3. Audit MCP Token Tax, Security Risks, Offline HTML Report & SARIF 2.1.0
```bash
# Auto-discover local MCP configs and export a zero-CDN interactive offline HTML report
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape audit --html report.html

# Run 4-server demo with HTML report + SVG Token Tax card + GitHub Code Scanning SARIF 2.1.0
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape audit --demo --html report.html --svg token-tax-card.svg --sarif security.sarif

# CI gate: fail if critical/high risks exist or static tokens exceed budget
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape audit --config .mcp.json --strict --budget 15000 --sarif security.sarif --html report.html --json
```

### 4. Active Token-Diet Compression & Response Spill Middleware
```bash
# Trim verbose JSON Schema noise on tools/list AND spill oversized responses (>400 tokens) to ~/.mcptape/spill/
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape wrap --compress-tools --max-response-tokens 400 -- <mcp-server-cmd> [args...]
```

### 5. Declarative Policy & Argument Firewall Engine
```bash
# Scaffold mcptape.policy.yaml (or .json) with per-server/per-tool allow/deny/readOnly, rate limits, and denyArgPatterns
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape policy init

# Dry-run test a tool call, arguments, sliding-window rate limit, or response byte cap
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape policy test --policy mcptape.policy.yaml --server workspace-shell --tool run_command --args '{"command":"rm -rf /"}'

# Enforce policy at runtime (blocks dangerous args with -32093, rate limits with -32094, oversized bytes with -32095)
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape wrap --policy mcptape.policy.yaml -- <mcp-server-cmd> [args...]
```

### 6. Multi-Server MCP Multiplexer
```bash
# Combine N stdio MCP servers behind ONE unified stdio MCP server (<server>__<tool> namespacing)
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape mux --config .mcp.json --policy mcptape.policy.yaml --compress-tools --max-response-tokens 500
```

### 7. Anti-Rug-Pull SHA-256 Contract Lock
```bash
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape lock --out mcptape.lock.json -- <mcp-server-cmd> [args...]
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape diff --lock mcptape.lock.json -- <mcp-server-cmd> [args...]
```

### 8. Chaos & Resilience Testing + Offline CI VCR Replay & Verification
```bash
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape wrap --chaos-delay-ms 50-250 --chaos-error-rate 0.2 --chaos-seed 42 -- <mcp-server-cmd>
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape replay session.mcptape.jsonl --strict --chaos-delay-ms 30-100 --chaos-error-rate 0.25 --chaos-seed 42
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape verify session.mcptape.jsonl --max-token-growth 25 -- <mcp-server-cmd> [args...]
```

### 9. Live SSE DevTools Oscilloscope UI (:7777)
```bash
npx -y --package https://github.com/xixihhhh/mcptape/releases/download/v0.7.0/mcptape-0.7.0.tgz mcptape ui ~/.mcptape/tapes
```

### 10. Reusable GitHub Action (Offline Sandbox)

Use read-only permissions and a pinned checkout with credentials disabled. Never start servers from a PR configuration.

```yaml
name: SkillGate & MCP security check
on: [pull_request]
permissions:
  contents: read
jobs:
  skillgate:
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
          pr-comment-file: skillgate-pr.md
```
