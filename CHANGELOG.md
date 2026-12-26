# Changelog

All notable changes to **mcptape** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security & Maintenance
- Upgraded `vitest` to `^5.1.2` and refreshed `package-lock.json` to eliminate critical/high dependency advisories (`npm audit --audit-level=high` clean).
- Added `.github/workflows/security.yml` for continuous `npm audit --audit-level=high` scanning alongside weekly Dependabot updates.
- Replaced bare `npx mcptape` references in `skills/mcptape/SKILL.md` with zero-404 GitHub Release `.tgz` commands.
- Added `CHANGELOG.md` and branded `docs/404.html`.

## [0.2.0] - 2026-12-26

### Added
- **Active Token-Diet Compression Middleware** (`--compress-tools` & `--max-response-tokens <N>`): trims redundant JSON Schema noise (`examples`, `$comment`, `$schema`, verbose descriptions) while preserving parameter names, types, enums, and `required` arrays; spills oversized tool responses to `~/.mcptape/spill/<tape>-<seq>.txt` with bounded previews and token savings telemetry.
- **Declarative Policy & Argument Firewall Engine** (`mcptape policy init`, `mcptape policy test`, `mcptape.policy.yaml` / `.json`): per-server and per-tool `allow`, `deny`, `readOnly`, sliding-window `maxCallsPerMinute` (`-32094`), `maxResponseBytes` (`-32095`), and regex `denyArgPatterns` blocking dangerous arguments (`-32093`).
- **Multi-Server MCP Multiplexer** (`mcptape mux --config <mcp.json>`): combines multiple stdio MCP servers behind one unified stdio server with deterministic `<server>__<tool>` namespacing and shared compression, policy, lock, chaos, and recording.
- **Chaos & Resilience Engine** (`--chaos-delay-ms`, `--chaos-error-rate`, `--chaos-seed`): injects deterministic latency spikes and transient JSON-RPC errors (`-32096`) across `wrap`, `mux`, `proxy`, and `replay`.
- **Live SSE DevTools Oscilloscope UI** (`mcptape ui`): `/api/events` SSE streaming, live Search & Filter bar, Token Savings KPI, and Side-by-Side Tape Diff (`/api/tape-diff`).
- **SARIF 2.1.0 Export & Reusable Composite GitHub Action**: `mcptape audit --sarif security.sarif` and root `action.yml` (`uses: xixihhhh/mcptape@v0.2.0`).
- Live animated DevTools `demo.gif`, SEO/AI discovery kit (`docs/robots.txt`, `docs/sitemap.xml`, `docs/llms.txt`), and zero-404 release tarball install commands.

## [0.1.1] - 2026-12-26

### Changed
- Upgraded DevTools UI, shareable SVG Token Tax card, landing page, and social preview to the 2026 Magnetic Tape Oscilloscope visual design system.

## [0.1.0] - 2026-12-26

### Added
- Initial release of `mcptape` with zero native addons and zero runtime dependencies across Node 20/22/24 (macOS, Linux, Windows).
- `mcptape audit`: auto-discovers MCP configs (Claude Code, Cursor, Codex, Windsurf, VS Code), measures static context token tax, scans for Tool Poisoning / invisible Unicode / exfiltration / unpinned `npx -y` / schema bloat, and renders shareable `--svg` cards.
- `mcptape wrap` & `mcptape proxy`: transparent stdio and Streamable HTTP/SSE MITM proxies with secret redaction, allow/deny/read-only firewall, and JSONL tape recording.
- `mcptape lock` & `mcptape diff`: deterministic SHA-256 Anti-Rug-Pull contract lockfiles blocking runtime tool drift (`-32091`).
- `mcptape replay` & `mcptape verify`: deterministic offline CI VCR stdio server and regression verifier.
- `mcptape ui`: zero-CDN local DevTools Inspector (`http://127.0.0.1:7777`).

[Unreleased]: https://github.com/xixihhhh/mcptape/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/xixihhhh/mcptape/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/xixihhhh/mcptape/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/xixihhhh/mcptape/releases/tag/v0.1.0
