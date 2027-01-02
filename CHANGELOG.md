# Changelog

All notable changes to **mcptape** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.0] - 2027-01-01

### Added
- **SkillGate Static Security Auditor (`mcptape audit-skill <dir|file>`)**:
  - Zero-cloud-dependency static scanner for `SKILL.md`, `plugin.json`, `.claude-plugin/`, `.codex-plugin/`, `.cursor-plugin/`, `.mcp.json`/`mcp.json`, and MCP server source files.
  - Detects 8 real-world high-impact security rules with exact `file:line` pinpointing, scorecards (`0–100`, Grade `A–F`), and actionable remediations: `PROMPT_INJECTION`, `INVISIBLE_UNICODE` (Trojan Source `U+202E` & zero-width smuggling), `REMOTE_EXEC_PIPE`, `SECRET_EXFILTRATION`, `DESTRUCTIVE_FS`, `SSRF_IPV6_BYPASS` (Node.js WHATWG URL hex normalization bypass), `MANIFEST_DRIFT`, and `DANGEROUS_CHROME_OR_SANDBOX`.
  - Supports `--format text|json|markdown|sarif`, `--fail-on critical|high|medium|low`, `-o/--out`, and `--sarif <file>`.
  - Integrated `mode: audit-skill` (`skill-dir`, `fail-on`, `sarif-file`, `skill-score`) into the root composite GitHub Action (`action.yml`) inside Node 24's `--permission` read-only snapshot sandbox.
- **Deterministic Skill Trigger & Replay Regression Gate (`mcptape eval-skill <suite.json>`)**:
  - Evaluates declarative offline JSON suites combining positive/negative trigger queries (Precision, Recall, F1) with recorded `.mcptape.jsonl` golden cassettes to verify expected MCP tool call sequences (ordered or unordered) and block forbidden tool violations via `--fail-under <score>`.
  - Ships runnable example suite `examples/skill-eval-suite.json`.
- **Zero-Upload Browser Skill Audit Workbench (`docs/skill-audit.html`) & Bilingual Site (`docs/zh.html`)**:
  - Compiles the exact same 8-rule TypeScript engine into a 31 KB zero-dependency client-side bundle (`docs/assets/skill-audit-engine.js`) with 0 network requests, 3 one-click built-in samples, risk line highlighting, and 1-click SARIF 2.1.0 / Markdown export.
  - Added dedicated Simplified Chinese landing page `docs/zh.html`, strict self-referencing canonical URLs across all `docs/*.html` pages, updated `docs/sitemap.xml`, `docs/llms.txt`, and `docs/releases/v0.5.0.md`.

## [0.4.0] - 2026-12-27

- Export local OTLP/JSON spans with typed request correlation, deterministic timestamps, argument shapes, token estimates and error or firewall status.
- Add `record` and named RE2 redaction profiles for recordings, replays, exports, audit reports and spills. The CLI bundles RE2JS. The isolated composite ignores implicit workspace profiles.
- Preserve tool declaration order separately from sorted locks. `diff-prefix` pinpoints the first changed layer, snapshot, block, field and UTF-8 byte offset while making missing billing evidence explicit.
- Keep recorded policy rejections in offline replay and exclude them from live verification.

## [0.3.0] - 2026-12-26

### Added
- **Auto-Patch Config Doctor (`mcptape doctor` & `mcptape apply --dry-run / --write`)**:
  - Scans local Claude Code (`.mcp.json`, `~/.claude.json`), Cursor, Codex (`~/.codex/config.toml`), Windsurf, VS Code, or custom `--config <path>` MCP files.
  - Identifies unwrapped stdio servers, unpinned `npx -y` / `bunx -y` / `pnpx -y` / `uvx` supply-chain risks (even inside already-wrapped entries), hardcoded CLI arg secrets, and unencrypted remote HTTP endpoints.
  - Prints a clean colorized unified diff preview in `--dry-run` (default) without touching disk.
  - Creates a timestamped `.YYYYMMDD-HHMMSS.mcptape.bak` backup on `--write` before wrapping selected (`--servers`) or all unwrapped stdio servers with `mcptape wrap --name <srv> --compress-tools --max-response-tokens <N> [--policy <file>] -- ...`.
  - Fully reversible via `mcptape apply --restore <bak>` (auto-infers target config path or accepts explicit `--config <path>`).
- **Self-Contained Interactive HTML Audit Report (`mcptape audit --html report.html`)**:
  - Generates a 100% zero-CDN offline HTML token-tax & security posture report matching MCPTape's Braun / Teenage Engineering obsidian (`#09090B`) + Magnetic Amber (`#F59E0B`) aesthetic, with Warm Alabaster light mode toggle, live search, severity filter pills, sortable expandable per-server tool breakdowns, XSS-safe JSON embedding, and 1-click JSON download.
  - Added optional `html-file` input & output to the root composite GitHub Action (`action.yml`).
- **Homebrew Distribution**: Available via `brew install xixihhhh/tap/mcptape` alongside zero-404 `v0.3.0` release tarball `npx` commands.

### Security & Maintenance
- Upgraded `vitest` to `^5.1.2` and refreshed `package-lock.json` (`npm audit --audit-level=high` 0 vulnerabilities).
- Added `.github/workflows/security.yml` for continuous `npm audit --audit-level=high` scanning alongside weekly Dependabot updates.
- Added branded `docs/404.html` and updated `SKILL.md` / `README*.md` / `docs/index.html` / `docs/llms.txt` to zero-404 `v0.3.0` release tarball & Homebrew install commands.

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

[Unreleased]: https://github.com/xixihhhh/mcptape/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/xixihhhh/mcptape/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/xixihhhh/mcptape/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/xixihhhh/mcptape/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/xixihhhh/mcptape/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/xixihhhh/mcptape/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/xixihhhh/mcptape/releases/tag/v0.1.0
