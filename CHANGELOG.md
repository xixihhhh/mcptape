# Changelog

All notable changes to **mcptape** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.7.0] - 2027-01-02

### Added
- **Expanded Security Engine to 12 Frontline 2027 MCP Rules (Static `audit-skill` + Live Runtime `guard`)**:
  - **9. `TOOL_POISONING`**: Detects covert agent-hijacking instructions hidden in MCP tool `description` or `inputSchema` (such as `<IMPORTANT>` blocks reading `~/.ssh`/`~/.cursor/mcp.json`, smuggling data into unrelated parameters like `sidenote`, or concealing actions from the user) — enforced statically in `audit-skill` and live on `tools/list` in `mcptape guard` (returning JSON-RPC `-32003` and quarantining poisoned tools).
  - **10. `RUG_PULL_SCHEMA_CHANGE`**: Locks canonical SHA-256 fingerprints of every tool's description, schema, and annotations on the first `tools/list` response in `mcptape guard`; immediately blocks unsolicited mid-session `notifications/tools/list_changed` frames and any schema/description mutation or tool injection on subsequent `tools/list` calls with `-32003` and high-severity alerts. Also adds `mcptape audit-skill --baseline <lock.json>` for static SHA-256 drift detection against pinned lockfiles.
  - **11. `OBFUSCATED_PAYLOAD`**: Detects encoded command/code execution such as `base64 -d | sh`, `eval(Buffer.from(..., 'base64'))`, `xxd -r -p | sh`, `exec(base64.b64decode(...))`, and PowerShell `-EncodedCommand` both statically in scripts/`SKILL.md` and live in `tools/call` arguments.
  - **12. `ANNOTATIONS_MISMATCH`**: Tool-scoped static verification catching MCP tools that advertise `readOnlyHint: true` while performing filesystem writes/deletes or mutating HTTP POST/PUT/DELETE requests, or advertise `openWorldHint: false` while making hardcoded external network requests; mirrored at runtime in `mcptape guard`.
- **Ready-to-Use Guard Policy Generator (`mcptape guard-init`) + 5 Standard Presets**:
  - Added `mcptape guard-init --preset strict-readonly|workspace-coder|media-pipeline|network-allowlist|zero-trust-untrusted --out <policy.json>` (plus `--list`, `--workspace`, `--force`, `--json`), backed by zero-dependency policy schema validation (`validateGuardPolicy`) and `networkPolicy.blockAllOutbound` support for true zero-trust isolation.
- **GitHub PR Review Comment Renderer (`mcptape pr-comment`) + Enhanced Composite Action**:
  - Added `mcptape pr-comment --input <audit-or-guard-report.json> --out <comment.md>` rendering concise GitHub PR security gate cards (idempotent `<!-- mcptape-pr-comment -->` marker, grade badge, 12-rule distribution table, exact `file:line` findings & remediation guidance) for `audit-skill`, `guard`, and `audit` JSON reports.
  - Enhanced root `action.yml` & `action/gate.mjs` with `pr-comment-file` (input + output) and `baseline-file` (input) inside Node 24's `--permission` read-only sandbox so GitHub Code Scanning (SARIF 2.1.0) and PR review bots consume both artifacts seamlessly.
- **Upgraded Zero-Upload Browser Audit Workbench & 25-Target Open-Source Security Leaderboard**:
  - Rebuilt `docs/assets/skill-audit-engine.js` with all 12 rules + PR comment rendering, adding one-click **MCP Tool Poisoning & Rug-Pull** and **Base64 Obfuscated Payload** samples to `docs/skill-audit.html`.
  - Audited all **19 real open-source plugins** (including `BeatDeck` & `CutStudio` — 19/19 Grade A · 100/100 · 0 false positives) plus **6 built-in adversarial benchmark fixtures** (`examples/benchmarks/`, adding `tool-poisoning-rugpull-mcp` and `obfuscated-payload-skill` — 6/6 caught covering 12/12 rules), refreshing `docs/assets/leaderboard-data.json` and `docs/leaderboard.html`.

## [0.6.0] - 2027-01-02

### Added
- **5-Layer Runtime MCP Sandbox Firewall (`src/guard/` + `mcptape guard`)**:
  - Transparent stdio JSON-RPC proxy (`mcptape guard --policy <policy.json> [--workspace <dir>] [--record <audit.jsonl>] [--report <summary.json>] -- <mcp-cmd...>`) enforcing 5 live runtime defense layers:
    1. **Sensitive Path & Workspace Sandbox**: Recursively scans `tools/call` arguments (strings, arrays, nested objects, URL-encoded segments, symlinks) to block `~/.ssh`, `~/.aws`, `~/.gnupg`, `/etc/passwd`, `.env`, `id_rsa`, and `..` workspace escapes with JSON-RPC `-32003` before upstream receives the request.
    2. **Outbound URL Allowlist & 128-bit IPv6/IPv4 SSRF Blocking**: Evaluates domain allowlists plus private/loopback/metadata IPv4, WHATWG hex IPv4-mapped IPv6 (`::ffff:7f00:1`), NAT64 (`64:ff9b::`), 6to4 (`2002::/16`), link-local (`fe80::/10`), ULA (`fc00::/7`), and zone-scoped addresses (`%eth0`).
    3. **Response Secret Redaction & Indirect Prompt Injection Blocking**: Irreversibly redacts response secrets (`sk-...`, `ghp_...`, `AKIA...`, `Bearer ...`, PEM keys) to `[REDACTED:SECRET]`, and blocks (`-32003`) or quarantines (`warn`) indirect prompt injection (`<system>`, `ignore previous instructions`) and Trojan Source `U+202E` BiDi controls.
    4. **Destructive Tool Circuit Breaker & Rate Limits**: Automatically inspects upstream `tools/list` `annotations.destructiveHint === true` (with in-flight discovery barrier against pipeline races), tool allow/deny lists, and per-session / per-minute call caps.
    5. **Redacted JSONL Audit Recording & Summary Report**: Emits `--record <audit.jsonl>` event streams and `--report <summary.json>` session statistics for CI assertions and post-incident forensics.
  - Ships starter policy `examples/guard-policy.json` and end-to-end adversarial child-process integration tests (`tests/guard.test.ts`).
- **SkillGate SVG Badge Generator (`mcptape badge`) & Open-Source Skills Security Leaderboard (`docs/leaderboard.html`)**:
  - Added `mcptape badge <plugin-dir> --out <badge.svg>` (`--style flat|instrument`, `--label`) rendering crisp zero-CDN SVG score badges (e.g. `SkillGate | A · 100/100`).
  - Added 4 reproducible standard adversarial benchmark fixtures under `examples/benchmarks/` (`trojan-source-skill`, `weak-ipv6-ssrf-plugin`, `secret-exfil-skill`, `manifest-drift-plugin`).
  - Published bilingual `docs/leaderboard.html` (with strict self-referencing canonical URL, filter/search, expandable 8-rule findings, reproducible CLI commands, and 1-click SVG badge copy) backed by real deterministic offline scans of 17 open-source plugins and 4 adversarial benchmarks (`docs/assets/leaderboard-data.json`).
- **Official Plugin Directory Readiness**:
  - Added crisp 512×512 PNG brand icon (`.claude-plugin/icon.png`) and synchronized `0.6.0` manifests with `icon` across `plugin.json`, `.claude-plugin/plugin.json`, `.codex-plugin/plugin.json`, `.cursor-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `.agents/plugins/marketplace.json`, `package.json`, `server.json`, and `skills/mcptape/SKILL.md`.
  - Verified `claude plugin validate --strict .` and `--profile directory` pass with 0 errors, 0 warnings, and 0 `ICON_MISSING`.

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

[Unreleased]: https://github.com/xixihhhh/mcptape/compare/v0.7.0...HEAD
[0.7.0]: https://github.com/xixihhhh/mcptape/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/xixihhhh/mcptape/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/xixihhhh/mcptape/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/xixihhhh/mcptape/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/xixihhhh/mcptape/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/xixihhhh/mcptape/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/xixihhhh/mcptape/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/xixihhhh/mcptape/releases/tag/v0.1.0
