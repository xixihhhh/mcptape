# Contributing to `mcptape`

Thank you for your interest in contributing to **mcptape**!

## Design Principles

1. **Zero native addons & zero runtime bloat.** `mcptape` must be installable from the [versioned GitHub Release tarball](https://github.com/xixihhhh/mcptape/releases) on macOS, Linux, and Windows across Node 20, 22, 24+.
2. **Protocol transparency first.** `mcptape wrap` and `mcptape replay` MUST NEVER emit non-JSON-RPC diagnostics to `stdout`. All logs go strictly to `stderr` or `.mcptape.jsonl` tape files.
3. **Clean process lifecycle.** Always forward `SIGINT`/`SIGTERM`/EOF cleanly to wrapped stdio MCP servers so no orphan child processes are left behind.
4. **Offline-first & privacy-safe.** Secret redaction is enabled by default for persisted tapes, and `mcptape ui` has zero external CDN dependencies.

## Local Development

```bash
git clone https://github.com/xixihhhh/mcptape.git
cd mcptape
npm install

# Typecheck, build, and run all unit + E2E tests
npm run typecheck
npm run build
npm test

# Try the demo audit & SVG card locally
node dist/cli.js audit --demo --svg docs/assets/token-tax-card.svg
```

## Pull Request Checklist

- [ ] `npm run typecheck` passes with zero errors
- [ ] `npm run build` succeeds cleanly
- [ ] `npm test` passes (including end-to-end tests against `examples/demo-mcp-server.mjs`)
- [ ] New security rules or CLI flags include unit & integration test coverage
- [ ] Docs (`README.md` / `README.zh-CN.md`) updated if user-facing behavior changed
