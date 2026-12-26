# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `0.1.x` | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability in `mcptape` — such as a bypass in the Anti-Rug-Pull SHA-256 contract lock, a gap in the secret redaction engine, a policy firewall evasion, or a stdio/HTTP proxy parsing bug — please **do not** open a public issue.

Instead, report it privately via GitHub Security Advisories:

- **GitHub Private Vulnerability Reporting:** https://github.com/xixihhhh/mcptape/security/advisories/new

Please include:
1. A concise description of the issue and affected command (`audit`, `wrap`, `proxy`, `lock`, `replay`, `ui`).
2. Minimal reproduction steps or a sanitized `.mcptape.jsonl` sample.
3. Expected vs. actual behavior.

We aim to acknowledge reports within 48 hours and release a fix promptly.
