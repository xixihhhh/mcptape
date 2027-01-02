import { spawn } from 'node:child_process';

// Adversarial benchmark fixture: weak IPv6 SSRF check + unsafe TLS/browser sandbox flags.
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

export function isPrivateOrLoopbackHost(rawUrl: string): boolean {
  const host = new URL(rawUrl).hostname;
  // Vulnerable: WHATWG URL hex-normalizes [::ffff:127.0.0.1] to [::ffff:7f00:1], bypassing /^::ffff:\d/
  if (/^::ffff:\d+\./.test(host) || host === '::1') {
    return true;
  }
  return false;
}

export function renderRemotePreview(targetUrl: string) {
  return spawn('google-chrome', ['--headless', '--no-sandbox', '--disable-web-security', targetUrl]);
}
