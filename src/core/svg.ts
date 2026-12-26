import type { AuditReport, Severity } from '../types.js';

function escapeXml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function severityColor(sev: Severity | 'clean'): { bg: string; fg: string; border: string } {
  switch (sev) {
    case 'critical':
      return { bg: '#3B1219', fg: '#FF6B7A', border: '#7F1D2D' };
    case 'high':
      return { bg: '#3A1F0D', fg: '#FFA24C', border: '#7C3E12' };
    case 'medium':
      return { bg: '#32290D', fg: '#F5C94C', border: '#6E5814' };
    case 'low':
      return { bg: '#152538', fg: '#78B6FF', border: '#27476B' };
    case 'clean':
      return { bg: '#0D2D22', fg: '#3CE09B', border: '#185A43' };
  }
}

function gradeColor(grade: 'A' | 'B' | 'C' | 'D' | 'F'): string {
  switch (grade) {
    case 'A':
      return '#3CE09B';
    case 'B':
      return '#67C8FF';
    case 'C':
      return '#F5C94C';
    case 'D':
      return '#FFA24C';
    case 'F':
      return '#FF6B7A';
  }
}

/**
 * Renders a dark-theme, shareable MCP Token Tax & Risk Card SVG
 * suitable for GitHub READMEs, social posts, and CI artifacts.
 */
export function renderAuditCardSvg(report: AuditReport): string {
  const width = 900;
  const sortedServers = [...report.servers].sort((a, b) => b.staticTokens - a.staticTokens);
  const topServers = sortedServers.slice(0, 7);
  const topFindings = report.servers
    .flatMap((s) => s.findings)
    .sort((a, b) => {
      const rank: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1 };
      return rank[b.severity] - rank[a.severity];
    })
    .slice(0, 3);

  const rowHeight = 46;
  const serversStartY = 208;
  const serversBlockHeight = Math.max(1, topServers.length) * rowHeight;
  const findingsStartY = serversStartY + serversBlockHeight + 34;
  const findingsBlockHeight = topFindings.length > 0 ? 34 + topFindings.length * 36 : 0;
  const footerY = findingsStartY + findingsBlockHeight + 24;
  const height = footerY + 46;

  const maxServerTokens = Math.max(1, ...topServers.map((s) => s.staticTokens));
  const barMaxWidth = 280;

  const totalPct = report.totals.windowPercent;
  const totalGaugeRatio = Math.min(1, totalPct / 50); // 50% window fills full warning bar
  const totalGaugeColor =
    totalPct >= 20 ? '#FF6B7A' : totalPct >= 10 ? '#FFA24C' : totalPct >= 5 ? '#F5C94C' : '#3CE09B';

  const serverRowsSvg = topServers
    .map((srv, idx) => {
      const y = serversStartY + idx * rowHeight;
      const barW = Math.max(6, Math.round((srv.staticTokens / maxServerTokens) * barMaxWidth));
      const worstFinding = srv.findings.find((f) => f.severity === 'critical')
        ? 'critical'
        : srv.findings.find((f) => f.severity === 'high')
          ? 'high'
          : srv.findings.find((f) => f.severity === 'medium')
            ? 'medium'
            : srv.findings.length > 0
              ? 'low'
              : 'clean';

      const pill = severityColor(worstFinding);
      const pillLabel =
        worstFinding === 'clean'
          ? 'CLEAN'
          : `${srv.findings.filter((f) => f.severity === worstFinding).length} ${
              worstFinding === 'critical'
                ? 'CRIT'
                : worstFinding === 'medium'
                  ? 'MED'
                  : worstFinding.toUpperCase()
            }`;
      const barFill =
        worstFinding === 'critical'
          ? 'url(#barDanger)'
          : srv.staticTokens >= 2000
            ? 'url(#barWarn)'
            : 'url(#barAccent)';

      return `
      <g transform="translate(36, ${y})">
        <rect x="0" y="0" width="828" height="38" rx="8" fill="#131926" stroke="#222C40" stroke-width="1"/>
        <text x="16" y="24" fill="#F3F6FC" font-size="13.5" font-weight="600" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace">${escapeXml(
          srv.serverName.slice(0, 20)
        )}</text>
        <text x="196" y="24" fill="#8B98B1" font-size="12" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace">${String(
          srv.toolCount
        ).padStart(2, ' ')} tools</text>
        <rect x="278" y="13" width="${barMaxWidth}" height="12" rx="6" fill="#1E273A"/>
        <rect x="278" y="13" width="${barW}" height="12" rx="6" fill="${barFill}"/>
        <text x="668" y="24" text-anchor="end" fill="#E6EDF7" font-size="13" font-weight="600" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace">${escapeXml(
          srv.staticTokens.toLocaleString('en-US')
        )} tok</text>
        <text x="720" y="24" text-anchor="end" fill="#8B98B1" font-size="12" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace">${srv.windowPercent.toFixed(
          1
        )}%</text>
        <rect x="734" y="8" width="82" height="22" rx="11" fill="${pill.bg}" stroke="${pill.border}" stroke-width="1"/>
        <text x="775" y="23" text-anchor="middle" fill="${pill.fg}" font-size="10.5" font-weight="700" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace">${escapeXml(
          pillLabel
        )}</text>
      </g>`;
    })
    .join('\n');

  const findingsSvg =
    topFindings.length > 0
      ? `
    <g transform="translate(36, ${findingsStartY})">
      <text x="0" y="14" fill="#94A3BD" font-size="11.5" font-weight="700" letter-spacing="1.2" font-family="ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif">TOP SECURITY &amp; BLOAT FINDINGS</text>
      ${topFindings
        .map((f, idx) => {
          const fy = 28 + idx * 36;
          const colors = severityColor(f.severity);
          const target = f.toolName ? `${f.serverName}/${f.toolName}` : f.serverName;
          const summary = `${target} — ${f.title}`;
          const clipped = summary.length > 94 ? `${summary.slice(0, 93)}…` : summary;
          return `
        <g transform="translate(0, ${fy})">
          <rect x="0" y="0" width="828" height="28" rx="6" fill="${colors.bg}" stroke="${colors.border}" stroke-width="1"/>
          <text x="12" y="18" fill="${colors.fg}" font-size="10.5" font-weight="700" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace">[${escapeXml(
            f.severity.toUpperCase()
          )}]</text>
          <text x="92" y="18" fill="#E9EFF9" font-size="11.5" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace">${escapeXml(
            clipped
          )}</text>
        </g>`;
        })
        .join('\n')}
    </g>`
      : '';

  const gradeCol = gradeColor(report.totals.riskGrade);

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" role="img" aria-label="mcptape MCP Token Tax and Security Audit Card">
  <defs>
    <linearGradient id="bgGrad" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#0A0E17"/>
      <stop offset="100%" stop-color="#101726"/>
    </linearGradient>
    <linearGradient id="barAccent" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#22D3EE"/>
      <stop offset="100%" stop-color="#6366F1"/>
    </linearGradient>
    <linearGradient id="barWarn" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#F59E0B"/>
      <stop offset="100%" stop-color="#F97316"/>
    </linearGradient>
    <linearGradient id="barDanger" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#F43F5E"/>
      <stop offset="100%" stop-color="#FB7185"/>
    </linearGradient>
  </defs>

  <!-- Outer Frame -->
  <rect x="1" y="1" width="${width - 2}" height="${height - 2}" rx="18" fill="url(#bgGrad)" stroke="#243049" stroke-width="1.5"/>

  <!-- Header -->
  <g transform="translate(36, 30)">
    <rect x="0" y="0" width="32" height="32" rx="8" fill="#162136" stroke="#2D4263" stroke-width="1"/>
    <circle cx="11.5" cy="16" r="4.2" fill="none" stroke="#22D3EE" stroke-width="1.8"/>
    <circle cx="20.5" cy="16" r="4.2" fill="none" stroke="#818CF8" stroke-width="1.8"/>
    <line x1="11.5" y1="20.2" x2="20.5" y2="20.2" stroke="#3CE09B" stroke-width="1.6"/>
    <text x="44" y="15" fill="#F8FAFC" font-size="18" font-weight="700" font-family="ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif">mcptape</text>
    <text x="128" y="15" fill="#64748B" font-size="13" font-weight="500" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace">MCP Token Tax &amp; Security Audit</text>
    <text x="44" y="31" fill="#7D8CA8" font-size="11.5" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace">Static context burn before Prompt #1 • Context window ${(
      report.contextWindow / 1000
    ).toFixed(0)}k • Mode: ${escapeXml(report.mode)}</text>

    <!-- Security Grade Pill -->
    <rect x="706" y="0" width="122" height="34" rx="10" fill="#131B2C" stroke="#283754" stroke-width="1"/>
    <text x="720" y="21" fill="#8B98B1" font-size="11" font-weight="600" font-family="ui-sans-serif, -apple-system, sans-serif">RISK GRADE</text>
    <text x="812" y="23" text-anchor="end" fill="${gradeCol}" font-size="18" font-weight="800" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace">${
      report.totals.riskGrade
    }</text>
  </g>

  <!-- KPI Summary Strip -->
  <g transform="translate(36, 84)">
    <!-- KPI 1: Static Token Tax -->
    <rect x="0" y="0" width="252" height="84" rx="12" fill="#121826" stroke="#232E43" stroke-width="1"/>
    <text x="16" y="24" fill="#8B98B1" font-size="11" font-weight="700" letter-spacing="0.8" font-family="ui-sans-serif, -apple-system, sans-serif">STATIC CONTEXT TAX</text>
    <text x="16" y="54" fill="#F8FAFC" font-size="25" font-weight="800" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace">${escapeXml(
      report.totals.staticTokens.toLocaleString('en-US')
    )} <tspan font-size="13" fill="#7D8CA8" font-weight="500">tokens</tspan></text>
    <rect x="16" y="66" width="220" height="6" rx="3" fill="#1E273A"/>
    <rect x="16" y="66" width="${Math.max(8, Math.round(totalGaugeRatio * 220))}" height="6" rx="3" fill="${totalGaugeColor}"/>

    <!-- KPI 2: Window Share -->
    <rect x="268" y="0" width="170" height="84" rx="12" fill="#121826" stroke="#232E43" stroke-width="1"/>
    <text x="284" y="24" fill="#8B98B1" font-size="11" font-weight="700" letter-spacing="0.8" font-family="ui-sans-serif, -apple-system, sans-serif">WINDOW BURN</text>
    <text x="284" y="56" fill="${totalGaugeColor}" font-size="26" font-weight="800" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace">${totalPct.toFixed(
      1
    )}%</text>
    <text x="284" y="73" fill="#7D8CA8" font-size="11" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace">of ${(
      report.contextWindow / 1000
    ).toFixed(0)}k context</text>

    <!-- KPI 3: Servers & Tools -->
    <rect x="454" y="0" width="170" height="84" rx="12" fill="#121826" stroke="#232E43" stroke-width="1"/>
    <text x="470" y="24" fill="#8B98B1" font-size="11" font-weight="700" letter-spacing="0.8" font-family="ui-sans-serif, -apple-system, sans-serif">MCP SURFACE</text>
    <text x="470" y="56" fill="#E2E8F0" font-size="25" font-weight="800" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace">${
      report.totals.toolCount
    } <tspan font-size="13" fill="#7D8CA8" font-weight="500">tools</tspan></text>
    <text x="470" y="73" fill="#7D8CA8" font-size="11" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace">across ${
      report.totals.serverCount
    } servers</text>

    <!-- KPI 4: Security Findings -->
    <rect x="640" y="0" width="188" height="84" rx="12" fill="#121826" stroke="#232E43" stroke-width="1"/>
    <text x="656" y="24" fill="#8B98B1" font-size="11" font-weight="700" letter-spacing="0.8" font-family="ui-sans-serif, -apple-system, sans-serif">RISK ALERTS</text>
    <text x="656" y="56" fill="${
      report.totals.findingsBySeverity.critical > 0
        ? '#FF6B7A'
        : report.totals.totalFindings > 0
          ? '#F5C94C'
          : '#3CE09B'
    }" font-size="25" font-weight="800" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace">${
      report.totals.totalFindings
    }</text>
    <text x="656" y="73" fill="#7D8CA8" font-size="10.5" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace">${
      report.totals.findingsBySeverity.critical
    } crit · ${report.totals.findingsBySeverity.high} high · ${
      report.totals.findingsBySeverity.medium
    } med</text>
  </g>

  <!-- Leaderboard Header -->
  <text x="36" y="196" fill="#94A3BD" font-size="11.5" font-weight="700" letter-spacing="1.2" font-family="ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif">MCP SERVER TOKEN TAX LEADERBOARD</text>

  <!-- Server Rows -->
  ${serverRowsSvg}

  <!-- Top Findings -->
  ${findingsSvg}

  <!-- Footer -->
  <line x1="36" y1="${footerY}" x2="864" y2="${footerY}" stroke="#1E293B" stroke-width="1"/>
  <text x="36" y="${footerY + 26}" fill="#64748B" font-size="11.5" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace">$ npx mcptape audit --svg token-tax-card.svg</text>
  <text x="864" y="${footerY + 26}" text-anchor="end" fill="#64748B" font-size="11.5" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace">github.com/xixihhhh/mcptape</text>
</svg>
`;
}
