import type { AuditReport, Severity } from '../types.js';

function escapeXml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function severityStyle(sev: Severity | 'clean'): {
  fg: string;
  bg: string;
  stroke: string;
  dot: string;
} {
  switch (sev) {
    case 'critical':
      return { fg: '#EF4444', bg: '#1B1112', stroke: '#451A1C', dot: '#EF4444' };
    case 'high':
      return { fg: '#F59E0B', bg: '#1B160D', stroke: '#453214', dot: '#F59E0B' };
    case 'medium':
      return { fg: '#F59E0B', bg: '#17140E', stroke: '#3A2D15', dot: '#F59E0B' };
    case 'low':
      return { fg: '#A1A1AA', bg: '#151518', stroke: '#2A2A30', dot: '#A1A1AA' };
    case 'clean':
      return { fg: '#22C55E', bg: '#0E1A12', stroke: '#1B3B26', dot: '#22C55E' };
  }
}

function gradeColor(grade: 'A' | 'B' | 'C' | 'D' | 'F'): string {
  switch (grade) {
    case 'A':
    case 'B':
      return '#22C55E';
    case 'C':
    case 'D':
      return '#F59E0B';
    case 'F':
      return '#EF4444';
  }
}

/**
 * Renders a 2026 Braun / Teenage Engineering "Magnetic Tape Oscilloscope"
 * hardware-spec MCP Token Tax & Security Audit Card SVG.
 * Pure Obsidian (#09090B), machined 1px hairlines (#222226), and flat signal
 * accents (Magnetic Amber #F59E0B, Rug-Pull Vermilion #EF4444, Verified Emerald #22C55E).
 */
export function renderAuditCardSvg(report: AuditReport): string {
  const width = 920;
  const padX = 32;
  const innerW = width - padX * 2; // 856

  const sortedServers = [...report.servers].sort((a, b) => b.staticTokens - a.staticTokens);
  const topServers = sortedServers.slice(0, 7);
  const topFindings = report.servers
    .flatMap((s) => s.findings)
    .sort((a, b) => {
      const rank: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1 };
      return rank[b.severity] - rank[a.severity];
    })
    .slice(0, 3);

  const headerY = 28;
  const kpiY = 92;
  const kpiH = 88;
  const tableHeaderY = kpiY + kpiH + 28; // 208
  const rowH = 44;
  const tableBodyY = tableHeaderY + 24;
  const tableBodyH = Math.max(1, topServers.length) * rowH;

  const findingsSectionY = tableBodyY + tableBodyH + 26;
  const findingRowH = 34;
  const findingsBlockH = topFindings.length > 0 ? 26 + topFindings.length * findingRowH : 0;

  const footerY = findingsSectionY + findingsBlockH + 22;
  const height = footerY + 42;

  const maxServerTokens = Math.max(1, ...topServers.map((s) => s.staticTokens));
  const barTrackX = 284;
  const barMaxW = 304;

  const totalPct = report.totals.windowPercent;
  const totalGaugeRatio = Math.min(1, totalPct / 40);
  const totalGaugeColor =
    totalPct >= 20 ? '#EF4444' : totalPct >= 8 ? '#F59E0B' : '#22C55E';

  const gradeCol = gradeColor(report.totals.riskGrade);
  const mono = 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace';
  const sans = 'ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, Helvetica, Arial, sans-serif';

  // Build shared-hairline server rows
  const serverRowsSvg = topServers
    .map((srv, idx) => {
      const y = idx * rowH;
      const barW = Math.max(4, Math.round((srv.staticTokens / maxServerTokens) * barMaxW));
      const worstFinding = srv.findings.find((f) => f.severity === 'critical')
        ? 'critical'
        : srv.findings.find((f) => f.severity === 'high')
          ? 'high'
          : srv.findings.find((f) => f.severity === 'medium')
            ? 'medium'
            : srv.findings.length > 0
              ? 'low'
              : 'clean';

      const st = severityStyle(worstFinding);
      const sevCount = srv.findings.filter((f) => f.severity === worstFinding).length;
      const tagLabel =
        worstFinding === 'clean'
          ? 'CLEAN'
          : `${sevCount} ${
              worstFinding === 'critical'
                ? 'CRIT'
                : worstFinding === 'medium'
                  ? 'MED'
                  : worstFinding.toUpperCase()
            }`;

      const barFill =
        worstFinding === 'critical'
          ? '#EF4444'
          : worstFinding === 'clean'
            ? '#22C55E'
            : '#F59E0B';

      const dividerLine =
        idx < topServers.length - 1
          ? `<line x1="0" y1="${rowH}" x2="${innerW}" y2="${rowH}" stroke="#222226" stroke-width="1"/>`
          : '';

      return `
      <g transform="translate(0, ${y})">
        <rect x="0" y="0" width="${innerW}" height="${rowH}" fill="${idx % 2 === 0 ? '#101012' : '#0D0D0F'}"/>
        <!-- Server Name & Status Dot -->
        <rect x="14" y="19" width="6" height="6" rx="1" fill="${st.dot}"/>
        <text x="28" y="26" fill="#FAFAFA" font-size="13" font-weight="600" font-family="${mono}">${escapeXml(
          srv.serverName.slice(0, 21)
        )}</text>
        <text x="210" y="26" fill="#71717A" font-size="11.5" font-family="${mono}">${String(
          srv.toolCount
        ).padStart(2, ' ')} tools</text>

        <!-- Oscilloscope Flat Meter Track with subtle 25% tick notches -->
        <rect x="${barTrackX}" y="17" width="${barMaxW}" height="10" rx="1.5" fill="#18181C" stroke="#222226" stroke-width="1"/>
        <line x1="${barTrackX + Math.round(barMaxW * 0.25)}" y1="17" x2="${barTrackX + Math.round(barMaxW * 0.25)}" y2="27" stroke="#27272D" stroke-width="1"/>
        <line x1="${barTrackX + Math.round(barMaxW * 0.5)}" y1="17" x2="${barTrackX + Math.round(barMaxW * 0.5)}" y2="27" stroke="#27272D" stroke-width="1"/>
        <line x1="${barTrackX + Math.round(barMaxW * 0.75)}" y1="17" x2="${barTrackX + Math.round(barMaxW * 0.75)}" y2="27" stroke="#27272D" stroke-width="1"/>
        <rect x="${barTrackX}" y="17" width="${barW}" height="10" rx="1.5" fill="${barFill}"/>

        <!-- Token Count & Window Share -->
        <text x="690" y="26" text-anchor="end" fill="#FAFAFA" font-size="13" font-weight="600" font-family="${mono}">${escapeXml(
          srv.staticTokens.toLocaleString('en-US')
        )} tok</text>
        <text x="748" y="26" text-anchor="end" fill="#A1A1AA" font-size="11.5" font-family="${mono}">${srv.windowPercent.toFixed(
          1
        )}%</text>

        <!-- Machined Status Stamp -->
        <rect x="764" y="11" width="78" height="22" rx="3" fill="${st.bg}" stroke="${st.stroke}" stroke-width="1"/>
        <text x="803" y="25.5" text-anchor="middle" fill="${st.fg}" font-size="10.5" font-weight="700" letter-spacing="0.5" font-family="${mono}">${escapeXml(
          tagLabel
        )}</text>
        ${dividerLine}
      </g>`;
    })
    .join('\n');

  const findingsSvg =
    topFindings.length > 0
      ? `
    <g transform="translate(${padX}, ${findingsSectionY})">
      <text x="0" y="12" fill="#71717A" font-size="10.5" font-weight="700" letter-spacing="1.4" font-family="${mono}">SECURITY &amp; BLOAT TELEMETRY</text>
      <text x="${innerW}" y="12" text-anchor="end" fill="#71717A" font-size="10.5" font-family="${mono}">${
        report.totals.totalFindings
      } DETECTED</text>
      <g transform="translate(0, 22)">
        <rect x="0" y="0" width="${innerW}" height="${topFindings.length * findingRowH}" rx="3" fill="#101012" stroke="#222226" stroke-width="1"/>
        ${topFindings
          .map((f, idx) => {
            const fy = idx * findingRowH;
            const st = severityStyle(f.severity);
            const target = f.toolName ? `${f.serverName}/${f.toolName}` : f.serverName;
            const rawLine = `${target} — ${f.title}`;
            const clipped = rawLine.length > 94 ? `${rawLine.slice(0, 93)}…` : rawLine;
            const sep =
              idx < topFindings.length - 1
                ? `<line x1="0" y1="${findingRowH}" x2="${innerW}" y2="${findingRowH}" stroke="#222226" stroke-width="1"/>`
                : '';
            return `
          <g transform="translate(0, ${fy})">
            <rect x="0" y="0" width="3" height="${findingRowH}" fill="${st.fg}"/>
            <text x="14" y="21" fill="${st.fg}" font-size="10.5" font-weight="700" letter-spacing="0.5" font-family="${mono}">${escapeXml(
              f.severity.toUpperCase().padEnd(8, ' ')
            )}</text>
            <text x="90" y="21" fill="#E4E4E7" font-size="11.5" font-family="${mono}">${escapeXml(
              clipped
            )}</text>
            <text x="${innerW - 14}" y="21" text-anchor="end" fill="#71717A" font-size="10.5" font-family="${mono}">${escapeXml(
              f.ruleId
            )}</text>
            ${sep}
          </g>`;
          })
          .join('\n')}
      </g>
    </g>`
      : '';

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" role="img" aria-label="mcptape MCP Token Tax and Security Audit Instrument Card">
  <!-- Pure Studio Obsidian Canvas -->
  <rect x="0.5" y="0.5" width="${width - 1}" height="${height - 1}" rx="6" fill="#09090B" stroke="#222226" stroke-width="1"/>

  <!-- Subtle Architectural Corner Registration Ticks -->
  <g stroke="#3F3F46" stroke-width="1" fill="none">
    <path d="M 10 18 L 10 10 L 18 10"/>
    <path d="M ${width - 18} 10 L ${width - 10} 10 L ${width - 10} 18"/>
    <path d="M 10 ${height - 18} L 10 ${height - 10} L 18 ${height - 10}"/>
    <path d="M ${width - 18} ${height - 10} L ${width - 10} ${height - 10} L ${width - 10} ${height - 18}"/>
  </g>

  <!-- Instrument Header -->
  <g transform="translate(${padX}, ${headerY})">
    <!-- Bespoke Monochrome + Magnetic Amber Dual-Spool Reel-to-Reel Mark -->
    <g transform="translate(0, 3)">
      <circle cx="11" cy="15" r="9" fill="none" stroke="#FAFAFA" stroke-width="1.6"/>
      <circle cx="11" cy="15" r="2.2" fill="#FAFAFA"/>
      <circle cx="33" cy="15" r="9" fill="none" stroke="#FAFAFA" stroke-width="1.6"/>
      <circle cx="33" cy="15" r="2.2" fill="#FAFAFA"/>
      <line x1="11" y1="24" x2="33" y2="24" stroke="#F59E0B" stroke-width="2" stroke-linecap="round"/>
      <circle cx="22" cy="24" r="1.4" fill="#F59E0B"/>
    </g>

    <text x="56" y="17" fill="#FAFAFA" font-size="18" font-weight="700" letter-spacing="-0.4" font-family="${sans}">mcptape</text>
    <text x="138" y="17" fill="#71717A" font-size="11.5" font-weight="600" letter-spacing="0.8" font-family="${mono}">// MCP TOKEN TAX &amp; SECURITY INSTRUMENT</text>
    <text x="56" y="34" fill="#71717A" font-size="11" font-family="${mono}">STATIC CONTEXT BURN BEFORE PROMPT #1 · WINDOW ${(
      report.contextWindow / 1000
    ).toFixed(0)}K · MODE ${escapeXml(report.mode.toUpperCase())}</text>

    <!-- Machined Risk Grade Stamp -->
    <rect x="${innerW - 140}" y="0" width="140" height="38" rx="3" fill="#101012" stroke="#222226" stroke-width="1"/>
    <text x="${innerW - 126}" y="15" fill="#71717A" font-size="9.5" font-weight="700" letter-spacing="0.9" font-family="${mono}">RISK GRADE</text>
    <text x="${innerW - 126}" y="30" fill="#A1A1AA" font-size="10.5" font-family="${mono}">SCORE ${report.totals.riskScore}</text>
    <line x1="${innerW - 44}" y1="0" x2="${innerW - 44}" y2="38" stroke="#222226" stroke-width="1"/>
    <text x="${innerW - 22}" y="26.5" text-anchor="middle" fill="${gradeCol}" font-size="22" font-weight="800" font-family="${mono}">${
      report.totals.riskGrade
    }</text>
  </g>

  <!-- Shared-Hairline 4-Column Telemetry Strip -->
  <g transform="translate(${padX}, ${kpiY})">
    <rect x="0" y="0" width="${innerW}" height="${kpiH}" rx="3" fill="#101012" stroke="#222226" stroke-width="1"/>
    <line x1="256" y1="0" x2="256" y2="${kpiH}" stroke="#222226" stroke-width="1"/>
    <line x1="452" y1="0" x2="452" y2="${kpiH}" stroke="#222226" stroke-width="1"/>
    <line x1="648" y1="0" x2="648" y2="${kpiH}" stroke="#222226" stroke-width="1"/>

    <!-- Cell 1: Static Context Tax -->
    <text x="18" y="23" fill="#71717A" font-size="10" font-weight="700" letter-spacing="1.2" font-family="${mono}">01 · STATIC CONTEXT TAX</text>
    <text x="18" y="54" fill="#FAFAFA" font-size="25" font-weight="700" font-family="${mono}">${escapeXml(
      report.totals.staticTokens.toLocaleString('en-US')
    )} <tspan font-size="12" fill="#71717A" font-weight="500">tok</tspan></text>
    <rect x="18" y="68" width="218" height="5" rx="1" fill="#1C1C21"/>
    <rect x="18" y="68" width="${Math.max(8, Math.round(totalGaugeRatio * 218))}" height="5" rx="1" fill="#F59E0B"/>

    <!-- Cell 2: Window Share -->
    <text x="274" y="23" fill="#71717A" font-size="10" font-weight="700" letter-spacing="1.2" font-family="${mono}">02 · WINDOW BURN</text>
    <text x="274" y="56" fill="${totalGaugeColor}" font-size="26" font-weight="700" font-family="${mono}">${totalPct.toFixed(
      1
    )}%</text>
    <text x="274" y="75" fill="#71717A" font-size="10.5" font-family="${mono}">of ${(
      report.contextWindow / 1000
    ).toFixed(0)}k context window</text>

    <!-- Cell 3: MCP Surface -->
    <text x="470" y="23" fill="#71717A" font-size="10" font-weight="700" letter-spacing="1.2" font-family="${mono}">03 · MCP SURFACE</text>
    <text x="470" y="56" fill="#FAFAFA" font-size="25" font-weight="700" font-family="${mono}">${
      report.totals.toolCount
    } <tspan font-size="12" fill="#71717A" font-weight="500">tools</tspan></text>
    <text x="470" y="75" fill="#71717A" font-size="10.5" font-family="${mono}">across ${
      report.totals.serverCount
    } servers</text>

    <!-- Cell 4: Security Alerts -->
    <text x="666" y="23" fill="#71717A" font-size="10" font-weight="700" letter-spacing="1.2" font-family="${mono}">04 · RISK ALERTS</text>
    <text x="666" y="56" fill="${
      report.totals.findingsBySeverity.critical > 0
        ? '#EF4444'
        : report.totals.totalFindings > 0
          ? '#F59E0B'
          : '#22C55E'
    }" font-size="25" font-weight="700" font-family="${mono}">${report.totals.totalFindings}</text>
    <text x="666" y="75" fill="#A1A1AA" font-size="10.5" font-family="${mono}">${
      report.totals.findingsBySeverity.critical
    } crit · ${report.totals.findingsBySeverity.high} high · ${
      report.totals.findingsBySeverity.medium
    } med</text>
  </g>

  <!-- Leaderboard Section Label -->
  <g transform="translate(${padX}, ${tableHeaderY})">
    <text x="0" y="12" fill="#71717A" font-size="10.5" font-weight="700" letter-spacing="1.4" font-family="${mono}">MCP SERVER TOKEN TAX LEADERBOARD</text>
    <text x="690" y="12" text-anchor="end" fill="#52525B" font-size="10" letter-spacing="1" font-family="${mono}">STATIC TOKENS</text>
    <text x="842" y="12" text-anchor="end" fill="#52525B" font-size="10" letter-spacing="1" font-family="${mono}">POSTURE</text>
  </g>

  <!-- Shared-Hairline Server Table -->
  <g transform="translate(${padX}, ${tableBodyY})">
    <rect x="0" y="0" width="${innerW}" height="${tableBodyH}" rx="3" fill="#101012" stroke="#222226" stroke-width="1"/>
    ${serverRowsSvg}
    <rect x="0" y="0" width="${innerW}" height="${tableBodyH}" rx="3" fill="none" stroke="#222226" stroke-width="1"/>
  </g>

  <!-- Security & Bloat Findings -->
  ${findingsSvg}

  <!-- Machined Footer Bar -->
  <line x1="${padX}" y1="${footerY}" x2="${width - padX}" y2="${footerY}" stroke="#222226" stroke-width="1"/>
  <text x="${padX}" y="${footerY + 24}" fill="#71717A" font-size="11" font-family="${mono}">$ npx mcptape audit --svg token-tax-card.svg</text>
  <text x="${width - padX}" y="${footerY + 24}" text-anchor="end" fill="#71717A" font-size="11" font-family="${mono}">github.com/xixihhhh/mcptape · 0 NATIVE DEPS</text>
</svg>
`;
}
