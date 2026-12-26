import type { AuditReport, SecurityFinding, ServerAuditResult, Severity } from '../types.js';

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeJsonEmbed(value: unknown): string {
  return JSON.stringify(value)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

function severityRank(sev: Severity): number {
  switch (sev) {
    case 'critical':
      return 4;
    case 'high':
      return 3;
    case 'medium':
      return 2;
    case 'low':
      return 1;
  }
}

function gradeAccentClass(grade: 'A' | 'B' | 'C' | 'D' | 'F'): string {
  if (grade === 'A' || grade === 'B') return 'tone-green';
  if (grade === 'C' || grade === 'D') return 'tone-amber';
  return 'tone-red';
}

function worstServerSeverity(srv: ServerAuditResult): Severity | 'clean' | 'error' {
  if (srv.status === 'error' || srv.status === 'timeout') return 'error';
  if (srv.findings.some((f) => f.severity === 'critical')) return 'critical';
  if (srv.findings.some((f) => f.severity === 'high')) return 'high';
  if (srv.findings.some((f) => f.severity === 'medium')) return 'medium';
  if (srv.findings.length > 0) return 'low';
  return 'clean';
}

function renderServerSection(srv: ServerAuditResult, maxServerTokens: number, idx: number): string {
  const worst = worstServerSeverity(srv);
  const ratio = Math.max(2, Math.round((srv.staticTokens / Math.max(1, maxServerTokens)) * 100));
  const barTone =
    worst === 'critical' || worst === 'error'
      ? 'fill-red'
      : worst === 'clean'
        ? 'fill-green'
        : 'fill-amber';

  const statusTag =
    srv.status === 'error' || srv.status === 'timeout'
      ? `<span class="stamp stamp-red">${escapeHtml(srv.status.toUpperCase())}</span>`
      : worst === 'clean'
        ? '<span class="stamp stamp-green">CLEAN</span>'
        : worst === 'critical'
          ? `<span class="stamp stamp-red">${srv.findings.filter((f) => f.severity === 'critical').length} CRIT</span>`
          : worst === 'high'
            ? `<span class="stamp stamp-amber">${srv.findings.filter((f) => f.severity === 'high').length} HIGH</span>`
            : `<span class="stamp stamp-amber">${srv.findings.length} ${worst.toUpperCase()}</span>`;

  const toolsRows =
    srv.tools.length > 0
      ? srv.tools
          .map((t) => {
            const badge =
              t.findings.length === 0
                ? '<span class="stamp stamp-green">OK</span>'
                : t.findings.some((f) => f.severity === 'critical')
                  ? `<span class="stamp stamp-red">${t.findings.length} CRIT</span>`
                  : `<span class="stamp stamp-amber">${t.findings.length} RISK</span>`;
            const roHint =
              t.annotations?.readOnlyHint === true
                ? '<span class="tag-mini">readOnly</span>'
                : t.annotations?.destructiveHint === true
                  ? '<span class="tag-mini tag-mini-red">destructive</span>'
                  : '';
            return `<tr>
              <td class="mono fw600">${escapeHtml(t.name)} ${roHint}</td>
              <td class="mono num">${t.descriptionTokens.toLocaleString('en-US')}</td>
              <td class="mono num">${t.schemaTokens.toLocaleString('en-US')}</td>
              <td class="mono num fw700">${t.totalTokens.toLocaleString('en-US')}</td>
              <td class="mono num muted">${t.bytes.toLocaleString('en-US')} B</td>
              <td class="mono muted">${escapeHtml(t.sha256.slice(0, 12))}</td>
              <td>${badge}</td>
            </tr>`;
          })
          .join('')
      : `<tr><td colspan="7" class="muted mono">${escapeHtml(
          srv.error ? `Probe error: ${srv.error}` : 'No tools reported (offline or empty server).'
        )}</td></tr>`;

  const searchBlob = escapeHtml(
    `${srv.serverName} ${srv.source} ${srv.commandSummary} ${srv.tools.map((t) => t.name).join(' ')}`.toLowerCase()
  );

  return `
  <details class="srv-card" data-server="${escapeHtml(srv.serverName)}" data-tokens="${srv.staticTokens}" data-findings="${srv.findings.length}" data-severity="${worst}" data-search="${searchBlob}" ${idx === 0 ? 'open' : ''}>
    <summary class="srv-summary">
      <div class="srv-id">
        <span class="led led-${worst === 'clean' ? 'green' : worst === 'critical' || worst === 'error' ? 'red' : 'amber'}"></span>
        <div>
          <div class="srv-name mono">${escapeHtml(srv.serverName)}</div>
          <div class="srv-meta mono">${escapeHtml(srv.transport.toUpperCase())} · ${srv.toolCount} tools · ${srv.probeLatencyMs}ms · ${escapeHtml(srv.source)}</div>
        </div>
      </div>
      <div class="srv-meter">
        <div class="meter-track">
          <div class="meter-tick" style="left:25%"></div>
          <div class="meter-tick" style="left:50%"></div>
          <div class="meter-tick" style="left:75%"></div>
          <div class="meter-fill ${barTone}" style="width:${ratio}%"></div>
        </div>
      </div>
      <div class="srv-stats mono">
        <span class="srv-tok">${srv.staticTokens.toLocaleString('en-US')} <small>tok</small></span>
        <span class="srv-pct">${srv.windowPercent.toFixed(1)}%</span>
      </div>
      <div class="srv-badge">${statusTag}</div>
    </summary>
    <div class="srv-body">
      <div class="srv-cmd mono"><span>CMD</span><code>${escapeHtml(srv.commandSummary)}</code></div>
      <div class="tbl-wrap">
        <table class="tool-table">
          <thead>
            <tr>
              <th>TOOL NAME</th>
              <th class="num">DESC TOK</th>
              <th class="num">SCHEMA TOK</th>
              <th class="num">TOTAL TOK</th>
              <th class="num">BYTES</th>
              <th>SHA-256</th>
              <th>POSTURE</th>
            </tr>
          </thead>
          <tbody>${toolsRows}</tbody>
        </table>
      </div>
    </div>
  </details>`;
}

function renderFindingCard(f: SecurityFinding): string {
  const target = f.toolName ? `${f.serverName}/${f.toolName}` : f.serverName;
  const searchBlob = escapeHtml(
    `${f.severity} ${f.ruleId} ${f.category} ${target} ${f.title} ${f.message} ${f.evidence ?? ''} ${f.remediation}`.toLowerCase()
  );
  const stampCls =
    f.severity === 'critical'
      ? 'stamp-red'
      : f.severity === 'high' || f.severity === 'medium'
        ? 'stamp-amber'
        : 'stamp-muted';

  return `
  <article class="finding-card sev-${f.severity}" data-severity="${f.severity}" data-server="${escapeHtml(f.serverName)}" data-search="${searchBlob}">
    <div class="finding-head">
      <div class="finding-left">
        <span class="stamp ${stampCls}">${escapeHtml(f.severity.toUpperCase())}</span>
        <span class="mono fw700">${escapeHtml(target)}</span>
        <span class="mono muted">[${escapeHtml(f.ruleId)}]</span>
        <span class="tag-mini">${escapeHtml(f.category)}</span>
      </div>
      <span class="mono muted">${escapeHtml(f.id)}</span>
    </div>
    <h3 class="finding-title">${escapeHtml(f.title)}</h3>
    <p class="finding-msg">${escapeHtml(f.message)}</p>
    ${
      f.evidence
        ? `<div class="finding-kv"><span class="mono kv-k">EVIDENCE</span><code class="mono kv-v">${escapeHtml(f.evidence)}</code></div>`
        : ''
    }
    <div class="finding-kv">
      <span class="mono kv-k">REMEDIATION</span>
      <span class="kv-v">${escapeHtml(f.remediation)}</span>
    </div>
  </article>`;
}

/**
 * Renders a 100% self-contained, zero-CDN offline interactive HTML Token-Tax
 * and Security Posture Audit Report matching mcptape's Braun / Teenage Engineering
 * Obsidian (#09090B) + Magnetic Amber (#F59E0B) aesthetic.
 */
export function renderAuditHtmlReport(report: AuditReport): string {
  const sortedServers = [...report.servers].sort((a, b) => b.staticTokens - a.staticTokens);
  const maxServerTokens = Math.max(1, ...sortedServers.map((s) => s.staticTokens));
  const allFindings = sortedServers
    .flatMap((s) => s.findings)
    .sort((a, b) => severityRank(b.severity) - severityRank(a.severity));

  const windowGaugePct = Math.min(100, Math.max(3, Math.round((report.totals.windowPercent / 40) * 100)));
  const windowTone =
    report.totals.windowPercent >= 20
      ? 'tone-red'
      : report.totals.windowPercent >= 8
        ? 'tone-amber'
        : 'tone-green';
  const alertTone =
    report.totals.findingsBySeverity.critical > 0
      ? 'tone-red'
      : report.totals.totalFindings > 0
        ? 'tone-amber'
        : 'tone-green';
  const gradeTone = gradeAccentClass(report.totals.riskGrade);

  // Strip heavy rawTools before embedding JSON snapshot
  const embeddedSnapshot = {
    ...report,
    servers: report.servers.map(({ rawTools: _omit, ...rest }) => rest),
  };

  const serverSectionsHtml =
    sortedServers.length > 0
      ? sortedServers.map((s, i) => renderServerSection(s, maxServerTokens, i)).join('\n')
      : '<div class="empty-box mono">No MCP servers discovered in this audit run.</div>';

  const findingsHtml =
    allFindings.length > 0
      ? allFindings.map((f) => renderFindingCard(f)).join('\n')
      : '<div class="empty-box mono tone-green">✓ Zero tool-poisoning, supply-chain, or schema bloat findings detected.</div>';

  return `<!doctype html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>mcptape // Audit Report — ${report.totals.staticTokens.toLocaleString('en-US')} Static Tokens · Grade ${escapeHtml(report.totals.riskGrade)}</title>
  <style>
    :root {
      --bg: #09090B;
      --surface: #101012;
      --elevated: #161619;
      --hover: #1C1C21;
      --hairline: #222226;
      --hairline-hi: #34343B;
      --ink: #FAFAFA;
      --ink-2: #A1A1AA;
      --ink-3: #71717A;
      --amber: #F59E0B;
      --amber-bg: rgba(245, 158, 11, 0.12);
      --amber-bd: rgba(245, 158, 11, 0.34);
      --red: #EF4444;
      --red-bg: rgba(239, 68, 68, 0.12);
      --red-bd: rgba(239, 68, 68, 0.36);
      --green: #22C55E;
      --green-bg: rgba(34, 197, 94, 0.11);
      --green-bd: rgba(34, 197, 94, 0.34);
      --grid-line: rgba(255, 255, 255, 0.025);
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
      --sans: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    }
    [data-theme="light"] {
      --bg: #F7F6F2;
      --surface: #FFFFFF;
      --elevated: #F1EFE9;
      --hover: #EAE7DF;
      --hairline: #E4E2DA;
      --hairline-hi: #C8C4B8;
      --ink: #0C0C0E;
      --ink-2: #52525B;
      --ink-3: #71717A;
      --amber: #D97706;
      --amber-bg: rgba(217, 119, 6, 0.1);
      --amber-bd: rgba(217, 119, 6, 0.3);
      --red: #DC2626;
      --red-bg: rgba(220, 38, 38, 0.09);
      --red-bd: rgba(220, 38, 38, 0.3);
      --green: #16A34A;
      --green-bg: rgba(22, 163, 74, 0.1);
      --green-bd: rgba(22, 163, 74, 0.3);
      --grid-line: rgba(12, 12, 14, 0.03);
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: var(--sans);
      background-color: var(--bg);
      color: var(--ink);
      line-height: 1.5;
      font-size: 13.5px;
      -webkit-font-smoothing: antialiased;
      background-image:
        linear-gradient(to right, var(--grid-line) 1px, transparent 1px),
        linear-gradient(to bottom, var(--grid-line) 1px, transparent 1px);
      background-size: 48px 48px;
      padding: 28px 20px 56px;
    }
    .mono { font-family: var(--mono); font-variant-numeric: tabular-nums; }
    .fw600 { font-weight: 600; }
    .fw700 { font-weight: 700; }
    .muted { color: var(--ink-3); }
    .num { text-align: right; }
    .tone-amber { color: var(--amber); }
    .tone-red { color: var(--red); }
    .tone-green { color: var(--green); }

    .chassis {
      max-width: 1120px;
      margin: 0 auto;
      background: var(--bg);
      border: 1px solid var(--hairline-hi);
      border-radius: 6px;
      overflow: hidden;
      position: relative;
    }

    /* Instrument Header */
    .topbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 16px;
      padding: 20px 24px;
      background: var(--surface);
      border-bottom: 1px solid var(--hairline);
    }
    .brand-block {
      display: flex;
      align-items: center;
      gap: 14px;
    }
    .brand-title {
      font-size: 18px;
      font-weight: 800;
      letter-spacing: -0.03em;
      display: flex;
      align-items: center;
      gap: 10px;
    }
    .brand-sub {
      font-size: 11px;
      color: var(--ink-3);
      letter-spacing: 0.06em;
      text-transform: uppercase;
      margin-top: 2px;
    }
    .top-right {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }
    .grade-stamp {
      display: inline-flex;
      align-items: stretch;
      border: 1px solid var(--hairline-hi);
      border-radius: 3px;
      background: var(--bg);
      overflow: hidden;
    }
    .grade-meta {
      padding: 5px 11px;
      font-size: 10px;
      letter-spacing: 0.08em;
      color: var(--ink-3);
      display: flex;
      flex-direction: column;
      justify-content: center;
    }
    .grade-meta strong { color: var(--ink-2); font-size: 11px; }
    .grade-letter {
      width: 42px;
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 22px;
      font-weight: 800;
      border-left: 1px solid var(--hairline);
    }
    .btn {
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 600;
      padding: 7px 11px;
      border-radius: 3px;
      border: 1px solid var(--hairline-hi);
      background: var(--elevated);
      color: var(--ink);
      cursor: pointer;
    }
    .btn:hover { background: var(--hover); border-color: var(--amber); }

    /* Shared-Hairline 4-KPI Strip */
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 1px;
      background: var(--hairline);
      border-bottom: 1px solid var(--hairline);
    }
    @media (max-width: 820px) {
      .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    }
    .kpi {
      background: var(--surface);
      padding: 16px 20px;
    }
    .kpi-k {
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.1em;
      text-transform: uppercase;
      color: var(--ink-3);
      margin-bottom: 6px;
    }
    .kpi-v {
      font-size: 25px;
      font-weight: 800;
      letter-spacing: -0.025em;
      line-height: 1.15;
    }
    .kpi-v small { font-size: 12px; font-weight: 500; color: var(--ink-3); }
    .kpi-sub {
      font-size: 11px;
      color: var(--ink-3);
      margin-top: 6px;
    }
    .kpi-gauge {
      height: 5px;
      background: var(--elevated);
      border-radius: 1px;
      overflow: hidden;
      margin-top: 9px;
    }
    .kpi-gauge > div { height: 100%; background: var(--amber); }

    /* Interactive Toolbar */
    .toolbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 10px;
      padding: 12px 24px;
      background: var(--elevated);
      border-bottom: 1px solid var(--hairline);
    }
    .toolbar-left, .toolbar-right {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }
    .search-input {
      font-family: var(--mono);
      font-size: 12px;
      padding: 6px 11px;
      border-radius: 3px;
      border: 1px solid var(--hairline-hi);
      background: var(--bg);
      color: var(--ink);
      min-width: 240px;
      outline: none;
    }
    .search-input:focus { border-color: var(--amber); }
    .pill {
      font-family: var(--mono);
      font-size: 10.5px;
      font-weight: 700;
      letter-spacing: 0.06em;
      padding: 5px 9px;
      border-radius: 2px;
      border: 1px solid var(--hairline-hi);
      background: var(--surface);
      color: var(--ink-2);
      cursor: pointer;
    }
    .pill:hover { color: var(--ink); border-color: var(--ink-3); }
    .pill.active {
      background: var(--amber-bg);
      color: var(--amber);
      border-color: var(--amber-bd);
    }
    .select-ctl {
      font-family: var(--mono);
      font-size: 11px;
      padding: 5px 9px;
      border-radius: 3px;
      border: 1px solid var(--hairline-hi);
      background: var(--surface);
      color: var(--ink);
    }

    /* Main Content Sections */
    .section {
      padding: 22px 24px;
      border-bottom: 1px solid var(--hairline);
    }
    .section:last-of-type { border-bottom: none; }
    .sec-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 14px;
      gap: 12px;
      flex-wrap: wrap;
    }
    .sec-label {
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.12em;
      text-transform: uppercase;
      color: var(--ink-3);
    }

    /* Server Accordion Cards */
    .srv-list { display: flex; flex-direction: column; gap: 10px; }
    .srv-card {
      border: 1px solid var(--hairline);
      border-radius: 4px;
      background: var(--surface);
      overflow: hidden;
    }
    .srv-card[open] { border-color: var(--hairline-hi); }
    .srv-summary {
      list-style: none;
      cursor: pointer;
      display: grid;
      grid-template-columns: minmax(210px, 1.3fr) minmax(160px, 1.4fr) 150px 96px;
      align-items: center;
      gap: 14px;
      padding: 13px 16px;
      background: var(--surface);
    }
    .srv-summary::-webkit-details-marker { display: none; }
    .srv-summary:hover { background: var(--elevated); }
    @media (max-width: 780px) {
      .srv-summary { grid-template-columns: 1fr auto; }
      .srv-meter { display: none; }
    }
    .srv-id { display: flex; align-items: center; gap: 11px; min-width: 0; }
    .led { width: 8px; height: 8px; border-radius: 1px; flex-shrink: 0; }
    .led-green { background: var(--green); }
    .led-amber { background: var(--amber); }
    .led-red { background: var(--red); }
    .srv-name { font-weight: 700; font-size: 13.5px; color: var(--ink); }
    .srv-meta { font-size: 10.5px; color: var(--ink-3); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .meter-track {
      position: relative;
      height: 10px;
      border-radius: 1.5px;
      background: var(--elevated);
      border: 1px solid var(--hairline);
      overflow: hidden;
    }
    .meter-tick {
      position: absolute;
      top: 0;
      bottom: 0;
      width: 1px;
      background: var(--hairline-hi);
      z-index: 1;
    }
    .meter-fill { position: relative; z-index: 2; height: 100%; }
    .fill-amber { background: var(--amber); }
    .fill-red { background: var(--red); }
    .fill-green { background: var(--green); }
    .srv-stats { display: flex; align-items: baseline; justify-content: flex-end; gap: 10px; }
    .srv-tok { font-weight: 700; font-size: 13px; }
    .srv-tok small { color: var(--ink-3); font-weight: 400; }
    .srv-pct { font-size: 11px; color: var(--ink-2); }
    .srv-badge { display: flex; justify-content: flex-end; }

    .srv-body {
      border-top: 1px solid var(--hairline);
      background: var(--bg);
      padding: 12px 16px 16px;
    }
    .srv-cmd {
      display: flex;
      align-items: center;
      gap: 10px;
      font-size: 11px;
      padding: 7px 10px;
      background: var(--surface);
      border: 1px solid var(--hairline);
      border-radius: 3px;
      margin-bottom: 12px;
      overflow-x: auto;
    }
    .srv-cmd span {
      color: var(--amber);
      font-weight: 700;
      letter-spacing: 0.08em;
      flex-shrink: 0;
    }
    .srv-cmd code { color: var(--ink-2); }
    .tbl-wrap { overflow-x: auto; border: 1px solid var(--hairline); border-radius: 3px; }
    table.tool-table {
      width: 100%;
      border-collapse: collapse;
      font-size: 12px;
      background: var(--surface);
    }
    table.tool-table th {
      background: var(--elevated);
      border-bottom: 1px solid var(--hairline);
      padding: 8px 11px;
      font-family: var(--mono);
      font-size: 10px;
      letter-spacing: 0.08em;
      color: var(--ink-3);
      text-align: left;
    }
    table.tool-table td {
      padding: 8px 11px;
      border-bottom: 1px solid var(--hairline);
      vertical-align: middle;
    }
    table.tool-table tr:last-child td { border-bottom: none; }

    /* Stamps & Mini Tags */
    .stamp {
      display: inline-flex;
      align-items: center;
      padding: 2px 7px;
      border-radius: 2px;
      font-family: var(--mono);
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.06em;
      border: 1px solid transparent;
    }
    .stamp-red { background: var(--red-bg); color: var(--red); border-color: var(--red-bd); }
    .stamp-amber { background: var(--amber-bg); color: var(--amber); border-color: var(--amber-bd); }
    .stamp-green { background: var(--green-bg); color: var(--green); border-color: var(--green-bd); }
    .stamp-muted { background: var(--elevated); color: var(--ink-2); border-color: var(--hairline-hi); }
    .tag-mini {
      display: inline-block;
      margin-left: 6px;
      padding: 1px 5px;
      border-radius: 2px;
      font-family: var(--mono);
      font-size: 9.5px;
      border: 1px solid var(--hairline-hi);
      color: var(--ink-2);
      background: var(--elevated);
    }
    .tag-mini-red { color: var(--red); border-color: var(--red-bd); background: var(--red-bg); }

    /* Findings Cards */
    .findings-list { display: flex; flex-direction: column; gap: 10px; }
    .finding-card {
      border: 1px solid var(--hairline);
      border-left: 3px solid var(--amber);
      border-radius: 3px;
      background: var(--surface);
      padding: 13px 15px;
    }
    .finding-card.sev-critical { border-left-color: var(--red); }
    .finding-card.sev-high { border-left-color: var(--amber); }
    .finding-card.sev-low { border-left-color: var(--ink-3); }
    .finding-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      flex-wrap: wrap;
      margin-bottom: 7px;
      font-size: 12px;
    }
    .finding-left { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    .finding-title { font-size: 14px; font-weight: 700; margin-bottom: 4px; color: var(--ink); }
    .finding-msg { font-size: 13px; color: var(--ink-2); margin-bottom: 9px; }
    .finding-kv {
      display: flex;
      gap: 10px;
      align-items: baseline;
      font-size: 12px;
      padding: 6px 9px;
      background: var(--bg);
      border: 1px solid var(--hairline);
      border-radius: 2px;
      margin-top: 6px;
      overflow-x: auto;
    }
    .kv-k { font-size: 10px; font-weight: 700; letter-spacing: 0.08em; color: var(--ink-3); flex-shrink: 0; }
    .kv-v { color: var(--ink-2); word-break: break-word; }

    .empty-box {
      padding: 26px 18px;
      text-align: center;
      border: 1px dashed var(--hairline-hi);
      border-radius: 3px;
      background: var(--surface);
      color: var(--ink-3);
      font-size: 12px;
    }
    .hidden { display: none !important; }

    .footer {
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 10px;
      padding: 14px 24px;
      background: var(--surface);
      border-top: 1px solid var(--hairline);
      font-size: 11px;
      color: var(--ink-3);
    }
    @media print {
      body { background: #fff; padding: 0; }
      .toolbar, .btn { display: none !important; }
      .chassis { border: none; }
    }
  </style>
</head>
<body>
  <div class="chassis">
    <header class="topbar">
      <div class="brand-block">
        <svg width="42" height="28" viewBox="0 0 44 28" aria-hidden="true">
          <circle cx="11" cy="13" r="8.5" fill="none" stroke="currentColor" stroke-width="1.6"/>
          <circle cx="11" cy="13" r="2.2" fill="currentColor"/>
          <circle cx="33" cy="13" r="8.5" fill="none" stroke="currentColor" stroke-width="1.6"/>
          <circle cx="33" cy="13" r="2.2" fill="currentColor"/>
          <line x1="11" y1="21.5" x2="33" y2="21.5" stroke="#F59E0B" stroke-width="2.2" stroke-linecap="round"/>
          <circle cx="22" cy="21.5" r="1.4" fill="#F59E0B"/>
        </svg>
        <div>
          <div class="brand-title">
            <span>mcptape</span>
            <span class="mono muted" style="font-size:11px;font-weight:600">// AUDIT INSTRUMENT v${escapeHtml(report.version)}</span>
          </div>
          <div class="brand-sub mono">
            MODE ${escapeHtml(report.mode.toUpperCase())} · WINDOW ${(report.contextWindow / 1000).toFixed(0)}K · GENERATED ${escapeHtml(report.generatedAt)}
          </div>
        </div>
      </div>
      <div class="top-right">
        <div class="grade-stamp">
          <div class="grade-meta mono">
            <span>RISK GRADE</span>
            <strong>SCORE ${report.totals.riskScore}/100</strong>
          </div>
          <div class="grade-letter mono ${gradeTone}">${escapeHtml(report.totals.riskGrade)}</div>
        </div>
        <button class="btn" id="btnToggleAll" type="button">EXPAND ALL</button>
        <button class="btn" id="btnDownloadJson" type="button">↓ JSON</button>
        <button class="btn" id="btnTheme" type="button">◐ THEME</button>
      </div>
    </header>

    <section class="kpi-grid">
      <div class="kpi">
        <div class="kpi-k mono">01 · STATIC CONTEXT TAX</div>
        <div class="kpi-v mono">${report.totals.staticTokens.toLocaleString('en-US')} <small>tok</small></div>
        <div class="kpi-gauge"><div style="width:${windowGaugePct}%"></div></div>
      </div>
      <div class="kpi">
        <div class="kpi-k mono">02 · WINDOW BURN</div>
        <div class="kpi-v mono ${windowTone}">${report.totals.windowPercent.toFixed(1)}%</div>
        <div class="kpi-sub mono">of ${(report.contextWindow / 1000).toFixed(0)}k context window before Prompt #1</div>
      </div>
      <div class="kpi">
        <div class="kpi-k mono">03 · MCP SURFACE</div>
        <div class="kpi-v mono">${report.totals.toolCount} <small>tools</small></div>
        <div class="kpi-sub mono">across ${report.totals.serverCount} servers (${report.totals.okServers} ok · ${report.totals.errorServers} err)</div>
      </div>
      <div class="kpi">
        <div class="kpi-k mono">04 · SECURITY POSTURE</div>
        <div class="kpi-v mono ${alertTone}">${report.totals.totalFindings} <small>alerts</small></div>
        <div class="kpi-sub mono">${report.totals.findingsBySeverity.critical} crit · ${report.totals.findingsBySeverity.high} high · ${report.totals.findingsBySeverity.medium} med · ${report.totals.findingsBySeverity.low} low</div>
      </div>
    </section>

    <section class="toolbar">
      <div class="toolbar-left">
        <input class="search-input" id="searchInput" type="search" placeholder="Filter servers, tools, rule IDs, evidence..." aria-label="Filter report" />
        <button class="pill active" data-sev="all" type="button">ALL (${allFindings.length})</button>
        <button class="pill" data-sev="critical" type="button">CRIT (${report.totals.findingsBySeverity.critical})</button>
        <button class="pill" data-sev="high" type="button">HIGH (${report.totals.findingsBySeverity.high})</button>
        <button class="pill" data-sev="medium" type="button">MED (${report.totals.findingsBySeverity.medium})</button>
        <button class="pill" data-sev="low" type="button">LOW (${report.totals.findingsBySeverity.low})</button>
      </div>
      <div class="toolbar-right">
        <label class="mono muted" for="sortSelect" style="font-size:10.5px">SORT SERVERS</label>
        <select class="select-ctl" id="sortSelect">
          <option value="tokens">Tokens (High → Low)</option>
          <option value="findings">Findings (High → Low)</option>
          <option value="name">Name (A → Z)</option>
        </select>
      </div>
    </section>

    <section class="section">
      <div class="sec-head">
        <div class="sec-label mono">MCP SERVER TOKEN TAX LEADERBOARD</div>
        <div class="mono muted" id="srvVisibleCount" style="font-size:11px">${sortedServers.length} / ${sortedServers.length} SERVERS</div>
      </div>
      <div class="srv-list" id="srvList">
        ${serverSectionsHtml}
      </div>
    </section>

    <section class="section">
      <div class="sec-head">
        <div class="sec-label mono">SECURITY &amp; SCHEMA BLOAT TELEMETRY</div>
        <div class="mono muted" id="findingVisibleCount" style="font-size:11px">${allFindings.length} / ${allFindings.length} FINDINGS</div>
      </div>
      <div class="findings-list" id="findingsList">
        ${findingsHtml}
      </div>
    </section>

    <footer class="footer mono">
      <span>$ mcptape audit --html report.html · ZERO-CDN OFFLINE REPORT</span>
      <span>mcptape v${escapeHtml(report.version)} · 0 NATIVE DEPS · 0 RUNTIME DEPS</span>
    </footer>
  </div>

  <script id="mcptape-report-data" type="application/json">${safeJsonEmbed(embeddedSnapshot)}</script>
  <script>
    (function () {
      var activeSev = 'all';
      var searchInput = document.getElementById('searchInput');
      var sortSelect = document.getElementById('sortSelect');
      var srvList = document.getElementById('srvList');
      var findingsList = document.getElementById('findingsList');
      var srvVisibleCount = document.getElementById('srvVisibleCount');
      var findingVisibleCount = document.getElementById('findingVisibleCount');
      var btnTheme = document.getElementById('btnTheme');
      var btnToggleAll = document.getElementById('btnToggleAll');
      var btnDownloadJson = document.getElementById('btnDownloadJson');
      var pills = Array.prototype.slice.call(document.querySelectorAll('.pill[data-sev]'));

      function applyFilters() {
        var q = (searchInput.value || '').trim().toLowerCase();

        var srvCards = Array.prototype.slice.call(srvList.querySelectorAll('.srv-card'));
        var visibleSrvs = 0;
        srvCards.forEach(function (card) {
          var hay = card.getAttribute('data-search') || '';
          var sev = card.getAttribute('data-severity') || '';
          var matchQ = !q || hay.indexOf(q) !== -1;
          var matchSev = activeSev === 'all' || sev === activeSev;
          var show = matchQ && matchSev;
          card.classList.toggle('hidden', !show);
          if (show) visibleSrvs += 1;
        });
        srvVisibleCount.textContent = visibleSrvs + ' / ' + srvCards.length + ' SERVERS';

        var fCards = Array.prototype.slice.call(findingsList.querySelectorAll('.finding-card'));
        var visibleFindings = 0;
        fCards.forEach(function (card) {
          var hay = card.getAttribute('data-search') || '';
          var sev = card.getAttribute('data-severity') || '';
          var matchQ = !q || hay.indexOf(q) !== -1;
          var matchSev = activeSev === 'all' || sev === activeSev;
          var show = matchQ && matchSev;
          card.classList.toggle('hidden', !show);
          if (show) visibleFindings += 1;
        });
        findingVisibleCount.textContent = visibleFindings + ' / ' + fCards.length + ' FINDINGS';
      }

      function sortServers() {
        var mode = sortSelect.value;
        var cards = Array.prototype.slice.call(srvList.querySelectorAll('.srv-card'));
        cards.sort(function (a, b) {
          if (mode === 'findings') {
            return Number(b.getAttribute('data-findings')) - Number(a.getAttribute('data-findings'));
          }
          if (mode === 'name') {
            return (a.getAttribute('data-server') || '').localeCompare(b.getAttribute('data-server') || '');
          }
          return Number(b.getAttribute('data-tokens')) - Number(a.getAttribute('data-tokens'));
        });
        cards.forEach(function (c) { srvList.appendChild(c); });
      }

      pills.forEach(function (pill) {
        pill.addEventListener('click', function () {
          activeSev = pill.getAttribute('data-sev') || 'all';
          pills.forEach(function (p) { p.classList.toggle('active', p === pill); });
          applyFilters();
        });
      });

      searchInput.addEventListener('input', applyFilters);
      sortSelect.addEventListener('change', sortServers);

      btnTheme.addEventListener('click', function () {
        var root = document.documentElement;
        var next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
        root.setAttribute('data-theme', next);
      });

      var allOpen = false;
      btnToggleAll.addEventListener('click', function () {
        allOpen = !allOpen;
        var cards = srvList.querySelectorAll('.srv-card');
        cards.forEach(function (c) { c.open = allOpen; });
        btnToggleAll.textContent = allOpen ? 'COLLAPSE ALL' : 'EXPAND ALL';
      });

      btnDownloadJson.addEventListener('click', function () {
        var raw = document.getElementById('mcptape-report-data').textContent || '{}';
        var blob = new Blob([raw], { type: 'application/json' });
        var url = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = url;
        a.download = 'mcptape-audit-report.json';
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
      });
    })();
  </script>
</body>
</html>
`;
}
