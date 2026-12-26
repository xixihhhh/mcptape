/**
 * Zero-external-dependency embedded DevTools Inspector UI for `mcptape ui`.
 * Works 100% offline with dark/light theme support, JSON-RPC Waterfall,
 * Token Flamegraph, Rug-Pull Security Scanner, Schema Diff Viewer,
 * and 1-Click Export Redacted Cassette.
 */
export function renderDevToolsHtml(): string {
  return `<!doctype html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>mcptape DevTools — MCP Proxy, Token Flamegraph &amp; Rug-Pull Inspector</title>
  <style>
    :root {
      --bg: #080c14;
      --bg-panel: #0e1420;
      --bg-elevated: #141c2c;
      --bg-hover: #1a2438;
      --border: #1f2b42;
      --border-strong: #2d3e5e;
      --text: #eef2fa;
      --text-muted: #8b9bb8;
      --text-dim: #5d6d8a;
      --cyan: #22d3ee;
      --indigo: #818cf8;
      --green: #34d399;
      --amber: #f59e0b;
      --rose: #fb7185;
      --red-bg: rgba(244, 63, 94, 0.14);
      --amber-bg: rgba(245, 158, 11, 0.14);
      --green-bg: rgba(52, 211, 153, 0.13);
      --cyan-bg: rgba(34, 211, 238, 0.13);
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
      --sans: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    }
    [data-theme="light"] {
      --bg: #f5f7fb;
      --bg-panel: #ffffff;
      --bg-elevated: #f0f4fa;
      --bg-hover: #e7eef8;
      --border: #d8e1ef;
      --border-strong: #bcc9de;
      --text: #0f172a;
      --text-muted: #475569;
      --text-dim: #64748b;
      --cyan: #0284c7;
      --indigo: #4f46e5;
      --green: #059669;
      --amber: #d97706;
      --rose: #e11d48;
      --red-bg: rgba(225, 29, 72, 0.1);
      --amber-bg: rgba(217, 119, 6, 0.1);
      --green-bg: rgba(5, 150, 105, 0.1);
      --cyan-bg: rgba(2, 132, 199, 0.1);
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: var(--sans);
      background: var(--bg);
      color: var(--text);
      height: 100vh;
      display: flex;
      flex-direction: column;
      overflow: hidden;
      font-size: 13px;
      -webkit-font-smoothing: antialiased;
    }
    .topbar {
      height: 52px;
      border-bottom: 1px solid var(--border);
      background: var(--bg-panel);
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0 18px;
      flex-shrink: 0;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      font-weight: 700;
      font-size: 15px;
      letter-spacing: -0.02em;
    }
    .brand-tag {
      font-family: var(--mono);
      font-size: 11px;
      padding: 2px 7px;
      border-radius: 999px;
      background: var(--cyan-bg);
      color: var(--cyan);
      border: 1px solid rgba(34, 211, 238, 0.25);
      font-weight: 600;
    }
    .topbar-actions {
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .btn {
      font-family: var(--sans);
      font-size: 12px;
      font-weight: 600;
      padding: 6px 12px;
      border-radius: 7px;
      border: 1px solid var(--border-strong);
      background: var(--bg-elevated);
      color: var(--text);
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      transition: background 0.12s, border-color 0.12s;
    }
    .btn:hover { background: var(--bg-hover); }
    .btn-primary {
      background: linear-gradient(135deg, #0ea5e9, #6366f1);
      border-color: transparent;
      color: #ffffff;
    }
    .btn-primary:hover { filter: brightness(1.08); }
    .workspace {
      display: grid;
      grid-template-columns: 270px 1fr;
      flex: 1;
      min-height: 0;
    }
    .sidebar {
      border-right: 1px solid var(--border);
      background: var(--bg-panel);
      display: flex;
      flex-direction: column;
      min-height: 0;
    }
    .sidebar-head {
      padding: 12px 14px;
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      color: var(--text-muted);
    }
    .tape-list {
      flex: 1;
      overflow-y: auto;
      padding: 8px;
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .tape-item {
      padding: 10px 11px;
      border-radius: 9px;
      border: 1px solid transparent;
      cursor: pointer;
      background: transparent;
      text-align: left;
      color: var(--text);
      transition: background 0.12s, border-color 0.12s;
    }
    .tape-item:hover { background: var(--bg-elevated); }
    .tape-item.active {
      background: var(--bg-elevated);
      border-color: var(--cyan);
    }
    .tape-item-top {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 6px;
      margin-bottom: 5px;
    }
    .tape-name {
      font-family: var(--mono);
      font-weight: 700;
      font-size: 12.5px;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .tape-meta {
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-family: var(--mono);
      font-size: 11px;
      color: var(--text-muted);
    }
    .pill {
      display: inline-flex;
      align-items: center;
      padding: 1px 6px;
      border-radius: 999px;
      font-family: var(--mono);
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.03em;
    }
    .pill-ok { background: var(--green-bg); color: var(--green); }
    .pill-err { background: var(--red-bg); color: var(--rose); }
    .pill-warn { background: var(--amber-bg); color: var(--amber); }
    .pill-info { background: var(--cyan-bg); color: var(--cyan); }
    .main {
      display: flex;
      flex-direction: column;
      min-width: 0;
      min-height: 0;
      overflow: hidden;
    }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(5, minmax(0, 1fr));
      gap: 10px;
      padding: 14px 18px 10px;
      flex-shrink: 0;
    }
    .kpi {
      background: var(--bg-panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 11px 13px;
    }
    .kpi-label {
      font-size: 10.5px;
      font-weight: 700;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      color: var(--text-muted);
      margin-bottom: 5px;
    }
    .kpi-value {
      font-family: var(--mono);
      font-size: 20px;
      font-weight: 800;
      font-variant-numeric: tabular-nums;
      letter-spacing: -0.02em;
    }
    .kpi-sub {
      font-family: var(--mono);
      font-size: 11px;
      color: var(--text-dim);
      margin-top: 3px;
    }
    .tabs {
      display: flex;
      align-items: center;
      gap: 4px;
      padding: 0 18px;
      border-bottom: 1px solid var(--border);
      flex-shrink: 0;
    }
    .tab {
      padding: 9px 13px;
      font-size: 12.5px;
      font-weight: 600;
      color: var(--text-muted);
      border: none;
      border-bottom: 2px solid transparent;
      background: transparent;
      cursor: pointer;
    }
    .tab:hover { color: var(--text); }
    .tab.active {
      color: var(--cyan);
      border-bottom-color: var(--cyan);
    }
    .panel-area {
      flex: 1;
      min-height: 0;
      overflow: hidden;
      display: flex;
      flex-direction: column;
    }
    .split-view {
      display: grid;
      grid-template-columns: 1.35fr 1fr;
      flex: 1;
      min-height: 0;
    }
    .table-wrap {
      overflow-y: auto;
      border-right: 1px solid var(--border);
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-family: var(--mono);
      font-size: 12px;
    }
    th {
      position: sticky;
      top: 0;
      background: var(--bg-panel);
      border-bottom: 1px solid var(--border);
      text-align: left;
      padding: 8px 10px;
      font-size: 10.5px;
      color: var(--text-muted);
      letter-spacing: 0.05em;
      z-index: 2;
    }
    td {
      padding: 8px 10px;
      border-bottom: 1px solid var(--border);
      vertical-align: middle;
      font-variant-numeric: tabular-nums;
    }
    tr.wf-row { cursor: pointer; }
    tr.wf-row:hover { background: var(--bg-elevated); }
    tr.wf-row.selected { background: var(--bg-hover); }
    .wf-bar-track {
      width: 110px;
      height: 8px;
      border-radius: 4px;
      background: var(--bg-elevated);
      overflow: hidden;
    }
    .wf-bar-fill {
      height: 100%;
      border-radius: 4px;
      background: linear-gradient(90deg, var(--cyan), var(--indigo));
    }
    .wf-bar-fill.danger { background: var(--rose); }
    .wf-bar-fill.warn { background: var(--amber); }
    .inspector {
      display: flex;
      flex-direction: column;
      min-height: 0;
      background: var(--bg-panel);
    }
    .inspector-head {
      padding: 10px 14px;
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-family: var(--mono);
      font-size: 12px;
      font-weight: 700;
    }
    .inspector-body {
      flex: 1;
      overflow: auto;
      padding: 12px 14px;
    }
    pre.code {
      font-family: var(--mono);
      font-size: 11.5px;
      line-height: 1.5;
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px;
      overflow-x: auto;
      white-space: pre-wrap;
      word-break: break-word;
      color: var(--text);
    }
    .scroll-pad {
      padding: 16px 18px;
      overflow-y: auto;
      flex: 1;
    }
    .flame-stack {
      display: flex;
      height: 36px;
      border-radius: 9px;
      overflow: hidden;
      border: 1px solid var(--border-strong);
      margin-bottom: 16px;
      background: var(--bg-elevated);
    }
    .flame-seg {
      display: flex;
      align-items: center;
      justify-content: center;
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 700;
      color: #06101d;
      white-space: nowrap;
      overflow: hidden;
      padding: 0 8px;
    }
    .flame-row {
      display: grid;
      grid-template-columns: 220px 100px 1fr 110px;
      align-items: center;
      gap: 12px;
      padding: 8px 12px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--bg-panel);
      margin-bottom: 7px;
      font-family: var(--mono);
      font-size: 12px;
    }
    .bar-bg {
      height: 12px;
      border-radius: 6px;
      background: var(--bg-elevated);
      overflow: hidden;
    }
    .finding-card {
      border: 1px solid var(--border);
      border-left: 3px solid var(--rose);
      border-radius: 9px;
      background: var(--bg-panel);
      padding: 12px 14px;
      margin-bottom: 10px;
    }
    .finding-card.medium { border-left-color: var(--amber); }
    .finding-card.low { border-left-color: var(--cyan); }
    .diff-controls {
      display: flex;
      align-items: center;
      gap: 10px;
      margin-bottom: 14px;
    }
    select {
      font-family: var(--mono);
      font-size: 12px;
      padding: 6px 10px;
      border-radius: 7px;
      border: 1px solid var(--border-strong);
      background: var(--bg-panel);
      color: var(--text);
    }
    .empty {
      padding: 40px 20px;
      text-align: center;
      color: var(--text-muted);
      font-family: var(--mono);
    }
  </style>
</head>
<body>
  <header class="topbar">
    <div class="brand">
      <svg width="24" height="24" viewBox="0 0 32 32" aria-hidden="true">
        <rect x="1" y="1" width="30" height="30" rx="8" fill="#131c2e" stroke="#2d4263" stroke-width="1.5"/>
        <circle cx="11.5" cy="16" r="4.2" fill="none" stroke="#22d3ee" stroke-width="2"/>
        <circle cx="20.5" cy="16" r="4.2" fill="none" stroke="#818cf8" stroke-width="2"/>
        <line x1="11.5" y1="20.2" x2="20.5" y2="20.2" stroke="#34d399" stroke-width="1.8"/>
      </svg>
      <span>mcptape</span>
      <span class="brand-tag">DevTools v0.1</span>
    </div>
    <div class="topbar-actions">
      <button class="btn" id="btnRefresh" type="button">↻ Refresh</button>
      <button class="btn" id="btnTheme" type="button">◐ Theme</button>
      <button class="btn btn-primary" id="btnExport" type="button">⬇ Export Redacted Cassette</button>
    </div>
  </header>

  <div class="workspace">
    <aside class="sidebar">
      <div class="sidebar-head">
        <span>Recorded Tapes</span>
        <span id="tapeCount">0</span>
      </div>
      <div class="tape-list" id="tapeList"></div>
    </aside>

    <main class="main">
      <section class="kpi-grid">
        <div class="kpi">
          <div class="kpi-label">Static Schema Tax</div>
          <div class="kpi-value" id="kpiStatic">0</div>
          <div class="kpi-sub" id="kpiStaticPct">0.0% of 200k window</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">Runtime Tool Tokens</div>
          <div class="kpi-value" id="kpiRuntime">0</div>
          <div class="kpi-sub" id="kpiTotal">0 total tokens</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">JSON-RPC Calls</div>
          <div class="kpi-value" id="kpiCalls">0</div>
          <div class="kpi-sub" id="kpiErrors">0 errors</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">Security / Blocks</div>
          <div class="kpi-value" id="kpiAlerts">0</div>
          <div class="kpi-sub" id="kpiBlocked">0 policy blocks</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">P95 Latency</div>
          <div class="kpi-value" id="kpiLatency">0 ms</div>
          <div class="kpi-sub" id="kpiTransport">stdio</div>
        </div>
      </section>

      <nav class="tabs">
        <button class="tab active" data-tab="waterfall" type="button">JSON-RPC Waterfall</button>
        <button class="tab" data-tab="flamegraph" type="button">Token Flamegraph</button>
        <button class="tab" data-tab="security" type="button">Security &amp; Rug-Pull</button>
        <button class="tab" data-tab="diff" type="button">Schema Diff</button>
      </nav>

      <section class="panel-area" id="panelArea"></section>
    </main>
  </div>

  <script>
    const state = {
      tapes: [],
      activeTapeId: null,
      activeDetail: null,
      activeTab: 'waterfall',
      selectedSeq: null,
      compareTapeId: null,
    };

    function esc(str) {
      return String(str ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
    }

    function fmtNum(n) {
      return Math.round(Number(n || 0)).toLocaleString('en-US');
    }

    async function fetchTapes() {
      const res = await fetch('/api/tapes');
      const data = await res.json();
      state.tapes = data.tapes || [];
      document.getElementById('tapeCount').textContent = String(state.tapes.length);
      renderSidebar();
      if (!state.activeTapeId && state.tapes.length > 0) {
        await selectTape(state.tapes[0].id);
      } else if (state.activeTapeId) {
        await selectTape(state.activeTapeId);
      } else {
        renderPanel();
      }
    }

    async function selectTape(id) {
      state.activeTapeId = id;
      state.selectedSeq = null;
      renderSidebar();
      const res = await fetch('/api/tapes/' + encodeURIComponent(id));
      state.activeDetail = await res.json();
      if (!state.compareTapeId && state.tapes.length > 1) {
        const other = state.tapes.find((t) => t.id !== id);
        state.compareTapeId = other ? other.id : id;
      }
      renderKpis();
      renderPanel();
    }

    function renderSidebar() {
      const el = document.getElementById('tapeList');
      if (state.tapes.length === 0) {
        el.innerHTML = '<div class="empty">No tapes found.<br/>Run mcptape wrap -- ...</div>';
        return;
      }
      el.innerHTML = state.tapes.map((t) => {
        const active = t.id === state.activeTapeId ? 'active' : '';
        const badge = t.findingCount > 0 || t.blockedCount > 0
          ? '<span class="pill pill-err">' + (t.findingCount + t.blockedCount) + ' ALERT</span>'
          : '<span class="pill pill-ok">CLEAN</span>';
        return '<button class="tape-item ' + active + '" data-id="' + esc(t.id) + '">' +
          '<div class="tape-item-top">' +
            '<span class="tape-name">' + esc(t.serverName) + '</span>' +
            badge +
          '</div>' +
          '<div class="tape-meta">' +
            '<span>' + esc(t.transport.toUpperCase()) + ' · ' + t.toolCallCount + ' calls</span>' +
            '<span>' + fmtNum(t.totalTokens) + ' tok</span>' +
          '</div>' +
        '</button>';
      }).join('');

      el.querySelectorAll('.tape-item').forEach((btn) => {
        btn.addEventListener('click', () => selectTape(btn.getAttribute('data-id')));
      });
    }

    function renderKpis() {
      const d = state.activeDetail;
      if (!d || !d.summary) return;
      const s = d.summary;
      document.getElementById('kpiStatic').textContent = fmtNum(s.staticTokens);
      document.getElementById('kpiStaticPct').textContent = ((s.staticTokens / 200000) * 100).toFixed(2) + '% of 200k window';
      document.getElementById('kpiRuntime').textContent = fmtNum(s.runtimeTokens);
      document.getElementById('kpiTotal').textContent = fmtNum(s.totalTokens) + ' total tokens';
      document.getElementById('kpiCalls').textContent = String(s.requestCount);
      document.getElementById('kpiErrors').textContent = s.errorCount + ' errors · ' + s.toolCallCount + ' tool calls';
      const alertsEl = document.getElementById('kpiAlerts');
      alertsEl.textContent = String(s.findingCount + s.blockedCount);
      alertsEl.style.color = (s.findingCount + s.blockedCount) > 0 ? 'var(--rose)' : 'var(--green)';
      document.getElementById('kpiBlocked').textContent = s.findingCount + ' findings · ' + s.blockedCount + ' blocks';
      document.getElementById('kpiLatency').textContent = fmtNum(s.p95LatencyMs) + ' ms';
      document.getElementById('kpiTransport').textContent = s.transport + ' · ' + s.serverName;
    }

    function renderPanel() {
      const area = document.getElementById('panelArea');
      if (!state.activeDetail) {
        area.innerHTML = '<div class="empty">Select a recorded .mcptape.jsonl session to inspect.</div>';
        return;
      }
      if (state.activeTab === 'waterfall') renderWaterfall(area);
      else if (state.activeTab === 'flamegraph') renderFlamegraph(area);
      else if (state.activeTab === 'security') renderSecurity(area);
      else if (state.activeTab === 'diff') renderDiff(area);
    }

    function renderWaterfall(area) {
      const events = (state.activeDetail.records || []).filter((r) =>
        ['rpc_response', 'policy_block', 'lock_violation', 'stderr'].includes(r.kind)
      );
      if (events.length === 0) {
        area.innerHTML = '<div class="empty">No JSON-RPC traffic recorded in this tape.</div>';
        return;
      }
      if (state.selectedSeq === null && events.length > 0) {
        const featured =
          events.find((e) => e.kind === 'lock_violation') ||
          events.find((e) => e.kind === 'policy_block') ||
          events.find((e) => e.redacted) ||
          events.find((e) => e.method === 'tools/call') ||
          events[0];
        state.selectedSeq = featured.seq;
      }
      const maxLat = Math.max(10, ...events.map((e) => e.latencyMs || 1));
      const selected = events.find((e) => e.seq === state.selectedSeq) || events[0];

      const rows = events.map((e) => {
        const isSel = e.seq === selected.seq ? 'selected' : '';
        const label = e.toolName ? (e.method + ' · ' + e.toolName) : (e.method || e.kind);
        const pct = Math.max(6, Math.round(((e.latencyMs || 1) / maxLat) * 100));
        const tokens = (e.estReqTokens || 0) + (e.estResTokens || 0);
        let pill = '<span class="pill pill-ok">OK</span>';
        let barCls = '';
        if (e.kind === 'lock_violation') {
          pill = '<span class="pill pill-err">RUG-PULL</span>';
          barCls = 'danger';
        } else if (e.kind === 'policy_block') {
          pill = '<span class="pill pill-warn">BLOCKED</span>';
          barCls = 'warn';
        } else if (e.isError) {
          pill = '<span class="pill pill-err">ERROR</span>';
          barCls = 'danger';
        } else if (e.kind === 'stderr') {
          pill = '<span class="pill pill-info">STDERR</span>';
        }
        const redTag = e.redacted ? ' <span class="pill pill-info">REDACTED</span>' : '';
        return '<tr class="wf-row ' + isSel + '" data-seq="' + e.seq + '">' +
          '<td>#' + e.seq + '</td>' +
          '<td><strong>' + esc(label) + '</strong>' + redTag + '</td>' +
          '<td>' + pill + '</td>' +
          '<td>' + fmtNum(tokens) + ' tok</td>' +
          '<td>' + (e.latencyMs !== undefined ? e.latencyMs + ' ms' : '—') + '</td>' +
          '<td><div class="wf-bar-track"><div class="wf-bar-fill ' + barCls + '" style="width:' + pct + '%"></div></div></td>' +
        '</tr>';
      }).join('');

      area.innerHTML =
        '<div class="split-view">' +
          '<div class="table-wrap">' +
            '<table><thead><tr><th>SEQ</th><th>METHOD / TOOL</th><th>STATUS</th><th>TOKENS</th><th>LATENCY</th><th>WATERFALL</th></tr></thead>' +
            '<tbody>' + rows + '</tbody></table>' +
          '</div>' +
          '<div class="inspector">' +
            '<div class="inspector-head">' +
              '<span>Frame #' + selected.seq + ' · ' + esc(selected.toolName || selected.method || selected.kind) + '</span>' +
              '<span style="color:var(--text-muted)">' + esc(selected.direction) + '</span>' +
            '</div>' +
            '<div class="inspector-body">' +
              (selected.blockReason ? '<div class="finding-card" style="margin-bottom:10px"><strong>Policy / Lock Reason:</strong> ' + esc(selected.blockReason) + '</div>' : '') +
              '<pre class="code">' + esc(JSON.stringify(selected.payload ?? selected.stderrLines ?? selected, null, 2)) + '</pre>' +
            '</div>' +
          '</div>' +
        '</div>';

      area.querySelectorAll('.wf-row').forEach((tr) => {
        tr.addEventListener('click', () => {
          state.selectedSeq = Number(tr.getAttribute('data-seq'));
          renderWaterfall(area);
        });
      });
    }

    function renderFlamegraph(area) {
      const f = state.activeDetail.flamegraph || { staticTools: [], runtimeCalls: [] };
      const s = state.activeDetail.summary;
      const total = Math.max(1, s.staticTokens + s.runtimeTokens);
      const staticPct = Math.round((s.staticTokens / total) * 100);
      const runtimePct = 100 - staticPct;

      const allBars = [
        ...f.staticTools.map((t) => ({ name: t.name, kind: 'STATIC SCHEMA', tokens: t.tokens, color: 'linear-gradient(90deg, #22d3ee, #6366f1)' })),
        ...f.runtimeCalls.map((c) => ({ name: c.name, kind: 'RUNTIME CALL', tokens: c.tokens, color: 'linear-gradient(90deg, #f59e0b, #fb7185)' })),
      ].sort((a, b) => b.tokens - a.tokens);

      const maxBar = Math.max(1, ...allBars.map((b) => b.tokens));

      area.innerHTML =
        '<div class="scroll-pad">' +
          '<h3 style="font-size:13px;margin-bottom:8px">Token Flamegraph: Static Schema Tax vs Runtime Response Bloat</h3>' +
          '<div class="flame-stack">' +
            '<div class="flame-seg" style="width:' + Math.max(12, staticPct) + '%;background:linear-gradient(90deg,#22d3ee,#818cf8)">Static Schema ' + fmtNum(s.staticTokens) + ' tok (' + staticPct + '%)</div>' +
            '<div class="flame-seg" style="width:' + Math.max(12, runtimePct) + '%;background:linear-gradient(90deg,#f59e0b,#fb7185)">Runtime Payloads ' + fmtNum(s.runtimeTokens) + ' tok (' + runtimePct + '%)</div>' +
          '</div>' +
          allBars.map((b) => {
            const w = Math.max(3, Math.round((b.tokens / maxBar) * 100));
            return '<div class="flame-row">' +
              '<strong>' + esc(b.name) + '</strong>' +
              '<span class="pill ' + (b.kind === 'STATIC SCHEMA' ? 'pill-info' : 'pill-warn') + '">' + b.kind + '</span>' +
              '<div class="bar-bg"><div style="height:100%;width:' + w + '%;background:' + b.color + ';border-radius:6px"></div></div>' +
              '<span style="text-align:right">' + fmtNum(b.tokens) + ' tok</span>' +
            '</div>';
          }).join('') +
        '</div>';
    }

    function renderSecurity(area) {
      const findings = state.activeDetail.summary.findings || [];
      const blocks = (state.activeDetail.records || []).filter((r) => r.kind === 'policy_block' || r.kind === 'lock_violation');

      if (findings.length === 0 && blocks.length === 0) {
        area.innerHTML = '<div class="empty">✓ Zero security findings, rug-pull violations, or firewall blocks in this session.</div>';
        return;
      }

      area.innerHTML =
        '<div class="scroll-pad">' +
          findings.map((f) =>
            '<div class="finding-card ' + esc(f.severity) + '">' +
              '<div style="display:flex;justify-content:space-between;margin-bottom:6px">' +
                '<strong>' + esc(f.title) + '</strong>' +
                '<span class="pill ' + (f.severity === 'critical' || f.severity === 'high' ? 'pill-err' : 'pill-warn') + '">' + esc(f.severity.toUpperCase()) + ' · ' + esc(f.ruleId) + '</span>' +
              '</div>' +
              '<div style="color:var(--text-muted);margin-bottom:6px">' + esc(f.message) + '</div>' +
              (f.evidence ? '<pre class="code" style="margin-bottom:6px">' + esc(f.evidence) + '</pre>' : '') +
              '<div style="font-size:11.5px;color:var(--green)">Fix: ' + esc(f.remediation) + '</div>' +
            '</div>'
          ).join('') +
          blocks.map((b) =>
            '<div class="finding-card">' +
              '<div style="display:flex;justify-content:space-between;margin-bottom:4px">' +
                '<strong>' + esc(b.kind === 'lock_violation' ? 'Anti-Rug-Pull Lock Blocked Response' : 'Firewall Blocked Tool Call') + '</strong>' +
                '<span class="pill pill-err">FRAME #' + b.seq + '</span>' +
              '</div>' +
              '<div style="color:var(--text-muted)">' + esc(b.blockReason) + '</div>' +
            '</div>'
          ).join('') +
        '</div>';
    }

    async function renderDiff(area) {
      const options = state.tapes.map((t) =>
        '<option value="' + esc(t.id) + '" ' + (t.id === state.compareTapeId ? 'selected' : '') + '>' + esc(t.serverName) + ' (' + esc(t.id.slice(0, 24)) + ')</option>'
      ).join('');
      area.innerHTML =
        '<div class="scroll-pad">' +
          '<div class="diff-controls">' +
            '<span style="color:var(--text-muted)">Compare current tape tools against baseline tape:</span>' +
            '<select id="diffSelect">' + options + '</select>' +
          '</div>' +
          '<div id="diffOut"><div class="empty">Computing schema diff…</div></div>' +
        '</div>';

      const sel = document.getElementById('diffSelect');
      sel.addEventListener('change', () => {
        state.compareTapeId = sel.value;
        loadDiff();
      });
      loadDiff();
    }

    async function loadDiff() {
      const out = document.getElementById('diffOut');
      if (!out || !state.activeTapeId || !state.compareTapeId) return;
      const res = await fetch('/api/diff?base=' + encodeURIComponent(state.compareTapeId) + '&head=' + encodeURIComponent(state.activeTapeId));
      const diff = await res.json();
      if (!diff.hasDrift) {
        out.innerHTML = '<div class="empty" style="color:var(--green)">✓ Identical tool contracts — 0 schema or description changes.</div>';
        return;
      }
      out.innerHTML = (diff.items || []).map((it) =>
        '<div class="finding-card ' + (it.change === 'modified' ? 'critical' : 'medium') + '">' +
          '<div style="display:flex;justify-content:space-between;margin-bottom:6px">' +
            '<strong>' + esc(it.change.toUpperCase()) + ': ' + esc(it.toolName) + '</strong>' +
            '<span class="pill ' + (it.tokenDelta > 0 ? 'pill-warn' : 'pill-info') + '">' + (it.tokenDelta >= 0 ? '+' : '') + fmtNum(it.tokenDelta) + ' tok</span>' +
          '</div>' +
          (it.previousHash ? '<div style="font-family:var(--mono);font-size:11px;color:var(--text-muted)">SHA-256: ' + esc(it.previousHash.slice(0, 12)) + ' → ' + esc((it.currentHash || '').slice(0, 12)) + '</div>' : '') +
          (it.currentDescriptionPreview ? '<pre class="code" style="margin-top:6px">' + esc(it.currentDescriptionPreview) + '</pre>' : '') +
        '</div>'
      ).join('');
    }

    document.querySelectorAll('.tab').forEach((tab) => {
      tab.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach((t) => t.classList.remove('active'));
        tab.classList.add('active');
        state.activeTab = tab.getAttribute('data-tab');
        renderPanel();
      });
    });

    document.getElementById('btnTheme').addEventListener('click', () => {
      const root = document.documentElement;
      root.setAttribute('data-theme', root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark');
    });

    document.getElementById('btnRefresh').addEventListener('click', () => fetchTapes());

    document.getElementById('btnExport').addEventListener('click', () => {
      if (!state.activeTapeId) return;
      window.location.href = '/api/tapes/' + encodeURIComponent(state.activeTapeId) + '/export';
    });

    fetchTapes();
  </script>
</body>
</html>`;
}
