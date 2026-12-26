/**
 * Zero-external-dependency embedded DevTools Inspector UI for `mcptape ui`.
 * 2026 "Magnetic Tape Oscilloscope" aesthetic: Pure Studio Obsidian (#09090B)
 * & Warm Alabaster Paper (#F7F6F2), machined 1px shared hairlines, Braun/TE
 * Magnetic Amber (#F59E0B), Vermilion (#EF4444), and Verified Emerald (#22C55E).
 */
export function renderDevToolsHtml(): string {
  return `<!doctype html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>mcptape // DevTools Oscilloscope — MCP Proxy, Token Flamegraph &amp; Rug-Pull Inspector</title>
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
      --amber-bd: rgba(245, 158, 11, 0.32);
      --red: #EF4444;
      --red-bg: rgba(239, 68, 68, 0.12);
      --red-bd: rgba(239, 68, 68, 0.34);
      --green: #22C55E;
      --green-bg: rgba(34, 197, 94, 0.11);
      --green-bd: rgba(34, 197, 94, 0.32);
      --btn-primary-bg: #FAFAFA;
      --btn-primary-fg: #09090B;
      --json-key: #E4E4E7;
      --json-str: #F59E0B;
      --json-num: #FAFAFA;
      --json-bool: #22C55E;
      --json-null: #71717A;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
      --sans: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    }
    [data-theme="light"] {
      --bg: #F7F6F2;
      --surface: #FFFFFF;
      --elevated: #F1EFE9;
      --hover: #EAE7DF;
      --hairline: #E4E2DA;
      --hairline-hi: #C8C5BA;
      --ink: #0C0C0E;
      --ink-2: #52525B;
      --ink-3: #71717A;
      --amber: #D97706;
      --amber-bg: rgba(217, 119, 6, 0.1);
      --amber-bd: rgba(217, 119, 6, 0.3);
      --red: #DC2626;
      --red-bg: rgba(220, 38, 38, 0.09);
      --red-bd: rgba(220, 38, 38, 0.28);
      --green: #16A34A;
      --green-bg: rgba(22, 163, 74, 0.1);
      --green-bd: rgba(22, 163, 74, 0.28);
      --btn-primary-bg: #0C0C0E;
      --btn-primary-fg: #FAFAFA;
      --json-key: #18181B;
      --json-str: #B45309;
      --json-num: #0C0C0E;
      --json-bool: #15803D;
      --json-null: #71717A;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: var(--sans);
      background: var(--bg);
      color: var(--ink);
      height: 100vh;
      display: flex;
      flex-direction: column;
      overflow: hidden;
      font-size: 13px;
      -webkit-font-smoothing: antialiased;
    }

    /* Top Instrument Bar */
    .topbar {
      height: 50px;
      border-bottom: 1px solid var(--hairline);
      background: var(--surface);
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0 18px;
      flex-shrink: 0;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 11px;
      font-weight: 700;
      font-size: 14.5px;
      letter-spacing: -0.02em;
    }
    .brand-meta {
      font-family: var(--mono);
      font-size: 10.5px;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      color: var(--ink-3);
      padding-left: 11px;
      border-left: 1px solid var(--hairline);
    }
    .topbar-actions {
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .btn {
      font-family: var(--mono);
      font-size: 11.5px;
      font-weight: 600;
      padding: 6px 11px;
      border-radius: 3px;
      border: 1px solid var(--hairline-hi);
      background: var(--surface);
      color: var(--ink);
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      transition: background 0.12s, border-color 0.12s;
    }
    .btn:hover { background: var(--hover); border-color: var(--ink-3); }
    .btn-primary {
      background: var(--btn-primary-bg);
      color: var(--btn-primary-fg);
      border-color: var(--btn-primary-bg);
    }
    .btn-primary:hover {
      background: var(--btn-primary-bg);
      border-color: var(--btn-primary-bg);
      opacity: 0.88;
    }

    /* Main Split Chassis */
    .workspace {
      display: grid;
      grid-template-columns: 276px 1fr;
      flex: 1;
      min-height: 0;
    }

    /* Left Tape Deck Sidebar */
    .sidebar {
      border-right: 1px solid var(--hairline);
      background: var(--surface);
      display: flex;
      flex-direction: column;
      min-height: 0;
    }
    .sidebar-head {
      height: 38px;
      padding: 0 14px;
      border-bottom: 1px solid var(--hairline);
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-family: var(--mono);
      font-size: 10.5px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.1em;
      color: var(--ink-3);
    }
    .tape-list {
      flex: 1;
      overflow-y: auto;
      display: flex;
      flex-direction: column;
    }
    .tape-item {
      padding: 12px 14px;
      border: none;
      border-bottom: 1px solid var(--hairline);
      border-left: 2px solid transparent;
      cursor: pointer;
      background: transparent;
      text-align: left;
      color: var(--ink);
      transition: background 0.1s;
    }
    .tape-item:hover { background: var(--elevated); }
    .tape-item.active {
      background: var(--elevated);
      border-left-color: var(--amber);
    }
    .tape-item-top {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      margin-bottom: 6px;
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
      color: var(--ink-3);
      font-variant-numeric: tabular-nums;
    }

    /* Machined Status Stamps */
    .stamp {
      display: inline-flex;
      align-items: center;
      padding: 1px 6px;
      border-radius: 2px;
      font-family: var(--mono);
      font-size: 9.5px;
      font-weight: 700;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      border: 1px solid transparent;
    }
    .stamp-ok { background: var(--green-bg); color: var(--green); border-color: var(--green-bd); }
    .stamp-err { background: var(--red-bg); color: var(--red); border-color: var(--red-bd); }
    .stamp-warn { background: var(--amber-bg); color: var(--amber); border-color: var(--amber-bd); }
    .stamp-muted { background: var(--elevated); color: var(--ink-2); border-color: var(--hairline-hi); }

    /* Main Oscilloscope Area */
    .main {
      display: flex;
      flex-direction: column;
      min-width: 0;
      min-height: 0;
      overflow: hidden;
    }

    /* Shared-Hairline 5-Column KPI Strip */
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(5, minmax(0, 1fr));
      gap: 1px;
      background: var(--hairline);
      border-bottom: 1px solid var(--hairline);
      flex-shrink: 0;
    }
    .kpi {
      background: var(--bg);
      padding: 13px 16px;
    }
    .kpi-label {
      font-family: var(--mono);
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.09em;
      text-transform: uppercase;
      color: var(--ink-3);
      margin-bottom: 6px;
    }
    .kpi-value {
      font-family: var(--mono);
      font-size: 21px;
      font-weight: 700;
      font-variant-numeric: tabular-nums;
      letter-spacing: -0.025em;
      color: var(--ink);
    }
    .kpi-sub {
      font-family: var(--mono);
      font-size: 10.5px;
      color: var(--ink-3);
      margin-top: 4px;
      font-variant-numeric: tabular-nums;
    }

    /* Instrument View Tabs */
    .tabs {
      display: flex;
      align-items: center;
      gap: 2px;
      padding: 0 16px;
      background: var(--surface);
      border-bottom: 1px solid var(--hairline);
      flex-shrink: 0;
    }
    .tab {
      padding: 10px 13px;
      font-family: var(--mono);
      font-size: 11.5px;
      font-weight: 600;
      letter-spacing: 0.02em;
      color: var(--ink-3);
      border: none;
      border-bottom: 2px solid transparent;
      background: transparent;
      cursor: pointer;
    }
    .tab:hover { color: var(--ink); }
    .tab.active {
      color: var(--ink);
      border-bottom-color: var(--amber);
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
      grid-template-columns: 1.32fr 1fr;
      flex: 1;
      min-height: 0;
    }
    .table-wrap {
      overflow-y: auto;
      border-right: 1px solid var(--hairline);
      background: var(--bg);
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
      background: var(--surface);
      border-bottom: 1px solid var(--hairline);
      text-align: left;
      padding: 8px 12px;
      font-size: 10px;
      font-weight: 700;
      color: var(--ink-3);
      letter-spacing: 0.08em;
      z-index: 2;
    }
    td {
      padding: 9px 12px;
      border-bottom: 1px solid var(--hairline);
      vertical-align: middle;
      font-variant-numeric: tabular-nums;
    }
    tr.wf-row { cursor: pointer; }
    tr.wf-row:hover { background: var(--surface); }
    tr.wf-row.selected {
      background: var(--elevated);
      box-shadow: inset 2px 0 0 var(--amber);
    }
    .wf-bar-track {
      width: 112px;
      height: 7px;
      border-radius: 1px;
      background: var(--elevated);
      border: 1px solid var(--hairline);
      overflow: hidden;
    }
    .wf-bar-fill {
      height: 100%;
      background: var(--amber);
    }
    .wf-bar-fill.ok { background: var(--green); }
    .wf-bar-fill.danger { background: var(--red); }
    .wf-bar-fill.warn { background: var(--amber); }

    /* Payload Inspector Pane */
    .inspector {
      display: flex;
      flex-direction: column;
      min-height: 0;
      background: var(--surface);
    }
    .inspector-head {
      height: 36px;
      padding: 0 14px;
      border-bottom: 1px solid var(--hairline);
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-family: var(--mono);
      font-size: 11.5px;
      font-weight: 700;
    }
    .inspector-body {
      flex: 1;
      overflow: auto;
      padding: 14px;
    }
    pre.code {
      font-family: var(--mono);
      font-size: 11.5px;
      line-height: 1.55;
      background: var(--bg);
      border: 1px solid var(--hairline);
      border-radius: 3px;
      padding: 12px 14px;
      overflow-x: auto;
      white-space: pre-wrap;
      word-break: break-word;
      color: var(--ink);
    }
    .j-key { color: var(--json-key); font-weight: 600; }
    .j-str { color: var(--json-str); }
    .j-num { color: var(--json-num); }
    .j-bool { color: var(--json-bool); font-weight: 600; }
    .j-null { color: var(--json-null); }

    .scroll-pad {
      padding: 18px 20px;
      overflow-y: auto;
      flex: 1;
      background: var(--bg);
    }
    .section-k {
      font-family: var(--mono);
      font-size: 10.5px;
      font-weight: 700;
      letter-spacing: 0.1em;
      text-transform: uppercase;
      color: var(--ink-3);
      margin-bottom: 10px;
    }
    .flame-stack {
      display: flex;
      height: 32px;
      border-radius: 2px;
      overflow: hidden;
      border: 1px solid var(--hairline-hi);
      margin-bottom: 18px;
      background: var(--surface);
    }
    .flame-seg {
      display: flex;
      align-items: center;
      justify-content: center;
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 700;
      white-space: nowrap;
      overflow: hidden;
      padding: 0 10px;
    }
    .flame-table {
      border: 1px solid var(--hairline);
      border-radius: 3px;
      overflow: hidden;
      background: var(--surface);
    }
    .flame-row {
      display: grid;
      grid-template-columns: 230px 116px 1fr 104px;
      align-items: center;
      gap: 14px;
      padding: 9px 14px;
      border-bottom: 1px solid var(--hairline);
      font-family: var(--mono);
      font-size: 12px;
      font-variant-numeric: tabular-nums;
    }
    .flame-row:last-child { border-bottom: none; }
    .bar-bg {
      height: 9px;
      border-radius: 1px;
      background: var(--elevated);
      border: 1px solid var(--hairline);
      overflow: hidden;
    }
    .finding-card {
      border: 1px solid var(--hairline);
      border-left: 3px solid var(--red);
      border-radius: 3px;
      background: var(--surface);
      padding: 12px 14px;
      margin-bottom: 10px;
    }
    .finding-card.medium, .finding-card.high { border-left-color: var(--amber); }
    .finding-card.low { border-left-color: var(--ink-3); }
    .diff-controls {
      display: flex;
      align-items: center;
      gap: 10px;
      margin-bottom: 14px;
      font-family: var(--mono);
      font-size: 11.5px;
    }
    select {
      font-family: var(--mono);
      font-size: 12px;
      padding: 6px 10px;
      border-radius: 3px;
      border: 1px solid var(--hairline-hi);
      background: var(--surface);
      color: var(--ink);
    }
    .empty {
      padding: 44px 20px;
      text-align: center;
      color: var(--ink-3);
      font-family: var(--mono);
      font-size: 12px;
    }
  </style>
</head>
<body>
  <header class="topbar">
    <div class="brand">
      <svg width="34" height="22" viewBox="0 0 44 28" aria-hidden="true">
        <circle cx="11" cy="13" r="8.5" fill="none" stroke="currentColor" stroke-width="1.6"/>
        <circle cx="11" cy="13" r="2.1" fill="currentColor"/>
        <circle cx="33" cy="13" r="8.5" fill="none" stroke="currentColor" stroke-width="1.6"/>
        <circle cx="33" cy="13" r="2.1" fill="currentColor"/>
        <line x1="11" y1="21.5" x2="33" y2="21.5" stroke="#F59E0B" stroke-width="2" stroke-linecap="round"/>
      </svg>
      <span>mcptape</span>
      <span class="brand-meta">OSCILLOSCOPE · DEVTOOLS v0.1.1</span>
    </div>
    <div class="topbar-actions">
      <button class="btn" id="btnRefresh" type="button">↻ REFRESH</button>
      <button class="btn" id="btnTheme" type="button">◐ LIGHT / DARK</button>
      <button class="btn btn-primary" id="btnExport" type="button">↓ EXPORT REDACTED CASSETTE</button>
    </div>
  </header>

  <div class="workspace">
    <aside class="sidebar">
      <div class="sidebar-head">
        <span>RECORDED TAPES</span>
        <span id="tapeCount">0</span>
      </div>
      <div class="tape-list" id="tapeList"></div>
    </aside>

    <main class="main">
      <section class="kpi-grid">
        <div class="kpi">
          <div class="kpi-label">01 · STATIC SCHEMA TAX</div>
          <div class="kpi-value" id="kpiStatic">0</div>
          <div class="kpi-sub" id="kpiStaticPct">0.00% of 200k window</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">02 · RUNTIME PAYLOAD</div>
          <div class="kpi-value" id="kpiRuntime">0</div>
          <div class="kpi-sub" id="kpiTotal">0 total tokens</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">03 · JSON-RPC FRAMES</div>
          <div class="kpi-value" id="kpiCalls">0</div>
          <div class="kpi-sub" id="kpiErrors">0 errors</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">04 · SECURITY / BLOCKS</div>
          <div class="kpi-value" id="kpiAlerts">0</div>
          <div class="kpi-sub" id="kpiBlocked">0 findings · 0 blocks</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">05 · P95 LATENCY</div>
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

    function highlightJson(obj) {
      const raw = esc(JSON.stringify(obj, null, 2));
      return raw.replace(
        /(&quot;(?:\\u[a-zA-Z0-9]{4}|\\[^u]|[^\\&]|&(?!quot;))*&quot;(\s*:)?|\b(?:true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+\-]?\d+)?)/g,
        (match) => {
          if (match.startsWith('&quot;')) {
            if (match.endsWith(':')) return '<span class="j-key">' + match + '</span>';
            return '<span class="j-str">' + match + '</span>';
          }
          if (match === 'true' || match === 'false') return '<span class="j-bool">' + match + '</span>';
          if (match === 'null') return '<span class="j-null">' + match + '</span>';
          return '<span class="j-num">' + match + '</span>';
        }
      );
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
        el.innerHTML = '<div class="empty">No tapes recorded.<br/>Run mcptape wrap -- ...</div>';
        return;
      }
      el.innerHTML = state.tapes.map((t) => {
        const active = t.id === state.activeTapeId ? 'active' : '';
        const alerts = t.findingCount + t.blockedCount;
        const badge = alerts > 0
          ? '<span class="stamp stamp-err">' + alerts + ' ALERT</span>'
          : '<span class="stamp stamp-ok">CLEAN</span>';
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
      alertsEl.style.color = (s.findingCount + s.blockedCount) > 0 ? 'var(--red)' : 'var(--green)';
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
        let stamp = '<span class="stamp stamp-ok">OK</span>';
        let barCls = tokens >= 2000 ? 'warn' : 'ok';
        if (e.kind === 'lock_violation') {
          stamp = '<span class="stamp stamp-err">RUG-PULL</span>';
          barCls = 'danger';
        } else if (e.kind === 'policy_block') {
          stamp = '<span class="stamp stamp-warn">BLOCKED</span>';
          barCls = 'danger';
        } else if (e.isError) {
          stamp = '<span class="stamp stamp-err">ERROR</span>';
          barCls = 'danger';
        } else if (e.kind === 'stderr') {
          stamp = '<span class="stamp stamp-muted">STDERR</span>';
          barCls = 'warn';
        }
        const redTag = e.redacted ? ' <span class="stamp stamp-warn">REDACTED</span>' : '';
        return '<tr class="wf-row ' + isSel + '" data-seq="' + e.seq + '">' +
          '<td style="color:var(--ink-3);white-space:nowrap">#' + e.seq + '</td>' +
          '<td><strong>' + esc(label) + '</strong>' + redTag + '</td>' +
          '<td style="white-space:nowrap">' + stamp + '</td>' +
          '<td style="white-space:nowrap">' + fmtNum(tokens) + ' tok</td>' +
          '<td style="color:var(--ink-2);white-space:nowrap">' + (e.latencyMs !== undefined ? e.latencyMs + ' ms' : '—') + '</td>' +
          '<td><div class="wf-bar-track"><div class="wf-bar-fill ' + barCls + '" style="width:' + pct + '%"></div></div></td>' +
        '</tr>';
      }).join('');

      area.innerHTML =
        '<div class="split-view">' +
          '<div class="table-wrap">' +
            '<table><thead><tr><th>SEQ</th><th>METHOD / TOOL</th><th>STATUS</th><th>TOKENS</th><th>LATENCY</th><th>TRACE</th></tr></thead>' +
            '<tbody>' + rows + '</tbody></table>' +
          '</div>' +
          '<div class="inspector">' +
            '<div class="inspector-head">' +
              '<span>FRAME #' + selected.seq + ' · ' + esc(selected.toolName || selected.method || selected.kind) + '</span>' +
              '<span style="color:var(--ink-3)">' + esc(selected.direction) + '</span>' +
            '</div>' +
            '<div class="inspector-body">' +
              (selected.blockReason
                ? '<div class="finding-card" style="margin-bottom:12px"><div class="section-k" style="color:var(--red);margin-bottom:4px">FIREWALL / CONTRACT INTERCEPT</div><div style="font-family:var(--mono);font-size:12px">' + esc(selected.blockReason) + '</div></div>'
                : '') +
              '<pre class="code">' + highlightJson(selected.payload ?? selected.stderrLines ?? selected) + '</pre>' +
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
        ...f.staticTools.map((t) => ({ name: t.name, kind: 'STATIC SCHEMA', tokens: t.tokens, color: '#F59E0B' })),
        ...f.runtimeCalls.map((c) => ({ name: c.name, kind: 'RUNTIME CALL', tokens: c.tokens, color: c.tokens >= 2000 ? '#EF4444' : '#22C55E' })),
      ].sort((a, b) => b.tokens - a.tokens);

      const maxBar = Math.max(1, ...allBars.map((b) => b.tokens));

      area.innerHTML =
        '<div class="scroll-pad">' +
          '<div class="section-k">TOKEN FLAMEGRAPH // STATIC SCHEMA TAX VS RUNTIME RESPONSE BLOAT</div>' +
          '<div class="flame-stack">' +
            '<div class="flame-seg" style="width:' + Math.max(14, staticPct) + '%;background:#F59E0B;color:#09090B">STATIC ' + fmtNum(s.staticTokens) + ' tok (' + staticPct + '%)</div>' +
            '<div class="flame-seg" style="width:' + Math.max(14, runtimePct) + '%;background:#27272D;color:#FAFAFA">RUNTIME ' + fmtNum(s.runtimeTokens) + ' tok (' + runtimePct + '%)</div>' +
          '</div>' +
          '<div class="flame-table">' +
          allBars.map((b) => {
            const w = Math.max(3, Math.round((b.tokens / maxBar) * 100));
            return '<div class="flame-row">' +
              '<strong>' + esc(b.name) + '</strong>' +
              '<span class="stamp ' + (b.kind === 'STATIC SCHEMA' ? 'stamp-warn' : 'stamp-muted') + '">' + b.kind + '</span>' +
              '<div class="bar-bg"><div style="height:100%;width:' + w + '%;background:' + b.color + '"></div></div>' +
              '<span style="text-align:right">' + fmtNum(b.tokens) + ' tok</span>' +
            '</div>';
          }).join('') +
          '</div>' +
        '</div>';
    }

    function renderSecurity(area) {
      const findings = state.activeDetail.summary.findings || [];
      const blocks = (state.activeDetail.records || []).filter((r) => r.kind === 'policy_block' || r.kind === 'lock_violation');

      if (findings.length === 0 && blocks.length === 0) {
        area.innerHTML = '<div class="empty" style="color:var(--green)">✓ ZERO SECURITY FINDINGS, RUG-PULL VIOLATIONS, OR FIREWALL BLOCKS.</div>';
        return;
      }

      area.innerHTML =
        '<div class="scroll-pad">' +
          '<div class="section-k">SECURITY &amp; ANTI-RUG-PULL FINDINGS</div>' +
          findings.map((f) =>
            '<div class="finding-card ' + esc(f.severity) + '">' +
              '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">' +
                '<strong style="font-family:var(--mono);font-size:12.5px">' + esc(f.title) + '</strong>' +
                '<span class="stamp ' + (f.severity === 'critical' ? 'stamp-err' : 'stamp-warn') + '">' + esc(f.severity.toUpperCase()) + ' · ' + esc(f.ruleId) + '</span>' +
              '</div>' +
              '<div style="color:var(--ink-2);margin-bottom:8px;font-size:12.5px">' + esc(f.message) + '</div>' +
              (f.evidence ? '<pre class="code" style="margin-bottom:8px">' + esc(f.evidence) + '</pre>' : '') +
              '<div style="font-family:var(--mono);font-size:11px;color:var(--green)">REMEDIATION: ' + esc(f.remediation) + '</div>' +
            '</div>'
          ).join('') +
          blocks.map((b) =>
            '<div class="finding-card">' +
              '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:5px">' +
                '<strong style="font-family:var(--mono);font-size:12.5px">' + esc(b.kind === 'lock_violation' ? 'ANTI-RUG-PULL LOCK BLOCKED RESPONSE' : 'POLICY FIREWALL BLOCKED CALL') + '</strong>' +
                '<span class="stamp stamp-err">FRAME #' + b.seq + '</span>' +
              '</div>' +
              '<div style="color:var(--ink-2);font-family:var(--mono);font-size:12px">' + esc(b.blockReason) + '</div>' +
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
            '<span style="color:var(--ink-3)">BASELINE TAPE:</span>' +
            '<select id="diffSelect">' + options + '</select>' +
          '</div>' +
          '<div id="diffOut"><div class="empty">Computing SHA-256 contract diff…</div></div>' +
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
        out.innerHTML = '<div class="empty" style="color:var(--green)">✓ IDENTICAL TOOL CONTRACTS — 0 SCHEMA OR DESCRIPTION CHANGES.</div>';
        return;
      }
      out.innerHTML = (diff.items || []).map((it) =>
        '<div class="finding-card ' + (it.change === 'modified' ? 'critical' : 'medium') + '">' +
          '<div style="display:flex;justify-content:space-between;margin-bottom:6px">' +
            '<strong style="font-family:var(--mono)">' + esc(it.change.toUpperCase()) + ': ' + esc(it.toolName) + '</strong>' +
            '<span class="stamp ' + (it.tokenDelta > 0 ? 'stamp-warn' : 'stamp-muted') + '">' + (it.tokenDelta >= 0 ? '+' : '') + fmtNum(it.tokenDelta) + ' tok</span>' +
          '</div>' +
          (it.previousHash ? '<div style="font-family:var(--mono);font-size:11px;color:var(--ink-3)">SHA-256: ' + esc(it.previousHash.slice(0, 12)) + ' → ' + esc((it.currentHash || '').slice(0, 12)) + '</div>' : '') +
          (it.currentDescriptionPreview ? '<pre class="code" style="margin-top:8px">' + esc(it.currentDescriptionPreview) + '</pre>' : '') +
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
