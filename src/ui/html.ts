import { MCPTAPE_VERSION } from '../version.js';

/**
 * Zero-external-dependency embedded DevTools Inspector UI for `mcptape ui`.
 * 2026 Braun / Teenage Engineering "Magnetic Tape Oscilloscope" aesthetic:
 * Pure Studio Obsidian (#09090B) & Warm Alabaster Paper (#F7F6F2),
 * machined 1px shared hairlines (#222226), Magnetic Amber (#F59E0B),
 * Vermilion (#EF4444), and Verified Emerald (#22C55E).
 *
 * v0.2.0 upgrades:
 *  - Live SSE streaming (/api/events) with live connection indicator
 *  - Live Search & Filter bar (query, server/backend, method, status, min-tokens)
 *  - Dynamic Token Savings KPI (when schema compression or response spill is active)
 *  - Side-by-Side Tape Diff view + SHA-256 Contract Schema Diff
 */
export function renderDevToolsHtml(): string {
  return `<!doctype html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>mcptape // DevTools Oscilloscope v${MCPTAPE_VERSION} — Live SSE, Token Diet &amp; Tape Diff</title>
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
    .sse-pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 3px 8px;
      border-radius: 2px;
      font-family: var(--mono);
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.07em;
      text-transform: uppercase;
      border: 1px solid var(--green-bd);
      background: var(--green-bg);
      color: var(--green);
    }
    .sse-pill.reconnecting {
      border-color: var(--amber-bd);
      background: var(--amber-bg);
      color: var(--amber);
    }
    .sse-dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: currentColor;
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
    .tape-saved {
      margin-top: 4px;
      font-family: var(--mono);
      font-size: 10px;
      color: var(--green);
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

    /* Shared-Hairline KPI Strip (5 columns default, 6 columns when Token Savings active) */
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(5, minmax(0, 1fr));
      gap: 1px;
      background: var(--hairline);
      border-bottom: 1px solid var(--hairline);
      flex-shrink: 0;
    }
    .kpi-grid.with-savings {
      grid-template-columns: repeat(6, minmax(0, 1fr));
    }
    .kpi {
      background: var(--bg);
      padding: 12px 15px;
      min-width: 0;
    }
    .kpi-hidden { display: none; }
    .kpi-label {
      font-family: var(--mono);
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.09em;
      text-transform: uppercase;
      color: var(--ink-3);
      margin-bottom: 5px;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .kpi-value {
      font-family: var(--mono);
      font-size: 20px;
      font-weight: 700;
      font-variant-numeric: tabular-nums;
      letter-spacing: -0.025em;
      color: var(--ink);
      white-space: nowrap;
    }
    .kpi-sub {
      font-family: var(--mono);
      font-size: 10.5px;
      color: var(--ink-3);
      margin-top: 3px;
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    /* Instrument View Tabs */
    .tabs {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0 16px;
      background: var(--surface);
      border-bottom: 1px solid var(--hairline);
      flex-shrink: 0;
    }
    .tab-group {
      display: flex;
      align-items: center;
      gap: 2px;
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

    /* Live Search & Filter Bar */
    .filter-bar {
      display: flex;
      align-items: center;
      gap: 8px;
      padding: 8px 14px;
      background: var(--surface);
      border-bottom: 1px solid var(--hairline);
      flex-shrink: 0;
      flex-wrap: wrap;
    }
    .filter-input {
      font-family: var(--mono);
      font-size: 11.5px;
      padding: 5px 10px;
      border-radius: 3px;
      border: 1px solid var(--hairline-hi);
      background: var(--bg);
      color: var(--ink);
      outline: none;
      min-width: 210px;
      flex: 1;
      max-width: 320px;
    }
    .filter-input:focus { border-color: var(--amber); }
    .filter-input::placeholder { color: var(--ink-3); }
    .filter-num {
      font-family: var(--mono);
      font-size: 11.5px;
      padding: 5px 8px;
      border-radius: 3px;
      border: 1px solid var(--hairline-hi);
      background: var(--bg);
      color: var(--ink);
      width: 108px;
      outline: none;
      font-variant-numeric: tabular-nums;
    }
    .filter-num:focus { border-color: var(--amber); }
    .filter-select {
      font-family: var(--mono);
      font-size: 11px;
      padding: 5px 8px;
      border-radius: 3px;
      border: 1px solid var(--hairline-hi);
      background: var(--bg);
      color: var(--ink);
      cursor: pointer;
    }
    .filter-meta {
      margin-left: auto;
      font-family: var(--mono);
      font-size: 10.5px;
      color: var(--ink-3);
      display: flex;
      align-items: center;
      gap: 8px;
      font-variant-numeric: tabular-nums;
    }
    .btn-ghost {
      font-family: var(--mono);
      font-size: 10px;
      font-weight: 700;
      padding: 3px 7px;
      border-radius: 2px;
      border: 1px solid var(--hairline-hi);
      background: var(--elevated);
      color: var(--ink-2);
      cursor: pointer;
      text-transform: uppercase;
      letter-spacing: 0.05em;
    }
    .btn-ghost:hover { color: var(--ink); border-color: var(--ink-3); }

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
      padding: 8px 12px;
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
      width: 106px;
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
      grid-template-columns: 240px 116px 1fr 104px;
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
    .finding-card.savings { border-left-color: var(--green); }

    /* Side-by-Side Tape Diff */
    .diff-controls {
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 10px;
      margin-bottom: 14px;
      font-family: var(--mono);
      font-size: 11.5px;
    }
    .diff-pickers {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }
    .seg-toggle {
      display: inline-flex;
      border: 1px solid var(--hairline-hi);
      border-radius: 3px;
      overflow: hidden;
    }
    .seg-btn {
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 600;
      padding: 5px 11px;
      border: none;
      background: var(--surface);
      color: var(--ink-3);
      cursor: pointer;
    }
    .seg-btn + .seg-btn { border-left: 1px solid var(--hairline-hi); }
    .seg-btn.active { background: var(--elevated); color: var(--amber); }
    .delta-strip {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 1px;
      background: var(--hairline);
      border: 1px solid var(--hairline);
      border-radius: 3px;
      overflow: hidden;
      margin-bottom: 16px;
    }
    .delta-cell {
      background: var(--surface);
      padding: 10px 14px;
      font-family: var(--mono);
      font-variant-numeric: tabular-nums;
    }
    .sbs-card {
      border: 1px solid var(--hairline);
      border-radius: 3px;
      background: var(--surface);
      margin-bottom: 12px;
      overflow: hidden;
    }
    .sbs-head {
      padding: 8px 14px;
      background: var(--elevated);
      border-bottom: 1px solid var(--hairline);
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-family: var(--mono);
      font-size: 11.5px;
      font-variant-numeric: tabular-nums;
    }
    .sbs-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 1px;
      background: var(--hairline);
    }
    .sbs-col {
      background: var(--bg);
      padding: 10px 12px;
      min-width: 0;
    }
    .sbs-col-head {
      display: flex;
      justify-content: space-between;
      font-family: var(--mono);
      font-size: 10px;
      letter-spacing: 0.08em;
      color: var(--ink-3);
      margin-bottom: 8px;
      text-transform: uppercase;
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
      <span class="brand-meta">OSCILLOSCOPE · DEVTOOLS v${MCPTAPE_VERSION}</span>
      <span class="sse-pill" id="ssePill"><span class="sse-dot"></span><span id="sseLabel">LIVE SSE</span></span>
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
      <section class="kpi-grid" id="kpiGrid">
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
        <div class="kpi kpi-hidden" id="kpiSavingsCard">
          <div class="kpi-label">06 · TOKEN SAVINGS</div>
          <div class="kpi-value" id="kpiSaved" style="color:var(--green)">0</div>
          <div class="kpi-sub" id="kpiSavedSub">token diet inactive</div>
        </div>
      </section>

      <nav class="tabs">
        <div class="tab-group">
          <button class="tab active" data-tab="waterfall" type="button">JSON-RPC Waterfall</button>
          <button class="tab" data-tab="flamegraph" type="button">Token Flamegraph</button>
          <button class="tab" data-tab="security" type="button">Security &amp; Rug-Pull</button>
          <button class="tab" data-tab="diff" type="button">Tape Diff</button>
        </div>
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
      diffView: 'sbs',
      filters: {
        query: '',
        server: 'all',
        method: 'all',
        status: 'all',
        minTokens: 0,
      },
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

    async function fetchTapes(preserveSelection = false) {
      const res = await fetch('/api/tapes');
      const data = await res.json();
      state.tapes = data.tapes || [];
      document.getElementById('tapeCount').textContent = String(state.tapes.length);
      renderSidebar();
      if (!state.activeTapeId && state.tapes.length > 0) {
        await selectTape(state.tapes[0].id, false);
      } else if (state.activeTapeId && state.tapes.some((t) => t.id === state.activeTapeId)) {
        await selectTape(state.activeTapeId, preserveSelection);
      } else if (state.tapes.length > 0) {
        await selectTape(state.tapes[0].id, false);
      } else {
        state.activeDetail = null;
        renderPanel();
      }
    }

    async function selectTape(id, preserveSelection = false) {
      const switched = state.activeTapeId !== id;
      state.activeTapeId = id;
      if (switched || !preserveSelection) {
        state.selectedSeq = null;
        state.filters = { query: '', server: 'all', method: 'all', status: 'all', minTokens: 0 };
      }
      renderSidebar();
      const res = await fetch('/api/tapes/' + encodeURIComponent(id));
      state.activeDetail = await res.json();
      if (!state.compareTapeId || !state.tapes.some((t) => t.id === state.compareTapeId)) {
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
        const alerts = (t.findingCount || 0) + (t.blockedCount || 0);
        const badge = alerts > 0
          ? '<span class="stamp stamp-err">' + alerts + ' ALERT</span>'
          : '<span class="stamp stamp-ok">CLEAN</span>';
        const savedLine = t.tokensSaved > 0
          ? '<div class="tape-saved">↓ −' + fmtNum(t.tokensSaved) + ' tok saved</div>'
          : '';
        return '<button class="tape-item ' + active + '" data-id="' + esc(t.id) + '">' +
          '<div class="tape-item-top">' +
            '<span class="tape-name">' + esc(t.serverName) + '</span>' +
            badge +
          '</div>' +
          '<div class="tape-meta">' +
            '<span>' + esc((t.transport || 'stdio').toUpperCase()) + ' · ' + (t.toolCallCount || 0) + ' calls</span>' +
            '<span>' + fmtNum(t.totalTokens) + ' tok</span>' +
          '</div>' +
          savedLine +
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

      const grid = document.getElementById('kpiGrid');
      const savingsCard = document.getElementById('kpiSavingsCard');
      if (s.tokensSaved && s.tokensSaved > 0) {
        grid.classList.add('with-savings');
        savingsCard.classList.remove('kpi-hidden');
        const origTotal = s.totalTokens + s.tokensSaved;
        const pct = origTotal > 0 ? ((s.tokensSaved / origTotal) * 100).toFixed(1) : '0.0';
        document.getElementById('kpiSaved').textContent = '−' + fmtNum(s.tokensSaved);
        const parts = ['−' + pct + '%'];
        if (s.compressedToolList && s.spillCount > 0) {
          parts.push('diet + ' + s.spillCount + ' spill');
        } else if (s.compressedToolList) {
          parts.push('schema diet');
        } else if (s.spillCount > 0) {
          parts.push(s.spillCount + ' spill' + (s.spillCount === 1 ? '' : 's'));
        }
        document.getElementById('kpiSavedSub').textContent = parts.join(' · ');
      } else {
        grid.classList.remove('with-savings');
        savingsCard.classList.add('kpi-hidden');
      }
    }

    function eventStatusKey(e) {
      if (e.kind === 'lock_violation') return 'rug-pull';
      if (e.kind === 'policy_block') return 'blocked';
      if (e.chaosInjected) return 'chaos';
      if (e.compression && e.compression.kind === 'response_spill') return 'spilled';
      if (e.compression && e.compression.kind === 'tools_schema') return 'compressed';
      if (e.isError) return 'error';
      if (e.kind === 'stderr') return 'stderr';
      return 'ok';
    }

    function eventServerKey(e) {
      if (e.muxBackend) return e.muxBackend;
      if (e.toolName && e.toolName.includes('__')) return e.toolName.split('__')[0];
      return e.serverName || 'server';
    }

    function matchesFilters(e) {
      const f = state.filters;
      const tokens = (e.estReqTokens || 0) + (e.estResTokens || 0);
      if (f.minTokens > 0 && tokens < f.minTokens) return false;
      if (f.server !== 'all' && eventServerKey(e) !== f.server) return false;
      if (f.method !== 'all' && (e.method || e.kind) !== f.method) return false;
      if (f.status !== 'all') {
        if (f.status === 'redacted') {
          if (!e.redacted) return false;
        } else if (eventStatusKey(e) !== f.status) {
          return false;
        }
      }
      if (f.query.trim().length > 0) {
        const q = f.query.trim().toLowerCase();
        const hay = [
          e.method,
          e.toolName,
          e.serverName,
          e.muxBackend,
          e.blockReason,
          e.kind,
          JSON.stringify(e.payload || e.stderrLines || '').slice(0, 600),
        ]
          .filter(Boolean)
          .join(' ')
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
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
      const allEvents = (state.activeDetail.records || []).filter((r) =>
        ['rpc_response', 'policy_block', 'lock_violation', 'stderr'].includes(r.kind)
      );
      if (allEvents.length === 0) {
        area.innerHTML = '<div class="empty">No JSON-RPC traffic recorded in this tape.</div>';
        return;
      }

      const servers = Array.from(new Set(allEvents.map(eventServerKey))).sort();
      const methods = Array.from(new Set(allEvents.map((e) => e.method || e.kind))).sort();
      const events = allEvents.filter(matchesFilters);

      if (
        (state.selectedSeq === null || !events.some((e) => e.seq === state.selectedSeq)) &&
        events.length > 0
      ) {
        const featured =
          events.find((e) => e.compression && e.compression.kind === 'response_spill') ||
          events.find((e) => e.kind === 'lock_violation') ||
          events.find((e) => e.kind === 'policy_block') ||
          events.find((e) => e.redacted) ||
          events.find((e) => e.method === 'tools/call') ||
          events[0];
        state.selectedSeq = featured.seq;
      }

      const maxLat = Math.max(10, ...allEvents.map((e) => e.latencyMs || 1));
      const selected = events.find((e) => e.seq === state.selectedSeq) || events[0] || null;
      const hasActiveFilter =
        state.filters.query.trim().length > 0 ||
        state.filters.server !== 'all' ||
        state.filters.method !== 'all' ||
        state.filters.status !== 'all' ||
        state.filters.minTokens > 0;

      const filterBarHtml =
        '<div class="filter-bar">' +
          '<input class="filter-input" id="fQuery" type="search" placeholder="Search tool, method, server, payload..." value="' + esc(state.filters.query) + '" />' +
          '<select class="filter-select" id="fServer">' +
            '<option value="all">ALL SERVERS (' + servers.length + ')</option>' +
            servers.map((sv) => '<option value="' + esc(sv) + '" ' + (state.filters.server === sv ? 'selected' : '') + '>' + esc(sv) + '</option>').join('') +
          '</select>' +
          '<select class="filter-select" id="fMethod">' +
            '<option value="all">ALL METHODS</option>' +
            methods.map((m) => '<option value="' + esc(m) + '" ' + (state.filters.method === m ? 'selected' : '') + '>' + esc(m) + '</option>').join('') +
          '</select>' +
          '<select class="filter-select" id="fStatus">' +
            '<option value="all" ' + (state.filters.status === 'all' ? 'selected' : '') + '>ALL STATUS</option>' +
            '<option value="ok" ' + (state.filters.status === 'ok' ? 'selected' : '') + '>OK</option>' +
            '<option value="blocked" ' + (state.filters.status === 'blocked' ? 'selected' : '') + '>BLOCKED</option>' +
            '<option value="rug-pull" ' + (state.filters.status === 'rug-pull' ? 'selected' : '') + '>RUG-PULL</option>' +
            '<option value="error" ' + (state.filters.status === 'error' ? 'selected' : '') + '>ERROR</option>' +
            '<option value="spilled" ' + (state.filters.status === 'spilled' ? 'selected' : '') + '>SPILLED</option>' +
            '<option value="compressed" ' + (state.filters.status === 'compressed' ? 'selected' : '') + '>COMPRESSED</option>' +
            '<option value="chaos" ' + (state.filters.status === 'chaos' ? 'selected' : '') + '>CHAOS</option>' +
            '<option value="redacted" ' + (state.filters.status === 'redacted' ? 'selected' : '') + '>REDACTED</option>' +
          '</select>' +
          '<input class="filter-num" id="fMinTok" type="number" min="0" step="100" placeholder="Min tok" value="' + (state.filters.minTokens > 0 ? state.filters.minTokens : '') + '" />' +
          '<div class="filter-meta">' +
            '<span>' + events.length + ' / ' + allEvents.length + ' FRAMES</span>' +
            (hasActiveFilter ? '<button class="btn-ghost" id="fClear" type="button">CLEAR</button>' : '') +
          '</div>' +
        '</div>';

      const rows = events.map((e) => {
        const isSel = selected && e.seq === selected.seq ? 'selected' : '';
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
        } else if (e.chaosInjected && e.chaosInjected.type === 'error') {
          stamp = '<span class="stamp stamp-err">CHAOS</span>';
          barCls = 'danger';
        } else if (e.isError) {
          stamp = '<span class="stamp stamp-err">ERROR</span>';
          barCls = 'danger';
        } else if (e.kind === 'stderr') {
          stamp = '<span class="stamp stamp-muted">STDERR</span>';
          barCls = 'warn';
        }
        const tags = [];
        if (e.redacted) tags.push('<span class="stamp stamp-warn">REDACTED</span>');
        if (e.compression && e.compression.kind === 'response_spill') {
          tags.push('<span class="stamp stamp-ok">SPILLED −' + fmtNum(e.compression.tokensSaved) + '</span>');
        } else if (e.compression && e.compression.kind === 'tools_schema') {
          tags.push('<span class="stamp stamp-ok">DIET −' + fmtNum(e.compression.tokensSaved) + '</span>');
        }
        if (e.chaosInjected && e.chaosInjected.type === 'delay') {
          tags.push('<span class="stamp stamp-warn">CHAOS +' + e.chaosInjected.delayMs + 'ms</span>');
        }
        const tagHtml = tags.length > 0 ? ' ' + tags.join(' ') : '';
        return '<tr class="wf-row ' + isSel + '" data-seq="' + e.seq + '">' +
          '<td style="color:var(--ink-3);white-space:nowrap">#' + e.seq + '</td>' +
          '<td><strong>' + esc(label) + '</strong>' + tagHtml + '</td>' +
          '<td style="white-space:nowrap">' + stamp + '</td>' +
          '<td style="white-space:nowrap">' + fmtNum(tokens) + ' tok</td>' +
          '<td style="color:var(--ink-2);white-space:nowrap">' + (e.latencyMs !== undefined ? e.latencyMs + ' ms' : '—') + '</td>' +
          '<td><div class="wf-bar-track"><div class="wf-bar-fill ' + barCls + '" style="width:' + pct + '%"></div></div></td>' +
        '</tr>';
      }).join('');

      const inspectorHtml = selected
        ? '<div class="inspector">' +
            '<div class="inspector-head">' +
              '<span>FRAME #' + selected.seq + ' · ' + esc(selected.toolName || selected.method || selected.kind) + '</span>' +
              '<span style="color:var(--ink-3)">' + esc(selected.direction) + '</span>' +
            '</div>' +
            '<div class="inspector-body">' +
              (selected.blockReason
                ? '<div class="finding-card" style="margin-bottom:12px"><div class="section-k" style="color:var(--red);margin-bottom:4px">FIREWALL / CONTRACT INTERCEPT</div><div style="font-family:var(--mono);font-size:12px">' + esc(selected.blockReason) + '</div></div>'
                : '') +
              (selected.compression
                ? '<div class="finding-card savings" style="margin-bottom:12px"><div class="section-k" style="color:var(--green);margin-bottom:4px">TOKEN-DIET ' + (selected.compression.kind === 'response_spill' ? 'RESPONSE SPILL' : 'SCHEMA COMPRESSION') + '</div><div style="font-family:var(--mono);font-size:12px">' + fmtNum(selected.compression.beforeTokens) + ' → ' + fmtNum(selected.compression.afterTokens) + ' tok (saved <strong>' + fmtNum(selected.compression.tokensSaved) + ' tok / ' + selected.compression.savedPercent + '%</strong>)' + (selected.compression.spillPath ? '<br/><span style="color:var(--ink-3)">Spill file: ' + esc(selected.compression.spillPath) + '</span>' : '') + '</div></div>'
                : '') +
              (selected.chaosInjected
                ? '<div class="finding-card medium" style="margin-bottom:12px"><div class="section-k" style="color:var(--amber);margin-bottom:4px">CHAOS INJECTION</div><div style="font-family:var(--mono);font-size:12px">type=' + esc(selected.chaosInjected.type) + ' · delay=' + selected.chaosInjected.delayMs + 'ms' + (selected.chaosInjected.errorMessage ? ' · ' + esc(selected.chaosInjected.errorMessage) : '') + '</div></div>'
                : '') +
              '<pre class="code">' + highlightJson(selected.payload ?? selected.stderrLines ?? selected) + '</pre>' +
            '</div>' +
          '</div>'
        : '<div class="inspector"><div class="empty">No frames match the current filter.</div></div>';

      area.innerHTML =
        filterBarHtml +
        '<div class="split-view">' +
          '<div class="table-wrap">' +
            (events.length > 0
              ? '<table><thead><tr><th>SEQ</th><th>METHOD / TOOL</th><th>STATUS</th><th>TOKENS</th><th>LATENCY</th><th>TRACE</th></tr></thead><tbody>' + rows + '</tbody></table>'
              : '<div class="empty">0 frames match current search / filter criteria.</div>') +
          '</div>' +
          inspectorHtml +
        '</div>';

      const qInput = document.getElementById('fQuery');
      if (qInput) {
        qInput.addEventListener('input', () => {
          const pos = qInput.selectionStart;
          state.filters.query = qInput.value;
          renderWaterfall(area);
          const nextInput = document.getElementById('fQuery');
          if (nextInput) {
            nextInput.focus();
            if (pos !== null) nextInput.setSelectionRange(pos, pos);
          }
        });
      }
      const sSel = document.getElementById('fServer');
      if (sSel) sSel.addEventListener('change', () => { state.filters.server = sSel.value; renderWaterfall(area); });
      const mSel = document.getElementById('fMethod');
      if (mSel) mSel.addEventListener('change', () => { state.filters.method = mSel.value; renderWaterfall(area); });
      const stSel = document.getElementById('fStatus');
      if (stSel) stSel.addEventListener('change', () => { state.filters.status = stSel.value; renderWaterfall(area); });
      const minInput = document.getElementById('fMinTok');
      if (minInput) {
        minInput.addEventListener('change', () => {
          state.filters.minTokens = Math.max(0, Number.parseInt(minInput.value || '0', 10) || 0);
          renderWaterfall(area);
        });
      }
      const clearBtn = document.getElementById('fClear');
      if (clearBtn) {
        clearBtn.addEventListener('click', () => {
          state.filters = { query: '', server: 'all', method: 'all', status: 'all', minTokens: 0 };
          renderWaterfall(area);
        });
      }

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

      const savingsBanner = s.tokensSaved > 0
        ? '<div class="finding-card savings" style="margin-bottom:16px">' +
            '<div style="display:flex;justify-content:space-between;align-items:center;font-family:var(--mono);font-size:12px">' +
              '<span><strong style="color:var(--green)">ACTIVE TOKEN-DIET SAVINGS</strong> · Reduced total session footprint from ' + fmtNum(s.totalTokens + s.tokensSaved) + ' → ' + fmtNum(s.totalTokens) + ' tok</span>' +
              '<span class="stamp stamp-ok">−' + fmtNum(s.tokensSaved) + ' TOK SAVED</span>' +
            '</div>' +
          '</div>'
        : '';

      const allBars = [
        ...f.staticTools.map((t) => ({ name: t.name, kind: 'STATIC SCHEMA', tokens: t.tokens, color: '#F59E0B' })),
        ...f.runtimeCalls.map((c) => ({ name: c.name, kind: 'RUNTIME CALL', tokens: c.tokens, color: c.tokens >= 2000 ? '#EF4444' : '#22C55E' })),
      ].sort((a, b) => b.tokens - a.tokens);

      const maxBar = Math.max(1, ...allBars.map((b) => b.tokens));

      area.innerHTML =
        '<div class="scroll-pad">' +
          savingsBanner +
          '<div class="section-k">TOKEN FLAMEGRAPH // STATIC SCHEMA TAX VS RUNTIME RESPONSE BLOAT</div>' +
          '<div class="flame-stack">' +
            '<div class="flame-seg" style="width:' + Math.max(14, staticPct) + '%;background:#F59E0B;color:#09090B">STATIC ' + fmtNum(s.staticTokens) + ' tok (' + staticPct + '%)</div>' +
            '<div class="flame-seg" style="width:' + Math.max(14, runtimePct) + '%;background:#27272D;color:#FAFAFA">RUNTIME ' + fmtNum(s.runtimeTokens) + ' tok (' + runtimePct + '%)</div>' +
          '</div>' +
          '<div class="flame-table">' +
          allBars.map((b) => {
            const w = Math.max(3, Math.round((b.tokens / maxBar) * 100));
            return '<div class="flame-row">' +
              '<strong style="overflow:hidden;text-overflow:ellipsis">' + esc(b.name) + '</strong>' +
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
          '<div class="section-k">SECURITY, ARGUMENT FIREWALL &amp; ANTI-RUG-PULL FINDINGS</div>' +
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
        '<option value="' + esc(t.id) + '" ' + (t.id === state.compareTapeId ? 'selected' : '') + '>' + esc(t.serverName) + ' (' + esc(t.id.slice(0, 26)) + ')</option>'
      ).join('');
      area.innerHTML =
        '<div class="scroll-pad">' +
          '<div class="diff-controls">' +
            '<div class="diff-pickers">' +
              '<span style="color:var(--ink-3)">BASE TAPE:</span>' +
              '<select id="diffSelect">' + options + '</select>' +
              '<span style="color:var(--ink-3)">→ HEAD:</span>' +
              '<strong style="color:var(--amber)">' + esc(state.activeDetail.summary.serverName) + '</strong>' +
            '</div>' +
            '<div class="seg-toggle">' +
              '<button class="seg-btn ' + (state.diffView === 'sbs' ? 'active' : '') + '" data-dv="sbs" type="button">Side-by-Side Calls</button>' +
              '<button class="seg-btn ' + (state.diffView === 'schema' ? 'active' : '') + '" data-dv="schema" type="button">Contract Schema Diff</button>' +
            '</div>' +
          '</div>' +
          '<div id="diffOut"><div class="empty">Computing side-by-side tape diff…</div></div>' +
        '</div>';

      const sel = document.getElementById('diffSelect');
      sel.addEventListener('change', () => {
        state.compareTapeId = sel.value;
        loadDiff();
      });
      area.querySelectorAll('.seg-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
          state.diffView = btn.getAttribute('data-dv');
          renderDiff(area);
        });
      });
      loadDiff();
    }

    function fmtDelta(n, suffix = ' tok') {
      const sign = n > 0 ? '+' : '';
      return sign + fmtNum(n) + suffix;
    }

    async function loadDiff() {
      const out = document.getElementById('diffOut');
      if (!out || !state.activeTapeId || !state.compareTapeId) return;
      const res = await fetch('/api/tape-diff?base=' + encodeURIComponent(state.compareTapeId) + '&head=' + encodeURIComponent(state.activeTapeId));
      const data = await res.json();
      if (data.error) {
        out.innerHTML = '<div class="empty">' + esc(data.error) + '</div>';
        return;
      }

      const d = data.deltas;
      const schemaDiff = data.schemaDiff || { hasDrift: false, items: [] };
      const deltaStrip =
        '<div class="delta-strip">' +
          '<div class="delta-cell"><div class="kpi-label">STATIC SCHEMA Δ</div><div style="font-size:16px;font-weight:700;color:' + (d.staticTokens <= 0 ? 'var(--green)' : 'var(--amber)') + '">' + fmtDelta(d.staticTokens) + '</div><div class="kpi-sub">' + fmtNum(data.base.staticTokens) + ' → ' + fmtNum(data.head.staticTokens) + '</div></div>' +
          '<div class="delta-cell"><div class="kpi-label">RUNTIME PAYLOAD Δ</div><div style="font-size:16px;font-weight:700;color:' + (d.runtimeTokens <= 0 ? 'var(--green)' : 'var(--amber)') + '">' + fmtDelta(d.runtimeTokens) + '</div><div class="kpi-sub">' + fmtNum(data.base.runtimeTokens) + ' → ' + fmtNum(data.head.runtimeTokens) + '</div></div>' +
          '<div class="delta-cell"><div class="kpi-label">P95 LATENCY Δ</div><div style="font-size:16px;font-weight:700;color:' + (d.p95LatencyMs <= 0 ? 'var(--green)' : 'var(--amber)') + '">' + fmtDelta(d.p95LatencyMs, ' ms') + '</div><div class="kpi-sub">' + fmtNum(data.base.p95LatencyMs) + ' → ' + fmtNum(data.head.p95LatencyMs) + ' ms</div></div>' +
          '<div class="delta-cell"><div class="kpi-label">CONTRACT CHANGES</div><div style="font-size:16px;font-weight:700;color:' + (schemaDiff.hasDrift ? 'var(--red)' : 'var(--green)') + '">' + (schemaDiff.items || []).length + '</div><div class="kpi-sub">' + (schemaDiff.hasDrift ? 'drift detected' : 'hashes match') + '</div></div>' +
        '</div>';

      if (state.diffView === 'schema') {
        if (!schemaDiff.hasDrift) {
          out.innerHTML = deltaStrip + '<div class="empty" style="color:var(--green)">✓ IDENTICAL TOOL CONTRACTS — 0 SCHEMA OR DESCRIPTION CHANGES.</div>';
          return;
        }
        out.innerHTML = deltaStrip + (schemaDiff.items || []).map((it) =>
          '<div class="finding-card ' + (it.change === 'modified' ? 'critical' : 'medium') + '">' +
            '<div style="display:flex;justify-content:space-between;margin-bottom:6px">' +
              '<strong style="font-family:var(--mono)">' + esc(it.change.toUpperCase()) + ': ' + esc(it.toolName) + '</strong>' +
              '<span class="stamp ' + (it.tokenDelta > 0 ? 'stamp-warn' : 'stamp-ok') + '">' + fmtDelta(it.tokenDelta) + '</span>' +
            '</div>' +
            (it.previousHash ? '<div style="font-family:var(--mono);font-size:11px;color:var(--ink-3)">SHA-256: ' + esc(it.previousHash.slice(0, 12)) + ' → ' + esc((it.currentHash || '').slice(0, 12)) + '</div>' : '') +
            '<div class="sbs-grid" style="margin-top:8px;border:1px solid var(--hairline)">' +
              '<div class="sbs-col"><div class="sbs-col-head"><span>BASE DESCRIPTION</span></div><pre class="code">' + esc(it.previousDescriptionPreview || '(absent)') + '</pre></div>' +
              '<div class="sbs-col"><div class="sbs-col-head"><span>HEAD DESCRIPTION</span></div><pre class="code">' + esc(it.currentDescriptionPreview || '(removed)') + '</pre></div>' +
            '</div>' +
          '</div>'
        ).join('');
        return;
      }

      // Side-by-Side Calls View
      const calls = data.alignedCalls || [];
      if (calls.length === 0) {
        out.innerHTML = deltaStrip + '<div class="empty">No tools/call frames in selected tapes to compare side-by-side.</div>';
        return;
      }

      out.innerHTML = deltaStrip + calls.map((c) => {
        const badgeCls =
          c.change === 'added' ? 'stamp-ok' :
          c.change === 'removed' ? 'stamp-err' :
          c.change === 'changed' ? 'stamp-warn' : 'stamp-muted';
        const deltaColor = c.tokenDelta < 0 ? 'var(--green)' : c.tokenDelta > 0 ? 'var(--amber)' : 'var(--ink-3)';
        const baseHtml = c.base
          ? highlightJson(c.base.payload)
          : '<span class="j-null">(not called in base tape)</span>';
        const headHtml = c.head
          ? highlightJson(c.head.payload)
          : '<span class="j-null">(not called in head tape)</span>';
        return '<div class="sbs-card">' +
          '<div class="sbs-head">' +
            '<span><strong>' + esc(c.toolName) + '</strong> <span style="color:var(--ink-3)">#' + c.occurrence + '</span></span>' +
            '<span style="display:flex;align-items:center;gap:8px">' +
              '<span style="color:' + deltaColor + '">' + fmtDelta(c.tokenDelta) + '</span>' +
              '<span class="stamp ' + badgeCls + '">' + esc(c.change.toUpperCase()) + '</span>' +
            '</span>' +
          '</div>' +
          '<div class="sbs-grid">' +
            '<div class="sbs-col">' +
              '<div class="sbs-col-head"><span>BASE · ' + (c.base ? fmtNum(c.base.tokens) + ' tok · ' + (c.base.latencyMs ?? '—') + ' ms' : 'ABSENT') + '</span><span>' + esc(c.base ? c.base.status.toUpperCase() : '') + '</span></div>' +
              '<pre class="code" style="max-height:280px">' + baseHtml + '</pre>' +
            '</div>' +
            '<div class="sbs-col">' +
              '<div class="sbs-col-head"><span>HEAD · ' + (c.head ? fmtNum(c.head.tokens) + ' tok · ' + (c.head.latencyMs ?? '—') + ' ms' : 'ABSENT') + '</span><span>' + esc(c.head ? c.head.status.toUpperCase() : '') + '</span></div>' +
              '<pre class="code" style="max-height:280px">' + headHtml + '</pre>' +
            '</div>' +
          '</div>' +
        '</div>';
      }).join('');
    }

    function connectSse() {
      const pill = document.getElementById('ssePill');
      const label = document.getElementById('sseLabel');
      try {
        const es = new EventSource('/api/events');
        es.addEventListener('connected', () => {
          pill.classList.remove('reconnecting');
          label.textContent = 'LIVE SSE';
        });
        es.addEventListener('tapes_updated', () => {
          pill.classList.remove('reconnecting');
          label.textContent = 'LIVE SSE';
          void fetchTapes(true);
        });
        es.onerror = () => {
          pill.classList.add('reconnecting');
          label.textContent = 'RECONNECTING';
        };
      } catch {
        pill.classList.add('reconnecting');
        label.textContent = 'POLLING';
      }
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

    document.getElementById('btnRefresh').addEventListener('click', () => fetchTapes(true));

    document.getElementById('btnExport').addEventListener('click', () => {
      if (!state.activeTapeId) return;
      window.location.href = '/api/tapes/' + encodeURIComponent(state.activeTapeId) + '/export';
    });

    connectSse();
    fetchTapes(false);
  </script>
</body>
</html>`;
}
