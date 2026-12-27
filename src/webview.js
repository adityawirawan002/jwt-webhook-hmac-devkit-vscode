"use strict";

const crypto = require("node:crypto");
const {
  LINKS,
  WATCH_CLOUD_PRO_URL,
  WEBHOOK_PROVIDERS,
  signJwtHs,
  base64UrlEncode
} = require("./core");

function createNonce() {
  return crypto.randomBytes(16).toString("base64");
}

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function buildSampleTokens() {
  const now = Math.floor(Date.now() / 1000);
  const active = signJwtHs(
    { alg: "HS256", typ: "JWT" },
    { sub: "usr_42", name: "Ada Lovelace", role: "admin", iat: now - 60, exp: now + 3600 },
    "dev-local-secret"
  ).token;
  const expired = signJwtHs(
    { alg: "HS256", typ: "JWT" },
    { sub: "usr_42", scope: "read:webhooks", iat: now - 7200, exp: now - 3600 },
    "dev-local-secret"
  ).token;
  const algNone = `${base64UrlEncode(JSON.stringify({ alg: "none", typ: "JWT" }))}.${base64UrlEncode(
    JSON.stringify({ sub: "usr_99", admin: true })
  )}.`;
  return { active, expired, algNone, secret: "dev-local-secret" };
}

function renderWebviewHtml(webview) {
  const nonce = createNonce();
  const cspSource = webview && webview.cspSource ? webview.cspSource : "'self'";
  const providersJson = JSON.stringify(WEBHOOK_PROVIDERS).replace(/</g, "\\u003c");
  const linksJson = JSON.stringify(LINKS).replace(/</g, "\\u003c");
  const samplesJson = JSON.stringify(buildSampleTokens()).replace(/</g, "\\u003c");

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}'; img-src ${cspSource} data:;" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>JWT, Webhook &amp; HMAC Signature DevKit</title>
  <style nonce="${nonce}">
    :root {
      --accent: #10b981;
      --accent-2: #06b6d4;
      --accent-soft: rgba(16, 185, 129, 0.14);
      --danger: #f43f5e;
      --danger-soft: rgba(244, 63, 94, 0.14);
      --warn: #f59e0b;
      --warn-soft: rgba(245, 158, 11, 0.14);
      --info: #38bdf8;
      --info-soft: rgba(56, 189, 248, 0.14);
      --border: var(--vscode-panel-border, rgba(128, 128, 128, 0.28));
      --card-bg: var(--vscode-editorWidget-background, rgba(128, 128, 128, 0.08));
      --input-bg: var(--vscode-input-background, rgba(0, 0, 0, 0.22));
      --input-fg: var(--vscode-input-foreground, inherit);
      --input-border: var(--vscode-input-border, rgba(128, 128, 128, 0.35));
      --muted: var(--vscode-descriptionForeground, #9ca3af);
      --mono: var(--vscode-editor-font-family, ui-monospace, SFMono-Regular, Menlo, Consolas, monospace);
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 10px;
      font-family: var(--vscode-font-family, system-ui, -apple-system, sans-serif);
      font-size: 12px;
      color: var(--vscode-foreground);
      background: var(--vscode-sideBar-background);
      line-height: 1.45;
    }
    .header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 6px;
      margin-bottom: 10px;
      padding-bottom: 8px;
      border-bottom: 1px solid var(--border);
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 6px;
      font-weight: 700;
      font-size: 12.5px;
      letter-spacing: 0.01em;
    }
    .brand-dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: linear-gradient(135deg, var(--accent), var(--accent-2));
      flex-shrink: 0;
    }
    .badge-local {
      font-size: 10px;
      padding: 1px 6px;
      border-radius: 999px;
      background: var(--accent-soft);
      color: var(--accent);
      border: 1px solid rgba(16, 185, 129, 0.35);
      white-space: nowrap;
    }
    .tabs {
      display: grid;
      grid-template-columns: repeat(2, 1fr);
      gap: 4px;
      margin-bottom: 10px;
    }
    .tab-btn {
      appearance: none;
      border: 1px solid var(--border);
      background: transparent;
      color: var(--muted);
      font-size: 11px;
      font-weight: 600;
      padding: 6px 6px;
      border-radius: 5px;
      cursor: pointer;
      text-align: center;
      transition: background 120ms ease, color 120ms ease, border-color 120ms ease;
    }
    .tab-btn:hover {
      color: var(--vscode-foreground);
      border-color: var(--accent);
    }
    .tab-btn.active {
      background: var(--accent-soft);
      color: var(--vscode-foreground);
      border-color: var(--accent);
    }
    .tab-btn-wide {
      grid-column: 1 / -1;
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
    }
    .tab-pill {
      font-size: 9.5px;
      font-weight: 600;
      padding: 1px 6px;
      border-radius: 999px;
      border: 1px solid var(--border);
      color: var(--muted);
      background: rgba(128, 128, 128, 0.08);
    }
    .tab-btn.active .tab-pill {
      border-color: rgba(16, 185, 129, 0.45);
      color: var(--accent);
      background: var(--accent-soft);
    }
    .panel { display: none; }
    .panel.active { display: block; }
    .card {
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 9px;
      margin-bottom: 9px;
    }
    .card-title {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 6px;
      font-weight: 600;
      font-size: 11.5px;
      margin-bottom: 7px;
    }
    label {
      display: block;
      font-size: 11px;
      color: var(--muted);
      margin-bottom: 3px;
      margin-top: 6px;
    }
    label:first-child { margin-top: 0; }
    input[type="text"],
    input[type="password"],
    input[type="number"],
    select,
    textarea {
      width: 100%;
      background: var(--input-bg);
      color: var(--input-fg);
      border: 1px solid var(--input-border);
      border-radius: 4px;
      padding: 5px 7px;
      font-family: var(--mono);
      font-size: 11px;
      outline: none;
    }
    input:focus, select:focus, textarea:focus {
      border-color: var(--accent);
    }
    textarea {
      resize: vertical;
      min-height: 68px;
    }
    .row {
      display: flex;
      gap: 6px;
      align-items: center;
      flex-wrap: wrap;
    }
    .row > .grow { flex: 1; min-width: 110px; }
    .grid-2 {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 6px;
    }
    .btn {
      appearance: none;
      border: 1px solid var(--border);
      background: var(--vscode-button-secondaryBackground, rgba(128, 128, 128, 0.16));
      color: var(--vscode-button-secondaryForeground, var(--vscode-foreground));
      font-size: 11px;
      font-weight: 600;
      padding: 5px 9px;
      border-radius: 4px;
      cursor: pointer;
      white-space: nowrap;
    }
    .btn:hover { opacity: 0.92; border-color: var(--accent); }
    .btn-primary {
      background: var(--vscode-button-background, var(--accent));
      color: var(--vscode-button-foreground, #ffffff);
      border-color: transparent;
    }
    .btn-xs {
      font-size: 10px;
      padding: 2px 6px;
      font-weight: 500;
    }
    .btn-grid {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 4px;
      margin-top: 7px;
    }
    .actions {
      display: flex;
      gap: 6px;
      flex-wrap: wrap;
      margin-top: 8px;
    }
    .pill {
      display: inline-block;
      font-size: 10px;
      font-weight: 700;
      padding: 2px 7px;
      border-radius: 999px;
      letter-spacing: 0.03em;
    }
    .pill-ok { background: var(--accent-soft); color: var(--accent); border: 1px solid rgba(16, 185, 129, 0.4); }
    .pill-err { background: var(--danger-soft); color: var(--danger); border: 1px solid rgba(244, 63, 94, 0.4); }
    .pill-warn { background: var(--warn-soft); color: var(--warn); border: 1px solid rgba(245, 158, 11, 0.4); }
    .pill-info { background: var(--info-soft); color: var(--info); border: 1px solid rgba(56, 189, 248, 0.4); }
    .code-box {
      font-family: var(--mono);
      font-size: 11px;
      background: var(--input-bg);
      border: 1px solid var(--border);
      border-radius: 4px;
      padding: 7px;
      white-space: pre-wrap;
      word-break: break-all;
      max-height: 220px;
      overflow: auto;
      margin-top: 4px;
    }
    .kv-list {
      display: flex;
      flex-direction: column;
      gap: 4px;
      margin-top: 6px;
    }
    .kv-item {
      display: flex;
      flex-direction: column;
      gap: 2px;
      padding: 5px 6px;
      border: 1px solid var(--border);
      border-radius: 4px;
      background: rgba(128, 128, 128, 0.05);
    }
    .kv-key {
      font-size: 10px;
      color: var(--muted);
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 6px;
    }
    .kv-val {
      font-family: var(--mono);
      font-size: 11px;
      word-break: break-all;
    }
    .alert {
      padding: 6px 8px;
      border-radius: 4px;
      font-size: 11px;
      margin-top: 6px;
      border: 1px solid var(--border);
    }
    .alert-critical { background: var(--danger-soft); border-color: rgba(244, 63, 94, 0.45); color: var(--danger); }
    .alert-warning { background: var(--warn-soft); border-color: rgba(245, 158, 11, 0.45); color: var(--warn); }
    .alert-info { background: var(--info-soft); border-color: rgba(56, 189, 248, 0.45); color: var(--info); }
    .alert-ok { background: var(--accent-soft); border-color: rgba(16, 185, 129, 0.45); color: var(--accent); }
    .checkbox-row {
      display: flex;
      align-items: center;
      gap: 6px;
      margin-top: 6px;
      font-size: 11px;
      color: var(--muted);
    }
    .hidden { display: none !important; }
    .muted { color: var(--muted); font-size: 11px; }
    .event-card {
      border: 1px solid var(--border);
      border-radius: 5px;
      padding: 8px;
      margin-top: 8px;
      background: rgba(128, 128, 128, 0.04);
    }
    .event-meta {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 6px;
      flex-wrap: wrap;
      margin-bottom: 6px;
    }
    .event-path {
      font-family: var(--mono);
      font-size: 11px;
      word-break: break-all;
    }
    .sub-label {
      font-size: 10px;
      color: var(--muted);
      margin-top: 6px;
      margin-bottom: 2px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 6px;
    }
    .pro-bin-item {
      border: 1px solid var(--border);
      border-radius: 5px;
      padding: 7px;
      margin-top: 6px;
      background: rgba(128, 128, 128, 0.04);
    }
    .btn-danger {
      border-color: rgba(244, 63, 94, 0.45);
      color: var(--danger);
    }
    .footer {
      margin-top: 12px;
      padding-top: 8px;
      border-top: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 6px;
      font-size: 10.5px;
      color: var(--muted);
    }
    .footer-links {
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .link-btn {
      background: none;
      border: none;
      padding: 0;
      color: var(--vscode-textLink-foreground, var(--accent-2));
      font-size: 10.5px;
      cursor: pointer;
      text-decoration: underline;
    }
    .flex-end { display: flex; align-items: flex-end; }
    .w-full { width: 100%; }
    .w-method { width: 76px; }
    .mt-8 { margin-top: 8px; }
    .checkout-details {
      margin-top: 8px;
      margin-bottom: 8px;
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 7px 8px;
      background: var(--input-bg);
    }
    .checkout-summary {
      cursor: pointer;
      font-size: 11px;
      font-weight: 700;
      color: var(--accent);
      list-style: none;
    }
    .checkout-body { margin-top: 8px; }
    .quote-box {
      margin-top: 8px;
      border: 1px solid var(--accent);
      border-radius: 6px;
      padding: 7px 8px;
      background: var(--accent-soft);
    }
    .quote-row {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 6px;
    }
    .quote-amount {
      font-family: var(--mono);
      font-size: 13.5px;
      font-weight: 700;
      color: var(--accent);
    }
    .quote-addr {
      font-family: var(--mono);
      font-size: 10.5px;
      word-break: break-all;
      margin-top: 3px;
    }
    .quote-note {
      font-size: 10.5px;
      color: var(--muted);
      margin: 5px 0 6px;
    }
  </style>
</head>
<body>
  <div class="header">
    <div class="brand">
      <span class="brand-dot"></span>
      <span>JWT &amp; Webhook DevKit</span>
    </div>
    <span class="badge-local">100% Local</span>
  </div>

  <div class="tabs" role="tablist">
    <button class="tab-btn active" data-tab="jwt" role="tab" aria-selected="true">JWT Decode &amp; Verify</button>
    <button class="tab-btn" data-tab="webhook" role="tab" aria-selected="false">Webhook Signer</button>
    <button class="tab-btn" data-tab="sender" role="tab" aria-selected="false">Send Test Webhook</button>
    <button class="tab-btn" data-tab="utils" role="tab" aria-selected="false">Encode &amp; Time</button>
    <button class="tab-btn tab-btn-wide" data-tab="catcher" role="tab" aria-selected="false">
      <span>Live Catcher</span>
      <span class="tab-pill">Free + Pro</span>
    </button>
  </div>

  <!-- TAB 1: JWT DECODE & VERIFY -->
  <section id="panel-jwt" class="panel active">
    <div class="card">
      <div class="card-title">
        <span>Inspect &amp; Verify JWT</span>
        <div class="row">
          <button class="btn btn-xs" id="btn-jwt-sample-active">HS256</button>
          <button class="btn btn-xs" id="btn-jwt-sample-expired">Expired</button>
          <button class="btn btn-xs" id="btn-jwt-sample-none">alg:none</button>
        </div>
      </div>
      <label for="jwt-input">JWT Token (Bearer prefix auto-stripped)</label>
      <textarea id="jwt-input" placeholder="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."></textarea>
      <label for="jwt-secret">HMAC Secret (for HS256 / HS384 / HS512 verify)</label>
      <input id="jwt-secret" type="text" placeholder="Optional shared secret" />
      <label class="checkbox-row">
        <input id="jwt-ignore-exp" type="checkbox" />
        <span>Ignore exp / nbf when verifying signature</span>
      </label>
      <div class="actions">
        <button class="btn btn-primary" id="btn-jwt-decode">Decode</button>
        <button class="btn" id="btn-jwt-verify">Verify HMAC</button>
        <button class="btn" id="btn-jwt-clear">Clear</button>
      </div>
      <div id="jwt-result"></div>
    </div>

    <div class="card">
      <div class="card-title"><span>Sign New HS256 / HS384 / HS512 JWT</span></div>
      <div class="grid-2">
        <div>
          <label for="jwt-sign-alg">Algorithm</label>
          <select id="jwt-sign-alg">
            <option value="HS256">HS256</option>
            <option value="HS384">HS384</option>
            <option value="HS512">HS512</option>
          </select>
        </div>
        <div>
          <label for="jwt-sign-secret">Signing Secret</label>
          <input id="jwt-sign-secret" type="text" value="dev-local-secret" />
        </div>
      </div>
      <label for="jwt-sign-payload">Payload JSON</label>
      <textarea id="jwt-sign-payload">{"sub":"usr_42","role":"admin","scope":"webhooks:write"}</textarea>
      <div class="actions">
        <button class="btn btn-primary" id="btn-jwt-sign">Sign JWT</button>
        <button class="btn" id="btn-jwt-add-exp">+1h exp &amp; iat</button>
      </div>
      <div id="jwt-sign-result"></div>
    </div>
  </section>

  <!-- TAB 2: WEBHOOK SIGNER & VERIFIER -->
  <section id="panel-webhook" class="panel">
    <div class="card">
      <div class="card-title">
        <span>Generate Webhook Signature</span>
        <button class="btn btn-xs" id="btn-wh-sample">Sample Body</button>
      </div>
      <label for="wh-provider">Provider Format</label>
      <select id="wh-provider"></select>

      <label for="wh-secret">Signing Secret (Svix supports whsec_...)</label>
      <input id="wh-secret" type="text" value="whsec_dGVzdF9zZWNyZXRfa2V5XzMyYnl0ZXM=" />

      <div id="wh-ts-row" class="hidden">
        <label for="wh-timestamp">Unix Timestamp (seconds)</label>
        <div class="row">
          <input id="wh-timestamp" class="grow" type="text" placeholder="Auto (current Unix seconds)" />
          <button class="btn btn-xs" id="btn-wh-now">Now</button>
        </div>
      </div>

      <div id="wh-id-row" class="hidden">
        <label for="wh-id">Webhook ID (webhook-id)</label>
        <div class="row">
          <input id="wh-id" class="grow" type="text" placeholder="msg_..." />
          <button class="btn btn-xs" id="btn-wh-new-id">New ID</button>
        </div>
      </div>

      <div id="wh-generic-opts" class="hidden">
        <div class="grid-2">
          <div>
            <label for="wh-gen-alg">HMAC Hash</label>
            <select id="wh-gen-alg">
              <option value="sha256">SHA-256</option>
              <option value="sha512">SHA-512</option>
            </select>
          </div>
          <div>
            <label for="wh-gen-enc">Encoding</label>
            <select id="wh-gen-enc">
              <option value="hex">hex</option>
              <option value="base64">base64</option>
            </select>
          </div>
        </div>
        <div class="grid-2">
          <div>
            <label for="wh-gen-header">Header Name</label>
            <input id="wh-gen-header" type="text" value="X-Webhook-Signature" />
          </div>
          <div>
            <label for="wh-gen-prefix">Prefix (optional)</label>
            <input id="wh-gen-prefix" type="text" placeholder="e.g. sha256=" />
          </div>
        </div>
      </div>

      <label for="wh-body">Raw Request Body (exact bytes signed)</label>
      <textarea id="wh-body"></textarea>

      <div class="actions">
        <button class="btn btn-primary" id="btn-wh-generate">Generate Signature</button>
        <button class="btn" id="btn-wh-to-sender">Load in Sender</button>
      </div>
      <div id="wh-gen-result"></div>
    </div>

    <div class="card">
      <div class="card-title"><span>Verify Incoming Signature (Constant-Time)</span></div>
      <label for="wh-verify-sig">Incoming Signature Header Value</label>
      <input id="wh-verify-sig" type="text" placeholder="sha256=... | t=...,v1=... | v0=... | v1,..." />
      <div class="grid-2">
        <div>
          <label for="wh-verify-tol">Replay Tolerance (sec, 0=off)</label>
          <input id="wh-verify-tol" type="number" value="300" min="0" />
        </div>
        <div class="flex-end">
          <button class="btn btn-primary w-full" id="btn-wh-verify">Verify Signature</button>
        </div>
      </div>
      <div id="wh-verify-result"></div>
    </div>
  </section>

  <!-- TAB 3: SEND TEST WEBHOOK -->
  <section id="panel-sender" class="panel">
    <div class="card">
      <div class="card-title"><span>Send Signed Test Webhook</span></div>
      <div class="row">
        <div class="w-method">
          <label for="send-method">Method</label>
          <select id="send-method">
            <option value="POST">POST</option>
            <option value="PUT">PUT</option>
            <option value="PATCH">PATCH</option>
          </select>
        </div>
        <div class="grow">
          <label for="send-url">Target Endpoint (localhost or HTTPS)</label>
          <input id="send-url" type="text" value="http://localhost:3000/webhooks" placeholder="http://localhost:3000/webhooks" />
        </div>
      </div>
      <div class="grid-2">
        <div>
          <label for="send-provider">Signature Format</label>
          <select id="send-provider"></select>
        </div>
        <div>
          <label for="send-secret">Signing Secret</label>
          <input id="send-secret" type="text" value="whsec_dGVzdF9zZWNyZXRfa2V5XzMyYnl0ZXM=" />
        </div>
      </div>
      <label for="send-headers">Extra Headers JSON (optional)</label>
      <input id="send-headers" type="text" placeholder='{"X-GitHub-Event":"push"}' />
      <label for="send-body">JSON Payload</label>
      <textarea id="send-body">{"event":"webhook.test","ok":true}</textarea>
      <div class="actions">
        <button class="btn btn-primary" id="btn-send-webhook">Sign &amp; Send Request</button>
      </div>
      <div id="send-result"></div>
    </div>
  </section>

  <!-- TAB 4: ENCODE & TIME -->
  <section id="panel-utils" class="panel">
    <div class="card">
      <div class="card-title"><span>Base64 / Base64URL / URL Encoder</span></div>
      <label for="enc-input">Input Text</label>
      <textarea id="enc-input" placeholder="Paste text, Base64, Base64URL, or URL-encoded value..."></textarea>
      <div class="btn-grid">
        <button class="btn" data-enc="b64url-enc">B64URL Enc</button>
        <button class="btn" data-enc="b64url-dec">B64URL Dec</button>
        <button class="btn" data-enc="b64-enc">Base64 Enc</button>
        <button class="btn" data-enc="b64-dec">Base64 Dec</button>
        <button class="btn" data-enc="url-enc">URL Enc</button>
        <button class="btn" data-enc="url-dec">URL Dec</button>
      </div>
      <div id="enc-result"></div>
    </div>

    <div class="card">
      <div class="card-title"><span>Unix / ISO-8601 Timestamp Inspector</span></div>
      <label for="ts-input">Epoch Seconds, Milliseconds, or ISO-8601</label>
      <div class="row">
        <input id="ts-input" class="grow" type="text" placeholder="now, 1735689600, or 2026-12-15T00:00:00Z" />
        <button class="btn btn-primary" id="btn-ts-inspect">Inspect</button>
        <button class="btn" id="btn-ts-now">Now</button>
      </div>
      <div id="ts-result"></div>
    </div>

    <div class="card">
      <div class="card-title">
        <span>UUID v4 Generator</span>
        <button class="btn btn-primary btn-xs" id="btn-uuid-gen">Generate UUID</button>
      </div>
      <div id="uuid-result" class="muted">Click Generate UUID to create a cryptographic v4 UUID.</div>
    </div>
  </section>

  <!-- TAB 5: LIVE CATCHER (FREE 24H + OPTIONAL PRO) -->
  <section id="panel-catcher" class="panel">
    <div class="card">
      <div class="card-title">
        <span>Instant Public Webhook URL</span>
        <span class="pill pill-ok">Free · No Key</span>
      </div>
      <div class="muted">
        Create a free public HTTPS URL on MCP Watch Cloud to capture real Stripe, GitHub, Slack &amp; Svix webhooks and replay them directly to localhost.
      </div>
      <div class="actions">
        <button class="btn btn-primary" id="btn-catcher-create-free" type="button">Create Free 24h Webhook URL</button>
      </div>
      <div id="catcher-free-status"></div>
      <div id="catcher-active-bin"></div>
    </div>

    <div class="card">
      <div class="card-title">
        <span>Incoming Requests &amp; Localhost Replay</span>
        <span class="pill pill-info" id="catcher-event-count">0 events</span>
      </div>
      <label for="catcher-replay-url">Replay Target URL (preserves method, signature headers &amp; exact raw body)</label>
      <input id="catcher-replay-url" type="text" value="http://localhost:3000/webhook" placeholder="http://localhost:3000/webhook" />
      <div class="actions">
        <button class="btn btn-primary" id="btn-catcher-refresh" type="button">Refresh Requests</button>
        <button class="btn" id="btn-catcher-poll" type="button">Start Auto-Poll (5s)</button>
      </div>
      <div id="catcher-events-status"></div>
      <div id="catcher-events-list" class="muted mt-8">
        Create a free 24h webhook URL above (or select a Pro bin below) to start inspecting incoming webhooks.
      </div>
    </div>

    <div class="card">
      <div class="card-title">
        <span>Optional Pro Permanent Bins</span>
        <span class="pill pill-info">$2/7d · $5/30d · No KYC</span>
      </div>
      <div class="muted">
        Optional upgrade via MCP Watch Cloud ($2/7d, $5/30d, or $12/90d USDC, zero signup/KYC): 7-day permanent bins, up to 200 events, and optional Discord/Slack forwarding.
      </div>
      <label for="catcher-pro-key">MCP Watch Cloud API Key (mcpw_...)</label>
      <input id="catcher-pro-key" type="password" placeholder="mcpw_..." />
      <div class="actions">
        <button class="btn" id="btn-catcher-save-key" type="button">Save Key</button>
        <button class="btn" id="btn-catcher-list-pro" type="button">Load Pro Bins</button>
        <button class="btn" id="btn-catcher-clear-key" type="button">Clear Key</button>
        <button class="btn" id="btn-catcher-open-pro" type="button">Open Web Checkout</button>
      </div>
      <div id="pro-active-badge" class="hidden"></div>
      <details id="pro-checkout-details" class="checkout-details">
        <summary class="checkout-summary">Get Pro Key ($2/7d · $5/30d · $12/90d USDC) — In-IDE 2-Step Checkout</summary>
        <div class="checkout-body">
          <div class="grid-2">
            <div>
              <label for="pro-checkout-chain">Chain</label>
              <select id="pro-checkout-chain">
                <option value="base">Base USDC</option>
                <option value="arbitrum">Arbitrum USDC</option>
                <option value="solana">Solana USDC</option>
              </select>
            </div>
            <div>
              <label for="pro-checkout-plan">Plan</label>
              <select id="pro-checkout-plan">
                <option value="7d">$2 / 7d Sprint</option>
                <option value="30d" selected>$5 / 30d Pro</option>
                <option value="90d">$12 / 90d Pro</option>
              </select>
            </div>
          </div>
          <label for="pro-checkout-payer">Optional Sender Wallet Address</label>
          <input id="pro-checkout-payer" type="text" placeholder="Optional 0x... (Base/Arbitrum) or Base58 (Solana)" />
          <div class="actions">
            <button class="btn btn-primary" id="btn-pro-quote" type="button">1. Generate Exact USDC Amount</button>
            <button class="btn btn-xs hidden" id="btn-pro-clear-quote" type="button">New Quote</button>
          </div>
          <div id="pro-quote-status"></div>
          <div id="pro-quote-box" class="quote-box hidden">
            <div class="quote-row">
              <span class="quote-amount" id="pro-quote-amount"></span>
              <button class="btn btn-xs" id="btn-pro-copy-amount" type="button">Copy Amount</button>
            </div>
            <div class="quote-row mt-8">
              <span class="muted" id="pro-quote-chain-label">Receiver Address</span>
              <button class="btn btn-xs" id="btn-pro-copy-receiver" type="button">Copy Receiver</button>
            </div>
            <div class="quote-addr" id="pro-quote-receiver"></div>
            <div class="quote-note" id="pro-quote-expiry">Send the exact 6-decimal amount to cryptographically bind your session.</div>
            <div class="actions mt-8">
              <button class="btn btn-primary" id="btn-pro-pay-wallet" type="button">Pay Exact USDC in Browser Wallet →</button>
            </div>
            <label for="pro-checkout-tx">Transaction Hash / Signature</label>
            <input id="pro-checkout-tx" type="text" placeholder="0x... (Base/Arbitrum txHash) or Solana signature" />
            <div class="actions">
              <button class="btn btn-primary" id="btn-pro-activate" type="button">2. Verify &amp; Auto-Activate Key</button>
            </div>
            <div id="pro-activate-status"></div>
          </div>
        </div>
      </details>
      <label for="catcher-pro-name">Pro Bin Name (optional)</label>
      <input id="catcher-pro-name" type="text" placeholder="stripe-dev-hooks" />
      <label for="catcher-pro-forward">Discord / Slack Forwarding URL (optional)</label>
      <input id="catcher-pro-forward" type="text" placeholder="https://discord.com/api/webhooks/..." />
      <div class="actions">
        <button class="btn btn-primary" id="btn-catcher-create-pro" type="button">Create Pro Permanent Bin</button>
      </div>
      <div id="catcher-pro-status"></div>
      <div id="catcher-pro-bins"></div>
    </div>
  </section>

  <footer class="footer">
    <span>Zero-dep local crypto</span>
    <div class="footer-links">
      <button class="link-btn" id="link-mcp-watch" type="button">Moni Watch Cloud</button>
      <span>·</span>
      <button class="link-btn" id="link-moni-tools" type="button">Moni DevTools</button>
      <span>·</span>
      <button class="link-btn" id="link-moni-dev-utils" type="button">Dev Utils</button>
      <span>·</span>
      <button class="link-btn" id="link-moni-hub" type="button">Ecosystem Hub</button>
      <span>·</span>
      <button class="link-btn" id="link-sharp-perps" type="button">Sharp Perps</button>
      <span>·</span>
      <button class="link-btn" id="link-copy-whales" type="button">Copy Whales</button>
      <span>·</span>
      <button class="link-btn" id="link-moni-swap" type="button">Rug-Shield</button>
      <span>·</span>
      <button class="link-btn" id="link-agent-route" type="button">AgentRoute</button>
      <span>·</span>
      <button class="link-btn" id="link-hf" type="button">HF Spaces</button>
    </div>
  </footer>

  <script nonce="${nonce}">
    (function () {
      const vscode = acquireVsCodeApi();
      const PROVIDERS = ${providersJson};
      const LINKS = ${linksJson};
      const WATCH_CLOUD_PRO_URL = ${JSON.stringify(WATCH_CLOUD_PRO_URL).replace(/</g, "\\u003c")};
      const SAMPLES = ${samplesJson};

      function $(id) { return document.getElementById(id); }

      function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
      }

      function copyBtn(label, text) {
        const b = el("button", "btn btn-xs", label);
        b.type = "button";
        b.addEventListener("click", () => {
          vscode.postMessage({ type: "copy", text: String(text ?? "") });
        });
        return b;
      }

      function renderAlert(container, level, message) {
        container.replaceChildren(el("div", "alert alert-" + level, message));
      }

      function isSafeExternalUrl(raw) {
        if (typeof raw !== "string") return false;
        const trimmed = raw.trim();
        if (!trimmed) return false;
        try {
          const parsed = new URL(trimmed);
          return parsed.protocol === "https:" && Boolean(parsed.hostname);
        } catch {
          return false;
        }
      }

      function openSafeExternal(rawUrl) {
        if (!isSafeExternalUrl(rawUrl)) return;
        const parsed = new URL(rawUrl.trim());
        vscode.postMessage({ type: "openExternal", url: parsed.toString() });
      }

      function activateTab(tabName) {
        document.querySelectorAll(".tab-btn").forEach((btn) => {
          const active = btn.dataset.tab === tabName;
          btn.classList.toggle("active", active);
          btn.setAttribute("aria-selected", active ? "true" : "false");
        });
        document.querySelectorAll(".panel").forEach((panel) => {
          panel.classList.toggle("active", panel.id === "panel-" + tabName);
        });
      }

      document.querySelectorAll(".tab-btn").forEach((btn) => {
        btn.addEventListener("click", () => activateTab(btn.dataset.tab));
      });

      // Populate provider dropdowns
      const whProviderSel = $("wh-provider");
      const sendProviderSel = $("send-provider");
      PROVIDERS.forEach((p) => {
        const opt1 = document.createElement("option");
        opt1.value = p.id;
        opt1.textContent = p.label;
        whProviderSel.appendChild(opt1);

        const opt2 = document.createElement("option");
        opt2.value = p.id;
        opt2.textContent = p.label;
        sendProviderSel.appendChild(opt2);
      });
      const noneOpt = document.createElement("option");
      noneOpt.value = "none";
      noneOpt.textContent = "Unsigned (no signature header)";
      sendProviderSel.appendChild(noneOpt);

      function updateWebhookFields() {
        const id = whProviderSel.value;
        const meta = PROVIDERS.find((p) => p.id === id) || PROVIDERS[0];
        $("wh-ts-row").classList.toggle("hidden", !meta.usesTimestamp);
        $("wh-id-row").classList.toggle("hidden", !meta.usesWebhookId);
        $("wh-generic-opts").classList.toggle("hidden", id !== "generic");
      }

      whProviderSel.addEventListener("change", () => {
        updateWebhookFields();
      });
      updateWebhookFields();
      $("wh-body").value = PROVIDERS[0].sampleBody;

      // JWT sample buttons
      $("btn-jwt-sample-active").addEventListener("click", () => {
        $("jwt-input").value = SAMPLES.active;
        $("jwt-secret").value = SAMPLES.secret;
        vscode.postMessage({
          type: "verifyJwt",
          token: SAMPLES.active,
          secret: SAMPLES.secret,
          ignoreExpiration: $("jwt-ignore-exp").checked
        });
      });
      $("btn-jwt-sample-expired").addEventListener("click", () => {
        $("jwt-input").value = SAMPLES.expired;
        $("jwt-secret").value = SAMPLES.secret;
        vscode.postMessage({ type: "decodeJwt", token: SAMPLES.expired });
      });
      $("btn-jwt-sample-none").addEventListener("click", () => {
        $("jwt-input").value = SAMPLES.algNone;
        $("jwt-secret").value = "";
        vscode.postMessage({ type: "decodeJwt", token: SAMPLES.algNone });
      });

      $("btn-jwt-decode").addEventListener("click", () => {
        vscode.postMessage({ type: "decodeJwt", token: $("jwt-input").value });
      });
      $("btn-jwt-verify").addEventListener("click", () => {
        vscode.postMessage({
          type: "verifyJwt",
          token: $("jwt-input").value,
          secret: $("jwt-secret").value,
          ignoreExpiration: $("jwt-ignore-exp").checked
        });
      });
      $("btn-jwt-clear").addEventListener("click", () => {
        $("jwt-input").value = "";
        $("jwt-result").replaceChildren();
      });

      $("btn-jwt-add-exp").addEventListener("click", () => {
        try {
          const obj = JSON.parse($("jwt-sign-payload").value || "{}");
          const now = Math.floor(Date.now() / 1000);
          obj.iat = now;
          obj.exp = now + 3600;
          $("jwt-sign-payload").value = JSON.stringify(obj, null, 2);
        } catch {
          renderAlert($("jwt-sign-result"), "critical", "Payload must be valid JSON before adding iat/exp.");
        }
      });

      $("btn-jwt-sign").addEventListener("click", () => {
        vscode.postMessage({
          type: "signJwt",
          alg: $("jwt-sign-alg").value,
          payload: $("jwt-sign-payload").value,
          secret: $("jwt-sign-secret").value
        });
      });

      // Webhook signer actions
      $("btn-wh-sample").addEventListener("click", () => {
        const meta = PROVIDERS.find((p) => p.id === whProviderSel.value) || PROVIDERS[0];
        $("wh-body").value = meta.sampleBody;
      });
      $("btn-wh-now").addEventListener("click", () => {
        $("wh-timestamp").value = String(Math.floor(Date.now() / 1000));
      });
      $("btn-wh-new-id").addEventListener("click", () => {
        vscode.postMessage({ type: "generateWebhookId" });
      });
      $("btn-wh-generate").addEventListener("click", () => {
        vscode.postMessage({
          type: "generateWebhook",
          provider: whProviderSel.value,
          body: $("wh-body").value,
          secret: $("wh-secret").value,
          timestamp: $("wh-timestamp").value,
          webhookId: $("wh-id").value,
          algorithm: $("wh-gen-alg").value,
          encoding: $("wh-gen-enc").value,
          headerName: $("wh-gen-header").value,
          prefix: $("wh-gen-prefix").value,
          targetUrl: $("send-url").value
        });
      });
      $("btn-wh-verify").addEventListener("click", () => {
        vscode.postMessage({
          type: "verifyWebhook",
          provider: whProviderSel.value,
          body: $("wh-body").value,
          secret: $("wh-secret").value,
          signature: $("wh-verify-sig").value,
          timestamp: $("wh-timestamp").value,
          webhookId: $("wh-id").value,
          algorithm: $("wh-gen-alg").value,
          encoding: $("wh-gen-enc").value,
          headerName: $("wh-gen-header").value,
          prefix: $("wh-gen-prefix").value,
          toleranceSec: Number($("wh-verify-tol").value || 0)
        });
      });
      $("btn-wh-to-sender").addEventListener("click", () => {
        $("send-provider").value = whProviderSel.value;
        $("send-secret").value = $("wh-secret").value;
        $("send-body").value = $("wh-body").value;
        activateTab("sender");
      });

      // Sender actions
      $("btn-send-webhook").addEventListener("click", () => {
        renderAlert($("send-result"), "info", "Sending signed webhook request...");
        vscode.postMessage({
          type: "sendWebhook",
          url: $("send-url").value,
          method: $("send-method").value,
          provider: $("send-provider").value,
          secret: $("send-secret").value,
          customHeaders: $("send-headers").value,
          body: $("send-body").value
        });
      });

      // Encode & Time utilities
      document.querySelectorAll("[data-enc]").forEach((btn) => {
        btn.addEventListener("click", () => {
          vscode.postMessage({
            type: "encodeTool",
            op: btn.dataset.enc,
            input: $("enc-input").value
          });
        });
      });
      $("btn-ts-inspect").addEventListener("click", () => {
        vscode.postMessage({ type: "inspectTimestamp", input: $("ts-input").value });
      });
      $("btn-ts-now").addEventListener("click", () => {
        $("ts-input").value = "now";
        vscode.postMessage({ type: "inspectTimestamp", input: "now" });
      });
      $("btn-uuid-gen").addEventListener("click", () => {
        vscode.postMessage({ type: "generateUuid" });
      });

      // Subtle optional footer links
      $("link-mcp-watch").addEventListener("click", () => {
        openSafeExternal(LINKS.mcpWatchCloud);
      });
      $("link-moni-tools").addEventListener("click", () => {
        openSafeExternal(LINKS.moniTools);
      });
      $("link-moni-dev-utils").addEventListener("click", () => {
        openSafeExternal(LINKS.moniDevUtils);
      });
      $("link-moni-hub").addEventListener("click", () => {
        openSafeExternal(LINKS.homepage);
      });
      $("link-sharp-perps").addEventListener("click", () => {
        openSafeExternal(LINKS.sharpPerps);
      });
      $("link-copy-whales").addEventListener("click", () => {
        openSafeExternal(LINKS.sharpCopyWhales);
      });
      $("link-moni-swap").addEventListener("click", () => {
        openSafeExternal(LINKS.moniSwap);
      });
      $("link-agent-route").addEventListener("click", () => {
        openSafeExternal(LINKS.agentRoute);
      });
      $("link-hf").addEventListener("click", () => {
        openSafeExternal(LINKS.huggingface);
      });

      // Live Catcher state & controls (Tab 5)
      let catcherActiveBin = null;
      let catcherEvents = [];
      let catcherPollTimer = null;
      let catcherReplayResults = Object.create(null);
      let proPendingCheckout = null;

      function renderProActiveBadge(status) {
        const box = $("pro-active-badge");
        if (!box) return;
        box.replaceChildren();
        if (!status || !status.active) {
          box.classList.add("hidden");
          return;
        }
        const plan = String(status.plan || "Pro");
        const chain = String(status.chain || "usdc");
        const days = Number.isFinite(Number(status.daysRemaining)) ? Number(status.daysRemaining) : 0;
        renderAlert(box, "ok", "Pro Active: " + plan + " (" + chain + ") — " + days + "d left");
        box.classList.remove("hidden");
      }

      function renderProPendingCheckout(intent) {
        proPendingCheckout = intent || null;
        const box = $("pro-quote-box");
        const clearBtn = $("btn-pro-clear-quote");
        if (!intent) {
          box.classList.add("hidden");
          clearBtn.classList.add("hidden");
          return;
        }
        $("pro-checkout-chain").value = intent.chain || "base";
        $("pro-checkout-plan").value = intent.plan || "30d";
        $("pro-quote-amount").textContent = String(intent.exactAmountUsdc || "") + " USDC";
        const chainName = intent.chain === "solana" ? "Solana" : intent.chain === "arbitrum" ? "Arbitrum" : "Base";
        $("pro-quote-chain-label").textContent = chainName + " USDC Receiver";
        $("pro-quote-receiver").textContent = String(intent.receiver || "");
        const expText = intent.expiresAt ? " Expires " + String(intent.expiresAt).slice(11, 19) + " UTC." : "";
        $("pro-quote-expiry").textContent = "Send the exact 6-decimal amount to cryptographically bind your session." + expText;
        box.classList.remove("hidden");
        clearBtn.classList.remove("hidden");
        $("pro-checkout-details").open = true;
      }

      function stopCatcherPolling() {
        if (catcherPollTimer !== null) {
          clearInterval(catcherPollTimer);
          catcherPollTimer = null;
        }
        const pollBtn = $("btn-catcher-poll");
        if (pollBtn) {
          pollBtn.textContent = "Start Auto-Poll (5s)";
        }
      }

      function startCatcherPolling() {
        if (!catcherActiveBin || !catcherActiveBin.id) {
          renderAlert($("catcher-events-status"), "warning", "Create or select a webhook bin before starting Auto-Poll.");
          return;
        }
        stopCatcherPolling();
        $("btn-catcher-poll").textContent = "Stop Auto-Poll (5s)";
        vscode.postMessage({ type: "catcherFetchEvents" });
        catcherPollTimer = setInterval(() => {
          if (!catcherActiveBin || !catcherActiveBin.id) {
            stopCatcherPolling();
            return;
          }
          vscode.postMessage({ type: "catcherFetchEvents" });
        }, 5000);
      }

      function formatHeadersText(event) {
        const hdrs = event && event.headers && typeof event.headers === "object"
          ? event.headers
          : (() => {
              if (event && typeof event.headers_json === "string" && event.headers_json.trim()) {
                try { return JSON.parse(event.headers_json); } catch { return {}; }
              }
              return {};
            })();
        const entries = Object.entries(hdrs);
        if (entries.length === 0) return "(no headers recorded)";
        return entries.map(([k, v]) => k + ": " + String(v ?? "")).join("\\n");
      }

      function tryFormatJsonBody(rawBody) {
        const text = rawBody === undefined || rawBody === null ? "" : String(rawBody);
        if (!text.trim()) return { formatted: "(empty body)", isJson: false };
        try {
          const parsed = JSON.parse(text);
          return { formatted: JSON.stringify(parsed, null, 2), isJson: true };
        } catch {
          return { formatted: text, isJson: false };
        }
      }

      function renderActiveCatcherBin() {
        const root = $("catcher-active-bin");
        if (!catcherActiveBin || !catcherActiveBin.id) {
          root.replaceChildren();
          return;
        }
        const bin = catcherActiveBin;
        const frag = document.createDocumentFragment();
        const box = el("div", "kv-list");
        box.style.marginTop = "8px";

        const urlItem = el("div", "kv-item");
        const urlKey = el("div", "kv-key");
        urlKey.appendChild(el("span", "", bin.name ? "Active URL · " + bin.name : "Active Public Webhook URL"));
        urlKey.appendChild(el("span", "pill " + (bin.isPro ? "pill-info" : "pill-ok"), bin.isPro ? "Pro" : "Free 24h"));
        urlItem.appendChild(urlKey);
        urlItem.appendChild(el("div", "kv-val", bin.hookUrl));
        box.appendChild(urlItem);

        const metaRow = el("div", "row");
        metaRow.style.marginTop = "6px";
        metaRow.appendChild(el("span", "pill pill-info", "ID: " + bin.id));
        if (bin.maxEvents) {
          metaRow.appendChild(el("span", "pill pill-info", "Max " + bin.maxEvents + " events"));
        }
        if (bin.expiresAt) {
          metaRow.appendChild(el("span", "pill pill-warn", "Expires " + String(bin.expiresAt)));
        }
        if (bin.forwardUrl) {
          metaRow.appendChild(el("span", "pill pill-ok", "Forwarding On"));
        }

        const actions = el("div", "actions");
        actions.appendChild(copyBtn("Copy URL", bin.hookUrl));

        const testBtn = el("button", "btn btn-xs", "Test in Send Tab");
        testBtn.type = "button";
        testBtn.addEventListener("click", () => {
          $("send-url").value = bin.hookUrl;
          activateTab("sender");
        });
        actions.appendChild(testBtn);

        const delBtn = el("button", "btn btn-xs btn-danger", "Delete Bin");
        delBtn.type = "button";
        delBtn.addEventListener("click", () => {
          stopCatcherPolling();
          vscode.postMessage({
            type: "catcherDeleteBin",
            binId: bin.id,
            secretToken: bin.secretToken,
            usePro: Boolean(bin.isPro),
            scope: "free"
          });
        });
        actions.appendChild(delBtn);

        frag.appendChild(box);
        frag.appendChild(metaRow);
        frag.appendChild(actions);
        root.replaceChildren(frag);
      }

      function renderReplayFeedback(container, result) {
        if (!result) {
          container.replaceChildren();
          return;
        }
        const frag = document.createDocumentFragment();
        if (result.error) {
          frag.appendChild(
            el("div", "alert alert-critical", "Replay Error" + (result.latencyMs ? " (" + result.latencyMs + " ms)" : "") + ": " + result.error)
          );
        } else {
          const row = el("div", "row");
          row.style.marginTop = "6px";
          row.appendChild(
            el(
              "span",
              "pill " + (result.ok ? "pill-ok" : "pill-err"),
              "Replay HTTP " + result.status + (result.statusText ? " " + result.statusText : "")
            )
          );
          row.appendChild(el("span", "pill pill-info", result.latencyMs + " ms"));
          row.appendChild(el("span", "pill pill-info", result.url));
          frag.appendChild(row);

          const replayedKeys = Object.keys(result.replayedHeaders || {});
          if (replayedKeys.length > 0) {
            const lbl = el("div", "sub-label");
            lbl.appendChild(el("span", "", "Replayed Safe Headers (" + replayedKeys.length + ")"));
            frag.appendChild(lbl);
            const hdrText = Object.entries(result.replayedHeaders)
              .map(([k, v]) => k + ": " + v)
              .join("\\n");
            frag.appendChild(el("pre", "code-box", hdrText));
          }

          const respLbl = el("div", "sub-label");
          respLbl.appendChild(el("span", "", "Local Server Response" + (result.truncated ? " (truncated)" : "")));
          frag.appendChild(respLbl);
          frag.appendChild(el("pre", "code-box", result.responseBodyPreview || "(empty response body)"));
        }
        container.replaceChildren(frag);
      }

      function renderCatcherEvents(events) {
        catcherEvents = Array.isArray(events) ? events : [];
        $("catcher-event-count").textContent = catcherEvents.length + (catcherEvents.length === 1 ? " event" : " events");
        const list = $("catcher-events-list");

        if (catcherEvents.length === 0) {
          list.replaceChildren(
            el(
              "div",
              "muted",
              catcherActiveBin
                ? "No incoming requests yet. Send a webhook to your public URL above, then click Refresh Requests."
                : "Create a free 24h webhook URL above (or select a Pro bin below) to start inspecting incoming webhooks."
            )
          );
          return;
        }

        const frag = document.createDocumentFragment();
        catcherEvents.forEach((ev, idx) => {
          const eventKey = String(ev.id || ("ev-" + idx));
          const card = el("div", "event-card");

          const meta = el("div", "event-meta");
          const left = el("div", "row");
          left.appendChild(el("span", "pill pill-ok", String(ev.method || "POST").toUpperCase()));
          const pathText = (ev.path || "/") + (ev.query_string ? (String(ev.query_string).startsWith("?") ? ev.query_string : "?" + ev.query_string) : "");
          left.appendChild(el("span", "event-path", pathText));
          meta.appendChild(left);

          const right = el("div", "row");
          if (ev.body_bytes !== undefined && ev.body_bytes !== null) {
            right.appendChild(el("span", "pill pill-info", String(ev.body_bytes) + " B"));
          }
          if (ev.country) {
            right.appendChild(el("span", "pill pill-info", String(ev.country)));
          }
          if (ev.received_at) {
            right.appendChild(el("span", "muted", String(ev.received_at)));
          }
          meta.appendChild(right);
          card.appendChild(meta);

          const headersText = formatHeadersText(ev);
          const rawBody = ev.body === undefined || ev.body === null ? "" : String(ev.body);
          const bodyInfo = tryFormatJsonBody(rawBody);

          const actionRow = el("div", "actions");
          const replayBtn = el("button", "btn btn-primary btn-xs", "Replay to Localhost");
          replayBtn.type = "button";
          replayBtn.addEventListener("click", () => {
            const targetUrl = $("catcher-replay-url").value.trim() || "http://localhost:3000/webhook";
            replayOut.replaceChildren(el("div", "alert alert-info", "Replaying to " + targetUrl + "..."));
            vscode.postMessage({
              type: "catcherReplayEvent",
              targetUrl,
              eventKey,
              event: ev
            });
          });
          actionRow.appendChild(replayBtn);
          actionRow.appendChild(copyBtn("Copy Body", rawBody));
          actionRow.appendChild(copyBtn("Copy Headers", headersText));
          card.appendChild(actionRow);

          const hdrLabel = el("div", "sub-label");
          hdrLabel.appendChild(el("span", "", "Captured Headers"));
          card.appendChild(hdrLabel);
          card.appendChild(el("pre", "code-box", headersText));

          let showPretty = bodyInfo.isJson;
          const bodyLabel = el("div", "sub-label");
          bodyLabel.appendChild(el("span", "", bodyInfo.isJson ? "Body (Formatted JSON)" : "Raw Body"));
          const bodyPre = el("pre", "code-box", showPretty ? bodyInfo.formatted : (rawBody || "(empty body)"));
          if (bodyInfo.isJson) {
            const toggleBtn = el("button", "btn btn-xs", "Show Raw");
            toggleBtn.type = "button";
            toggleBtn.addEventListener("click", () => {
              showPretty = !showPretty;
              bodyPre.textContent = showPretty ? bodyInfo.formatted : (rawBody || "(empty body)");
              toggleBtn.textContent = showPretty ? "Show Raw" : "Format JSON";
            });
            bodyLabel.appendChild(toggleBtn);
          }
          card.appendChild(bodyLabel);
          card.appendChild(bodyPre);

          const replayOut = el("div", "");
          if (catcherReplayResults[eventKey]) {
            renderReplayFeedback(replayOut, catcherReplayResults[eventKey]);
          }
          card.appendChild(replayOut);
          frag.appendChild(card);
        });
        list.replaceChildren(frag);
      }

      function renderProBinsList(bins) {
        const root = $("catcher-pro-bins");
        const arr = Array.isArray(bins) ? bins : [];
        if (arr.length === 0) {
          root.replaceChildren(el("div", "muted", "No Pro bins found for this key yet. Create one above."));
          return;
        }
        const frag = document.createDocumentFragment();
        arr.forEach((bin) => {
          const item = el("div", "pro-bin-item");
          const top = el("div", "kv-key");
          top.appendChild(el("span", "", bin.name ? bin.name + " (" + bin.id + ")" : bin.id));
          if (bin.eventCount !== null && bin.eventCount !== undefined) {
            top.appendChild(el("span", "pill pill-info", String(bin.eventCount) + " events"));
          }
          item.appendChild(top);
          item.appendChild(el("div", "kv-val", bin.hookUrl));
          if (bin.forwardUrl) {
            item.appendChild(el("div", "muted", "Forwards to: " + bin.forwardUrl));
          }
          const actions = el("div", "actions");
          const inspectBtn = el("button", "btn btn-primary btn-xs", "Inspect");
          inspectBtn.type = "button";
          inspectBtn.addEventListener("click", () => {
            vscode.postMessage({ type: "catcherSelectBin", bin });
          });
          actions.appendChild(inspectBtn);
          actions.appendChild(copyBtn("Copy URL", bin.hookUrl));
          const delBtn = el("button", "btn btn-xs btn-danger", "Delete");
          delBtn.type = "button";
          delBtn.addEventListener("click", () => {
            vscode.postMessage({
              type: "catcherDeleteBin",
              binId: bin.id,
              secretToken: bin.secretToken,
              usePro: true,
              scope: "pro"
            });
          });
          actions.appendChild(delBtn);
          item.appendChild(actions);
          frag.appendChild(item);
        });
        root.replaceChildren(frag);
      }

      $("btn-catcher-create-free").addEventListener("click", () => {
        stopCatcherPolling();
        renderAlert($("catcher-free-status"), "info", "Creating free 24h public webhook URL...");
        vscode.postMessage({ type: "catcherCreateBin", usePro: false });
      });

      $("btn-catcher-refresh").addEventListener("click", () => {
        if (!catcherActiveBin || !catcherActiveBin.id) {
          renderAlert($("catcher-events-status"), "warning", "Create a free 24h webhook URL first.");
          return;
        }
        renderAlert($("catcher-events-status"), "info", "Fetching incoming requests...");
        vscode.postMessage({ type: "catcherFetchEvents" });
      });

      $("btn-catcher-poll").addEventListener("click", () => {
        if (catcherPollTimer !== null) {
          stopCatcherPolling();
          renderAlert($("catcher-events-status"), "info", "Auto-poll stopped.");
        } else {
          startCatcherPolling();
        }
      });

      $("btn-catcher-save-key").addEventListener("click", () => {
        vscode.postMessage({ type: "catcherSaveProKey", apiKey: $("catcher-pro-key").value });
      });

      $("btn-catcher-clear-key").addEventListener("click", () => {
        $("catcher-pro-key").value = "";
        $("catcher-pro-bins").replaceChildren();
        vscode.postMessage({ type: "catcherClearProKey" });
      });

      $("btn-catcher-list-pro").addEventListener("click", () => {
        renderAlert($("catcher-pro-status"), "info", "Loading Pro bins...");
        vscode.postMessage({ type: "catcherListProBins", apiKey: $("catcher-pro-key").value });
      });

      $("btn-catcher-create-pro").addEventListener("click", () => {
        stopCatcherPolling();
        renderAlert($("catcher-pro-status"), "info", "Creating Pro permanent bin...");
        vscode.postMessage({
          type: "catcherCreateBin",
          usePro: true,
          apiKey: $("catcher-pro-key").value,
          name: $("catcher-pro-name").value,
          forwardUrl: $("catcher-pro-forward").value
        });
      });

      $("btn-catcher-open-pro").addEventListener("click", () => {
        openSafeExternal(WATCH_CLOUD_PRO_URL);
      });

      $("btn-pro-quote").addEventListener("click", () => {
        $("btn-pro-quote").disabled = true;
        renderAlert($("pro-quote-status"), "info", "Generating bound 6-decimal USDC quote...");
        vscode.postMessage({
          type: "proCheckout",
          chain: $("pro-checkout-chain").value,
          plan: $("pro-checkout-plan").value,
          payerAddress: $("pro-checkout-payer").value.trim()
        });
      });

      $("btn-pro-clear-quote").addEventListener("click", () => {
        $("pro-checkout-tx").value = "";
        $("pro-quote-status").replaceChildren();
        $("pro-activate-status").replaceChildren();
        renderProPendingCheckout(null);
        vscode.postMessage({ type: "proClearCheckout" });
      });

      $("btn-pro-copy-amount").addEventListener("click", () => {
        if (proPendingCheckout && proPendingCheckout.exactAmountUsdc) {
          vscode.postMessage({ type: "copyText", text: String(proPendingCheckout.exactAmountUsdc) });
        }
      });

      $("btn-pro-pay-wallet").addEventListener("click", () => {
        const c = proPendingCheckout;
        if (!c || !c.receiver) return;
        const micros = c.exactAmountMicros || Math.round(Number(c.exactAmountUsdc || 0) * 1e6);
        const qs = new URLSearchParams({
          payChain: String(c.chain || "base"),
          payMicros: String(micros),
          payTo: String(c.receiver),
          payAmount: String(c.exactAmountUsdc || ""),
          payPlan: String(c.plan || "30d"),
          payIntent: String(c.intentId || "ide_handoff")
        });
        openSafeExternal("https://monitor.monis.dpdns.org/?" + qs.toString());
      });

      $("btn-pro-copy-receiver").addEventListener("click", () => {
        if (proPendingCheckout && proPendingCheckout.receiver) {
          vscode.postMessage({ type: "copyText", text: String(proPendingCheckout.receiver) });
        }
      });

      $("btn-pro-activate").addEventListener("click", () => {
        const txHash = $("pro-checkout-tx").value.trim();
        if (!txHash) {
          renderAlert($("pro-activate-status"), "critical", "Paste your on-chain txHash / transaction signature.");
          return;
        }
        $("btn-pro-activate").disabled = true;
        renderAlert($("pro-activate-status"), "info", "Verifying on-chain USDC transfer...");
        vscode.postMessage({
          type: "proActivate",
          intentId: proPendingCheckout ? proPendingCheckout.intentId : "",
          txHash
        });
      });

      function renderJwtDecoded(decoded, verifyData) {
        const root = $("jwt-result");
        const frag = document.createDocumentFragment();

        if (verifyData) {
          const banner = el(
            "div",
            "alert " + (verifyData.valid ? "alert-ok" : "alert-critical"),
            (verifyData.valid ? "VERIFIED: " : "FAILED: ") + verifyData.reason
          );
          frag.appendChild(banner);
        }

        const badgeRow = el("div", "row");
        badgeRow.style.marginTop = "8px";
        const statusClass =
          decoded.status === "active"
            ? "pill-ok"
            : decoded.status === "expired"
            ? "pill-err"
            : "pill-warn";
        const statusLabel =
          decoded.status === "active"
            ? "ACTIVE"
            : decoded.status === "expired"
            ? "EXPIRED"
            : decoded.status === "not_yet_valid"
            ? "NOT YET VALID"
            : "NO EXP";
        badgeRow.appendChild(el("span", "pill " + statusClass, statusLabel));
        badgeRow.appendChild(
          el(
            "span",
            "pill " + (decoded.algFamily === "none" || decoded.algFamily === "missing" ? "pill-err" : "pill-info"),
            "alg: " + (decoded.alg || "missing")
          )
        );
        badgeRow.appendChild(el("span", "pill pill-info", decoded.algFamily));
        frag.appendChild(badgeRow);

        // Claims timestamps
        const claimsList = el("div", "kv-list");
        ["iat", "nbf", "exp"].forEach((key) => {
          const c = decoded.claims && decoded.claims[key];
          if (c) {
            const item = el("div", "kv-item");
            item.appendChild(el("div", "kv-key", key.toUpperCase() + " (" + c.epochSeconds + ")"));
            item.appendChild(el("div", "kv-val", c.isoUtc + " · " + c.relative));
            claimsList.appendChild(item);
          }
        });
        if (claimsList.childNodes.length > 0) frag.appendChild(claimsList);

        // Warnings
        (decoded.warnings || []).forEach((w) => {
          const cls = w.severity === "critical" ? "alert-critical" : w.severity === "warning" ? "alert-warning" : "alert-info";
          frag.appendChild(el("div", "alert " + cls, "[" + w.code + "] " + w.message));
        });

        // Header JSON
        const hdrTitle = el("div", "card-title");
        hdrTitle.style.marginTop = "8px";
        hdrTitle.appendChild(el("span", "", "Header"));
        const hdrStr = JSON.stringify(decoded.header, null, 2);
        hdrTitle.appendChild(copyBtn("Copy", hdrStr));
        frag.appendChild(hdrTitle);
        frag.appendChild(el("pre", "code-box", hdrStr));

        // Payload JSON
        const payTitle = el("div", "card-title");
        payTitle.style.marginTop = "8px";
        payTitle.appendChild(el("span", "", "Payload"));
        const payStr = JSON.stringify(decoded.payload, null, 2);
        payTitle.appendChild(copyBtn("Copy", payStr));
        frag.appendChild(payTitle);
        frag.appendChild(el("pre", "code-box", payStr));

        root.replaceChildren(frag);
      }

      function renderJwtSigned(data) {
        const root = $("jwt-sign-result");
        const frag = document.createDocumentFragment();
        frag.appendChild(el("div", "alert alert-ok", "Signed " + data.alg + " JWT successfully."));
        frag.appendChild(el("pre", "code-box", data.token));
        const actions = el("div", "actions");
        actions.appendChild(copyBtn("Copy Token", data.token));
        const loadBtn = el("button", "btn btn-xs", "Inspect Above");
        loadBtn.addEventListener("click", () => {
          $("jwt-input").value = data.token;
          $("jwt-secret").value = $("jwt-sign-secret").value;
          vscode.postMessage({
            type: "verifyJwt",
            token: data.token,
            secret: $("jwt-sign-secret").value,
            ignoreExpiration: $("jwt-ignore-exp").checked
          });
        });
        actions.appendChild(loadBtn);
        frag.appendChild(actions);
        root.replaceChildren(frag);
      }

      function renderWebhookGenerated(data) {
        if (data.timestamp !== null && data.timestamp !== undefined) {
          $("wh-timestamp").value = String(data.timestamp);
        }
        if (data.webhookId) {
          $("wh-id").value = data.webhookId;
        }
        $("wh-verify-sig").value = data.signature;

        const root = $("wh-gen-result");
        const frag = document.createDocumentFragment();
        const kvList = el("div", "kv-list");
        Object.entries(data.headers || {}).forEach(([k, v]) => {
          const item = el("div", "kv-item");
          const keyRow = el("div", "kv-key");
          keyRow.appendChild(el("span", "", k));
          keyRow.appendChild(copyBtn("Copy", v));
          item.appendChild(keyRow);
          item.appendChild(el("div", "kv-val", v));
          kvList.appendChild(item);
        });
        frag.appendChild(kvList);

        const allHeadersText = Object.entries(data.headers || {})
          .map(([k, v]) => k + ": " + v)
          .join("\\n");
        const actions = el("div", "actions");
        actions.appendChild(copyBtn("Copy Signature", data.signature));
        actions.appendChild(copyBtn("Copy Headers", allHeadersText));
        actions.appendChild(copyBtn("Copy curl", data.curlSnippet));
        frag.appendChild(actions);

        root.replaceChildren(frag);
      }

      function renderWebhookVerified(data) {
        const root = $("wh-verify-result");
        const frag = document.createDocumentFragment();
        frag.appendChild(
          el(
            "div",
            "alert " + (data.valid ? "alert-ok" : "alert-critical"),
            (data.valid ? "VALID: " : "INVALID: ") + data.reason
          )
        );
        const kv = el("div", "kv-list");
        if (data.expectedSignature) {
          const item = el("div", "kv-item");
          item.appendChild(el("div", "kv-key", "Expected (" + data.headerName + ")"));
          item.appendChild(el("div", "kv-val", data.expectedSignature));
          kv.appendChild(item);
        }
        if (data.deltaSeconds !== null && data.deltaSeconds !== undefined) {
          const item = el("div", "kv-item");
          item.appendChild(el("div", "kv-key", "Timestamp Drift"));
          item.appendChild(el("div", "kv-val", data.deltaSeconds + "s (" + (data.timestampValid ? "within window" : "outside window") + ")"));
          kv.appendChild(item);
        }
        if (kv.childNodes.length > 0) frag.appendChild(kv);
        root.replaceChildren(frag);
      }

      function renderSendResult(data) {
        const root = $("send-result");
        const frag = document.createDocumentFragment();
        if (data.error) {
          frag.appendChild(
            el("div", "alert alert-critical", "Request Error (" + data.latencyMs + " ms): " + data.error)
          );
        } else {
          const badgeRow = el("div", "row");
          badgeRow.style.marginTop = "8px";
          badgeRow.appendChild(
            el(
              "span",
              "pill " + (data.ok ? "pill-ok" : "pill-err"),
              "HTTP " + data.status + (data.statusText ? " " + data.statusText : "")
            )
          );
          badgeRow.appendChild(el("span", "pill pill-info", data.latencyMs + " ms"));
          badgeRow.appendChild(el("span", "pill pill-info", data.responseBytes + " B"));
          frag.appendChild(badgeRow);
        }

        if (data.signatureResult && data.signatureResult.headers) {
          const sigTitle = el("div", "card-title");
          sigTitle.style.marginTop = "8px";
          sigTitle.appendChild(el("span", "", "Sent Signature Headers"));
          frag.appendChild(sigTitle);
          const hdrText = Object.entries(data.signatureResult.headers)
            .map(([k, v]) => k + ": " + v)
            .join("\\n");
          frag.appendChild(el("pre", "code-box", hdrText));
        }

        if (!data.error) {
          const respHdrEntries = Object.entries(data.responseHeaders || {});
          if (respHdrEntries.length > 0) {
            const rhTitle = el("div", "card-title");
            rhTitle.style.marginTop = "8px";
            rhTitle.appendChild(el("span", "", "Response Headers"));
            frag.appendChild(rhTitle);
            frag.appendChild(
              el(
                "pre",
                "code-box",
                respHdrEntries.map(([k, v]) => k + ": " + v).join("\\n")
              )
            );
          }
          const bodyTitle = el("div", "card-title");
          bodyTitle.style.marginTop = "8px";
          bodyTitle.appendChild(el("span", "", data.truncated ? "Response Body (truncated)" : "Response Body"));
          bodyTitle.appendChild(copyBtn("Copy", data.responseBodyPreview || ""));
          frag.appendChild(bodyTitle);
          frag.appendChild(el("pre", "code-box", data.responseBodyPreview || "(empty response body)"));
        }

        root.replaceChildren(frag);
      }

      window.addEventListener("message", (event) => {
        const msg = event.data;
        if (!msg || typeof msg !== "object") return;

        if (msg.type === "activateTab" && msg.tab) {
          activateTab(msg.tab);
          return;
        }
        if (msg.type === "jwtDecoded") {
          if (msg.input !== undefined) $("jwt-input").value = msg.input;
          renderJwtDecoded(msg.data, null);
          return;
        }
        if (msg.type === "jwtVerified") {
          if (msg.input !== undefined) $("jwt-input").value = msg.input;
          renderJwtDecoded(msg.data.decoded, msg.data);
          return;
        }
        if (msg.type === "jwtError") {
          renderAlert($("jwt-result"), "critical", msg.error);
          return;
        }
        if (msg.type === "jwtSigned") {
          renderJwtSigned(msg.data);
          return;
        }
        if (msg.type === "jwtSignError") {
          renderAlert($("jwt-sign-result"), "critical", msg.error);
          return;
        }
        if (msg.type === "webhookIdGenerated") {
          $("wh-id").value = msg.webhookId;
          return;
        }
        if (msg.type === "webhookGenerated") {
          if (msg.provider) {
            whProviderSel.value = msg.provider;
            updateWebhookFields();
          }
          if (msg.body !== undefined) $("wh-body").value = msg.body;
          if (msg.secret !== undefined) $("wh-secret").value = msg.secret;
          renderWebhookGenerated(msg.data);
          return;
        }
        if (msg.type === "webhookError") {
          renderAlert($("wh-gen-result"), "critical", msg.error);
          return;
        }
        if (msg.type === "webhookVerified") {
          if (msg.provider) {
            whProviderSel.value = msg.provider;
            updateWebhookFields();
          }
          if (msg.body !== undefined) $("wh-body").value = msg.body;
          if (msg.signature !== undefined) $("wh-verify-sig").value = msg.signature;
          renderWebhookVerified(msg.data);
          return;
        }
        if (msg.type === "webhookVerifyError") {
          renderAlert($("wh-verify-result"), "critical", msg.error);
          return;
        }
        if (msg.type === "webhookSent") {
          renderSendResult(msg.data);
          return;
        }
        if (msg.type === "webhookSendError") {
          renderAlert($("send-result"), "critical", msg.error);
          return;
        }
        if (msg.type === "encodeResult") {
          const frag = document.createDocumentFragment();
          const title = el("div", "card-title");
          title.style.marginTop = "8px";
          title.appendChild(el("span", "", msg.label));
          title.appendChild(copyBtn("Copy", msg.output));
          frag.appendChild(title);
          frag.appendChild(el("pre", "code-box", msg.output));
          $("enc-result").replaceChildren(frag);
          return;
        }
        if (msg.type === "encodeError") {
          renderAlert($("enc-result"), "critical", msg.error);
          return;
        }
        if (msg.type === "timestampResult") {
          const d = msg.data;
          const list = el("div", "kv-list");
          [
            ["Unix Seconds", String(d.epochSeconds)],
            ["Unix Milliseconds", String(d.epochMs)],
            ["ISO-8601 (UTC)", d.isoUtc],
            ["RFC 2822 (UTC)", d.rfc2822],
            ["Relative", d.relative]
          ].forEach(([k, v]) => {
            const item = el("div", "kv-item");
            const kr = el("div", "kv-key");
            kr.appendChild(el("span", "", k));
            kr.appendChild(copyBtn("Copy", v));
            item.appendChild(kr);
            item.appendChild(el("div", "kv-val", v));
            list.appendChild(item);
          });
          $("ts-result").replaceChildren(list);
          return;
        }
        if (msg.type === "timestampError") {
          renderAlert($("ts-result"), "critical", msg.error);
          return;
        }
        if (msg.type === "uuidResult") {
          const item = el("div", "kv-item");
          const kr = el("div", "kv-key");
          kr.appendChild(el("span", "", "UUID v4"));
          kr.appendChild(copyBtn("Copy", msg.uuid));
          item.appendChild(kr);
          item.appendChild(el("div", "kv-val", msg.uuid));
          $("uuid-result").replaceChildren(item);
          return;
        }
        if (msg.type === "catcherState") {
          catcherActiveBin = msg.activeBin || null;
          if (typeof msg.proApiKey === "string") {
            $("catcher-pro-key").value = msg.proApiKey;
          }
          if (typeof msg.replayUrl === "string" && msg.replayUrl) {
            $("catcher-replay-url").value = msg.replayUrl;
          }
          renderProPendingCheckout(msg.pendingCheckout || null);
          renderActiveCatcherBin();
          renderCatcherEvents(catcherEvents);
          return;
        }
        if (msg.type === "catcherBinCreated") {
          catcherActiveBin = msg.bin || null;
          catcherEvents = [];
          catcherReplayResults = Object.create(null);
          renderActiveCatcherBin();
          renderCatcherEvents([]);
          $("catcher-events-status").replaceChildren();
          const targetStatus = msg.usePro ? $("catcher-pro-status") : $("catcher-free-status");
          renderAlert(targetStatus, "ok", (msg.usePro ? "Pro permanent bin ready: " : "Free 24h webhook URL ready: ") + (catcherActiveBin ? catcherActiveBin.hookUrl : ""));
          if (msg.usePro && $("catcher-pro-key").value.trim()) {
            vscode.postMessage({ type: "catcherListProBins", apiKey: $("catcher-pro-key").value });
          }
          return;
        }
        if (msg.type === "catcherBinSelected") {
          catcherActiveBin = msg.bin || null;
          catcherReplayResults = Object.create(null);
          renderActiveCatcherBin();
          renderAlert($("catcher-free-status"), "ok", "Inspecting bin: " + (catcherActiveBin ? catcherActiveBin.hookUrl : ""));
          return;
        }
        if (msg.type === "catcherEvents") {
          if (msg.bin && msg.bin.id) {
            catcherActiveBin = Object.assign({}, catcherActiveBin || {}, msg.bin);
            renderActiveCatcherBin();
          }
          renderCatcherEvents(msg.events || []);
          const count = Array.isArray(msg.events) ? msg.events.length : 0;
          renderAlert($("catcher-events-status"), "ok", "Synced " + count + (count === 1 ? " request" : " requests") + " at " + (msg.fetchedAt || "just now") + ".");
          return;
        }
        if (msg.type === "catcherEventsError") {
          renderAlert($("catcher-events-status"), "critical", msg.error);
          return;
        }
        if (msg.type === "catcherBinDeleted") {
          if (msg.wasActive || (catcherActiveBin && catcherActiveBin.id === msg.binId)) {
            stopCatcherPolling();
            catcherActiveBin = null;
            catcherEvents = [];
            catcherReplayResults = Object.create(null);
            renderActiveCatcherBin();
            renderCatcherEvents([]);
          }
          const delTarget = msg.scope === "pro" ? $("catcher-pro-status") : $("catcher-free-status");
          renderAlert(delTarget, "info", "Deleted webhook bin " + msg.binId + ".");
          if ($("catcher-pro-key").value.trim()) {
            vscode.postMessage({ type: "catcherListProBins", apiKey: $("catcher-pro-key").value });
          }
          return;
        }
        if (msg.type === "catcherReplayResult") {
          if (msg.eventId !== undefined && msg.eventId !== null) {
            catcherReplayResults[String(msg.eventId)] = msg.data;
            renderCatcherEvents(catcherEvents);
          }
          return;
        }
        if (msg.type === "catcherReplayError") {
          if (msg.eventId !== undefined && msg.eventId !== null) {
            catcherReplayResults[String(msg.eventId)] = { ok: false, error: msg.error, latencyMs: 0 };
            renderCatcherEvents(catcherEvents);
          } else {
            renderAlert($("catcher-events-status"), "critical", msg.error);
          }
          return;
        }
        if (msg.type === "catcherProKeySaved") {
          if (!msg.hasKey) {
            renderProActiveBadge(null);
          }
          renderAlert(
            $("catcher-pro-status"),
            msg.hasKey ? "ok" : "info",
            msg.hasKey ? "Pro API key saved locally in VS Code globalState." : "Pro API key cleared."
          );
          return;
        }
        if (msg.type === "proStatusResult") {
          if (msg.data && msg.data.active) {
            renderProActiveBadge(msg.data);
          } else {
            renderProActiveBadge(null);
          }
          return;
        }
        if (msg.type === "catcherProBins") {
          $("catcher-pro-status").replaceChildren();
          renderProBinsList(msg.bins || []);
          return;
        }
        if (msg.type === "catcherProError") {
          renderAlert($("catcher-pro-status"), "critical", msg.error);
          return;
        }
        if (msg.type === "proCheckoutResult") {
          $("btn-pro-quote").disabled = false;
          if (msg.error) {
            renderAlert($("pro-quote-status"), "critical", msg.error);
            return;
          }
          renderAlert($("pro-quote-status"), "ok", "Exact quote bound & saved locally.");
          renderProPendingCheckout(msg.data);
          return;
        }
        if (msg.type === "proCheckoutCleared") {
          renderProPendingCheckout(null);
          return;
        }
        if (msg.type === "proActivateResult") {
          $("btn-pro-activate").disabled = false;
          if (msg.error) {
            renderAlert($("pro-activate-status"), "critical", msg.error);
            return;
          }
          const act = msg.activated || {};
          if (act.apiKey) {
            $("catcher-pro-key").value = act.apiKey;
          }
          $("pro-checkout-tx").value = "";
          renderProPendingCheckout(null);
          $("pro-checkout-details").open = false;
          renderAlert($("catcher-pro-status"), "ok", "Pro key activated & saved (" + (act.plan || "Pro") + ")!");
          if (Array.isArray(msg.bins)) {
            renderProBinsList(msg.bins);
          }
          return;
        }
        if (msg.type === "catcherError") {
          const target = msg.scope === "pro" ? $("catcher-pro-status") : $("catcher-free-status");
          renderAlert(target, "critical", msg.error);
        }
      });

      // Request persisted Live Catcher state (does not trigger any network calls)
      vscode.postMessage({ type: "catcherInit" });
    })();
  </script>
</body>
</html>`;
}

module.exports = {
  createNonce,
  escapeHtml,
  renderWebviewHtml
};
