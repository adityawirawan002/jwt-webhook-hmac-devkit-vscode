# JWT, Webhook & HMAC Signature DevKit

Zero-dependency local workbench for inspecting JWTs, generating and verifying production webhook signatures, and testing signed webhook endpoints directly inside **VS Code, Cursor, and Windsurf**.

All cryptographic operations run 100% locally via Node.js built-in `node:crypto` with constant-time `crypto.timingSafeEqual` verification—your secrets and tokens never leave your machine unless you explicitly send a test webhook to an endpoint you choose.

## Features

### 1. JWT Decode, Security Audit & HS256 / HS384 / HS512 Signer + Verifier
- **Instant Decoding**: Paste a raw JWT or `Bearer <token>` header to inspect formatted Header & Payload JSON.
- **Expiry & Time Claim Inspector**: Human-readable UTC ISO-8601 timestamps and relative deltas for `iat`, `nbf`, and `exp` with clear `ACTIVE` / `EXPIRED` / `NOT YET VALID` / `NO EXP` status badges.
- **Security Footgun Checks**: Automatically flags `alg: "none"`, missing `alg`, empty signatures, missing `exp`, expired tokens, and distinguishes symmetric (`HS*`) vs asymmetric (`RS*`/`ES*`/`PS*`/`EdDSA`) algorithms.
- **RFC 7515 HMAC Sign & Verify**: Sign and verify `HS256`, `HS384`, and `HS512` tokens locally using `crypto.createHmac` and constant-time comparison.

### 2. Webhook Signature Generator & Constant-Time Verifier (5 Production Formats)
- **GitHub**: `X-Hub-Signature-256: sha256=<hex>`
- **Stripe**: `Stripe-Signature: t=<unix_ts>,v1=<hex>` (supports multi-`v1` key rotation & replay window checks)
- **Slack**: `X-Slack-Signature: v0=<hex>` + `X-Slack-Request-Timestamp` (with replay window checks)
- **Discord / Generic HMAC**: Configurable `SHA-256` / `SHA-512`, `hex` / `base64`, custom header name, and optional prefix
- **Svix / Standard Webhooks**: `webhook-id`, `webhook-timestamp`, and `webhook-signature: v1,<base64>` (supports `whsec_` Base64 secrets and multi-signature headers)
- One-click copy for individual signatures, full headers, and ready-to-run `curl` snippets.

### 3. Send Signed Test Webhook
- Sign and send `POST` / `PUT` / `PATCH` JSON payloads directly to `http://localhost:...` or `https://...` webhook receivers.
- Inspect HTTP status, round-trip latency (`ms`), sent signature headers, response headers, and response body preview.

### 4. Encode & Time Quick Utilities
- **Base64URL**, **Base64**, and **URL** encode / decode.
- **Timestamp Inspector**: Convert Unix seconds, Unix milliseconds, or ISO-8601 strings to UTC ISO, RFC 2822, and relative time.
- **UUID v4 Generator**: Cryptographic `crypto.randomUUID()` with one-click copy.

### 5. Live Catcher — Free Public HTTPS Webhook URL & 1-Click Localhost Replay
- **100% Free 24h Webhook URL (Zero Signup, Zero API Key)**: Create an instant public `https://monitor.monis.dpdns.org/hook/<id>` endpoint directly inside your sidebar (persisted in `globalState`).
- **Live Request Inspector**: Refresh or toggle 5-second Auto-Poll to inspect captured HTTP methods, paths, query strings, raw headers, and formatted/raw JSON bodies.
- **1-Click Replay to Localhost**: Replay any captured Stripe, GitHub, Slack, Discord, or Svix webhook straight to `http://localhost:3000/webhook` (or any editable dev server URL) while preserving exact raw body bytes and webhook signature headers (`content-type`, `x-hub-signature-256`, `stripe-signature`, `x-slack-signature`, `svix-*`, `webhook-*`).
- **Optional Pro Permanent Bins (`$5/30d` USDC, zero signup/KYC)**: Paste an `mcpw_...` key from [MCP Watch Cloud Pro](https://monitor.monis.dpdns.org/#pro) to manage 7-day permanent bins (up to 200 events + optional Discord/Slack forwarding URL).

## Commands & Context Menu

- `JWT & Webhook DevKit: Open Sidebar` (`jwtWebhookDevkit.open`)
- `JWT & Webhook DevKit: Decode JWT Selection` (`jwtWebhookDevkit.decodeJwtSelection`)
- `JWT & Webhook DevKit: Generate HMAC / Webhook Signature` (`jwtWebhookDevkit.generateHmacSelection`)
- `JWT & Webhook DevKit: Verify Webhook Signature` (`jwtWebhookDevkit.verifyWebhookSelection`)

Highlight any JWT or webhook payload in the editor and right-click to decode, sign, or verify in one step.

## Security & Privacy
- **Zero runtime npm dependencies** — built purely on Node.js standard library (`node:crypto`).
- **Strict `nonce` Content Security Policy & `https://`-only URL Allowlist** — safe DOM construction (no unsafe `innerHTML`, no inline event handlers) and strict `https://`-only external URL validation in both Webview and Extension Host.
- **Constant-time signature verification** via `crypto.timingSafeEqual`.
- **No telemetry, no tracking, no modals or nags.**

## Companion Tools (Optional)
- [Moni Watch Cloud](https://monitor.monis.dpdns.org/) — Cloud webhook catcher, uptime & MCP endpoint monitoring ([Live Status Demo](https://monitor.monis.dpdns.org/status/moni-demo))
- [Moni DevTools Workbench](https://tools.monis.dpdns.org/) & [Online Dev Utils](https://tools.monis.dpdns.org/dev-utils) — Browser-based JWT, HMAC & developer utilities
- [Moni Agent Ecosystem Hub](https://monis.dpdns.org/) — Non-custodial developer & DeFi tool directory
- [Sharp Perps](https://sharp.monis.dpdns.org/perps) & [Copy Whales](https://sharp.monis.dpdns.org/copy-whales) — Live 89-market perpetuals & Polymarket whale signals (`npx @moni73/sharp-poly-cli@1.4.0`)
- [MoniSwap Top-50 Solana Rug-Shield](https://swap.monis.dpdns.org) — Non-custodial Solana rug scanner & Jupiter Ultra V2 routing
- [AgentRoute 40 Bridge Corridors](https://route.monis.dpdns.org) — 59-chain swap & cross-chain bridge routing (`npx @moni73/defi-agent-tools@1.3.1`)
- [Hugging Face Spaces & Dataset](https://huggingface.co/Moni73) — Live interactive Spaces and open DeFi datasets

## License

MIT
