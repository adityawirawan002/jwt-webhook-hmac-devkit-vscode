# Changelog

## [1.2.4] - 2026-12-27
### Security
- Hardened external browser link handling to strict `https://`-only (`isSafeExternalUrl` / `sanitizeExternalUrl`) in both Webview and Extension Host (`vscode.env.openExternal`), strictly rejecting `http:`, `javascript:`, `data:`, `file:`, and malformed URLs while preserving `http://localhost` support for local webhook testing and replay.

### Added
- Exported pure deep-link helpers `buildWatchCheckoutUrl` and `buildConversionLinks` in `src/core.js`.
- Wired verified HTTP-200 1-click sidebar links for Moni Watch Cloud (`https://monitor.monis.dpdns.org/`), Moni DevTools (`https://tools.monis.dpdns.org/`), Online Dev Utils (`https://tools.monis.dpdns.org/dev-utils`), and Moni Agent Ecosystem Hub (`https://monis.dpdns.org/`).

## [1.2.3] - 2026-12-25
### Added
- Synced sidebar companion footer and README with live **Sharp Perps** (`/perps`), **Copy Whales** (`/copy-whales`), **MoniSwap Top-50 Solana Rug-Shield** (`swap.monis.dpdns.org`), **AgentRoute 40 Bridge Corridors** (`route.monis.dpdns.org`), `@moni73/sharp-poly-cli@1.4.0`, `@moni73/defi-agent-tools@1.2.0`, and **Hugging Face Spaces & Dataset** (`https://huggingface.co/Moni73`).

## [1.2.1] - 2026-12-15
### Added
- Added **Arbitrum One Native USDC** (`arbitrum`) as a 3rd payment rail alongside Base and Solana in the in-IDE 2-step Pro Checkout panel.
- Added live **`GET /api/pro/status`** key health badge (`Pro Active: <plan> (<chain>) — <daysRemaining>d left`) inside the optional **Live Catcher** Pro section on hydrate, key save, refresh, and activation.
- Free local tabs remain 100% untouched and unobstructed.

## [1.2.0] - 2026-12-15
### Added
- **In-IDE Native 2-Step Pro USDC Checkout** inside the optional **Live Catcher** Pro section (`$2/7d`, `$5/30d`, or `$12/90d` Base/Solana USDC) — generate an exact 6-decimal bound quote, persist the pending session across VS Code restarts, verify your on-chain `txHash`, auto-save your `mcpw_...` key, and immediately refresh Pro permanent bins without leaving the IDE.
- Hardened Webview CSP to strict per-render cryptographic `nonce` for both styles and scripts (`style-src 'nonce-...'`, `script-src 'nonce-...'`) with zero inline `style=` attributes.
- Kept all 4 local free tabs (`JWT Decode & Verify`, `Webhook Signer`, `Send Test Webhook`, `Encode & Time`) 100% untouched and unobstructed.

## [1.1.0] - 2026-12-15
### Added
- **5th Tab — `Live Catcher` (Free + Optional Pro)** powered by `https://monitor.monis.dpdns.org`:
  - **Instant Free 24h Public HTTPS Webhook URL** (zero signup, zero API key): create a public `https://monitor.monis.dpdns.org/hook/<id>` endpoint in one click and persist the active bin in VS Code `globalState`.
  - **Live Request Inspector**: manual Refresh and optional 5-second Auto-Poll with raw header inspection and formatted/raw JSON body toggle.
  - **1-Click Replay to Localhost**: replay any captured Stripe, GitHub, Slack, Discord, or Svix webhook straight to `http://localhost:3000/webhook` (or any custom local/HTTPS dev URL) while preserving the original HTTP method, exact raw body bytes, and safe signature headers (`content-type`, `x-hub-signature-256`, `stripe-signature`, `x-slack-signature`, `svix-*`, `webhook-*`, etc.) and stripping unsafe proxy/hop-by-hop headers.
  - **Optional Pro Permanent Bins (`$5/30d` USDC, zero signup/KYC)**: save an `mcpw_...` API key in `globalState` to list or create 7-day permanent bins (up to 200 events + optional Discord/Slack forwarding URL).
- Kept all 4 existing local tabs (`JWT Decode & Verify`, `Webhook Signer`, `Send Test Webhook`, `Encode & Time`) 100% clean, local, and unobstructed with zero modals or nagging banners.

## [1.0.0] - 2026-12-15
### Added
- Initial release of **JWT, Webhook & HMAC Signature DevKit** (zero runtime dependencies).
- RFC 7519 / RFC 7515 JWT decoder, UTC timestamp/expiry inspector, security footgun detector (`alg: "none"`, missing `exp`, symmetric vs asymmetric), and local `HS256` / `HS384` / `HS512` signer and constant-time verifier.
- Production webhook signature generator and constant-time verifier for **GitHub**, **Stripe**, **Slack**, **Discord / Generic HMAC (SHA-256 / SHA-512)**, and **Svix / Standard Webhooks** (`whsec_` support + replay tolerance + `curl` export).
- Built-in signed webhook sender (`POST` / `PUT` / `PATCH`) for `localhost` and `https` endpoints with status, latency, headers, and response preview.
- Quick utilities tab for Base64URL / Base64 / URL encode-decode, Unix/ISO timestamp inspection, and cryptographic UUID v4 generation.
- Editor right-click context menu commands for decoding JWT selections, generating HMAC/webhook signatures, and verifying webhook signatures.
