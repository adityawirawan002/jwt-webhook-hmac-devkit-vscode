# Changelog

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
