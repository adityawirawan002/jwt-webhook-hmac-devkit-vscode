# Changelog

## [1.0.0] - 2026-12-15
### Added
- Initial release of **JWT, Webhook & HMAC Signature DevKit** (zero runtime dependencies).
- RFC 7519 / RFC 7515 JWT decoder, UTC timestamp/expiry inspector, security footgun detector (`alg: "none"`, missing `exp`, symmetric vs asymmetric), and local `HS256` / `HS384` / `HS512` signer and constant-time verifier.
- Production webhook signature generator and constant-time verifier for **GitHub**, **Stripe**, **Slack**, **Discord / Generic HMAC (SHA-256 / SHA-512)**, and **Svix / Standard Webhooks** (`whsec_` support + replay tolerance + `curl` export).
- Built-in signed webhook sender (`POST` / `PUT` / `PATCH`) for `localhost` and `https` endpoints with status, latency, headers, and response preview.
- Quick utilities tab for Base64URL / Base64 / URL encode-decode, Unix/ISO timestamp inspection, and cryptographic UUID v4 generation.
- Editor right-click context menu commands for decoding JWT selections, generating HMAC/webhook signatures, and verifying webhook signatures.
