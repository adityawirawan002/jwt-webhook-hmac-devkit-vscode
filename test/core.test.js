"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const {
  WATCH_CLOUD_BASE_URL,
  WATCH_CLOUD_PRO_URL,
  LINKS,
  validateExternalUrl,
  timingSafeEqualStrings,
  base64UrlEncode,
  base64UrlDecodeUtf8,
  base64Encode,
  base64Decode,
  urlEncode,
  urlDecode,
  inspectTimestamp,
  generateUuidV4,
  decodeJwt,
  signJwtHs,
  verifyJwtHs,
  computeHmac,
  generateWebhookSignature,
  verifyWebhookSignature,
  sendSignedWebhook,
  createWebhookBin,
  fetchWebhookBinEvents,
  deleteWebhookBin,
  listProWebhookBins,
  createProCheckout,
  activateProCheckout,
  getProStatus,
  replayCapturedWebhook
} = require("../src/core");
const { renderWebviewHtml } = require("../src/webview");

// ---------------------------------------------------------------------------
// 1. RFC 7519 / RFC 7515 JWT Decode, Sign, Verify & Security Footguns
// ---------------------------------------------------------------------------

test("RFC 7515 Appendix A.1 exact HS256 vector verifies cleanly", () => {
  // Exact JWS example from RFC 7515 Appendix A.1
  const token =
    "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9." +
    "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ." +
    "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
  const jwkKeyB64Url =
    "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow";
  const rawKey = Buffer.from(jwkKeyB64Url, "base64url");

  const decoded = decodeJwt(token, { nowSec: 1300819000 });
  assert.equal(decoded.header.alg, "HS256");
  assert.equal(decoded.payload.iss, "joe");
  assert.equal(decoded.payload["http://example.com/is_root"], true);
  assert.equal(decoded.status, "active");
  assert.equal(decoded.isExpired, false);
  assert.equal(decoded.claims.exp.isoUtc, "2011-03-22T18:43:00.000Z");

  const verified = verifyJwtHs(token, rawKey, { nowSec: 1300819000 });
  assert.equal(verified.valid, true);
  assert.equal(verified.signatureValid, true);
  assert.equal(verified.claimsValid, true);

  // Expired when evaluated after exp (1300819380)
  const expiredCheck = verifyJwtHs(token, rawKey, { nowSec: 1300820000 });
  assert.equal(expiredCheck.signatureValid, true);
  assert.equal(expiredCheck.claimsValid, false);
  assert.equal(expiredCheck.valid, false);

  // Allowed when ignoreExpiration is true
  const ignoredCheck = verifyJwtHs(token, rawKey, { nowSec: 1300820000, ignoreExpiration: true });
  assert.equal(ignoredCheck.valid, true);
});

test("JWT HS256 / HS384 / HS512 sign, verify, Bearer stripping, and tamper rejection", () => {
  const nowSec = 1765780000;
  const payload = { sub: "user_123", role: "engineer", iat: nowSec - 30, nbf: nowSec - 10, exp: nowSec + 1800 };
  const secret = "super-secret-signing-key";

  for (const alg of ["HS256", "HS384", "HS512"]) {
    const signed = signJwtHs({ alg, typ: "JWT" }, payload, secret);
    assert.equal(signed.alg, alg);
    assert.equal(signed.token.split(".").length, 3);

    // Verify with Bearer prefix
    const res = verifyJwtHs(`Bearer ${signed.token}`, secret, { nowSec });
    assert.equal(res.valid, true, `${alg} should verify`);
    assert.equal(res.signatureValid, true);
    assert.equal(res.decoded.status, "active");
    assert.equal(res.decoded.algFamily, "symmetric-hmac");

    // Wrong secret must fail
    const badSecret = verifyJwtHs(signed.token, "wrong-secret", { nowSec });
    assert.equal(badSecret.valid, false);
    assert.equal(badSecret.signatureValid, false);

    // Tampered payload must fail
    const [h, , s] = signed.token.split(".");
    const tamperedPayload = base64UrlEncode(JSON.stringify({ ...payload, role: "superadmin" }));
    const tampered = verifyJwtHs(`${h}.${tamperedPayload}.${s}`, secret, { nowSec });
    assert.equal(tampered.valid, false);
    assert.equal(tampered.signatureValid, false);
  }
});

test("JWT security footguns: alg:none critical warning & rejection, missing exp, asymmetric detection", () => {
  const algNoneToken =
    `${base64UrlEncode(JSON.stringify({ alg: "none", typ: "JWT" }))}.` +
    `${base64UrlEncode(JSON.stringify({ sub: "attacker", admin: true }))}.`;

  const decodedNone = decodeJwt(algNoneToken);
  assert.equal(decodedNone.algFamily, "none");
  assert.equal(decodedNone.status, "no_exp");
  const codes = decodedNone.warnings.map((w) => w.code);
  assert.ok(codes.includes("ALG_NONE"), "must flag ALG_NONE");
  assert.ok(codes.includes("MISSING_EXP"), "must flag MISSING_EXP");
  assert.equal(decodedNone.warnings.find((w) => w.code === "ALG_NONE").severity, "critical");

  const verifyNone = verifyJwtHs(algNoneToken, "any-secret");
  assert.equal(verifyNone.valid, false);
  assert.equal(verifyNone.signatureValid, false);

  // Asymmetric algorithm detection + nbf not_yet_valid
  const nowSec = 1765780000;
  const rsToken =
    `${base64UrlEncode(JSON.stringify({ alg: "RS256", typ: "JWT", kid: "k1" }))}.` +
    `${base64UrlEncode(JSON.stringify({ sub: "u1", nbf: nowSec + 600, exp: nowSec + 3600 }))}.` +
    "ZmFrZV9yc2Ffc2lnbmF0dXJl";
  const decodedRs = decodeJwt(rsToken, { nowSec });
  assert.equal(decodedRs.algFamily, "asymmetric");
  assert.equal(decodedRs.status, "not_yet_valid");
  assert.ok(decodedRs.warnings.some((w) => w.code === "ALG_ASYMMETRIC"));
  assert.ok(decodedRs.warnings.some((w) => w.code === "TOKEN_NOT_YET_VALID"));

  const verifyRs = verifyJwtHs(rsToken, "secret", { nowSec });
  assert.equal(verifyRs.valid, false);
});

// ---------------------------------------------------------------------------
// 2. Production Webhook Signatures (GitHub, Stripe, Slack, Generic, Svix)
// ---------------------------------------------------------------------------

test("GitHub X-Hub-Signature-256 exact official test vector & constant-time verify", () => {
  // Official GitHub webhook docs test vector: body "Hello, World!", secret "It's a Secret to Everybody"
  const body = "Hello, World!";
  const secret = "It's a Secret to Everybody";
  const expected = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";

  const gen = generateWebhookSignature({ provider: "github", body, secret });
  assert.equal(gen.headerName, "X-Hub-Signature-256");
  assert.equal(gen.signature, expected);
  assert.equal(gen.headers["X-Hub-Signature-256"], expected);
  assert.ok(gen.curlSnippet.includes("X-Hub-Signature-256"));

  const ok = verifyWebhookSignature({ provider: "github", body, secret, signature: expected });
  assert.equal(ok.valid, true);
  assert.equal(ok.signatureValid, true);

  const tampered = verifyWebhookSignature({ provider: "github", body: "Hello, World?", secret, signature: expected });
  assert.equal(tampered.valid, false);
  assert.equal(tampered.signatureValid, false);
});

test("Stripe Stripe-Signature exact generation, multi-v1 key rotation, and replay window", () => {
  const body = '{"id":"evt_test","type":"payment_intent.succeeded"}';
  const secret = "whsec_stripe_local_test_123";
  const timestamp = 1765780000;
  const expectedHex = crypto.createHmac("sha256", secret).update(`${timestamp}.${body}`, "utf8").digest("hex");
  const expectedHeader = `t=${timestamp},v1=${expectedHex}`;

  const gen = generateWebhookSignature({ provider: "stripe", body, secret, timestamp });
  assert.equal(gen.headerName, "Stripe-Signature");
  assert.equal(gen.signature, expectedHeader);

  // Valid single v1 within replay window
  const ok = verifyWebhookSignature({
    provider: "stripe",
    body,
    secret,
    signature: expectedHeader,
    nowSec: timestamp + 45,
    toleranceSec: 300
  });
  assert.equal(ok.valid, true);
  assert.equal(ok.signatureValid, true);
  assert.equal(ok.timestampValid, true);

  // Multi-v1 rotation header (first v1 is old key, second v1 is current key)
  const rotatedHeader = `t=${timestamp},v1=deadbeef0000,v1=${expectedHex}`;
  const rotatedOk = verifyWebhookSignature({
    provider: "stripe",
    body,
    secret,
    signature: rotatedHeader,
    nowSec: timestamp + 10
  });
  assert.equal(rotatedOk.valid, true);

  // Replay window exceeded -> signature matches but overall valid is false
  const stale = verifyWebhookSignature({
    provider: "stripe",
    body,
    secret,
    signature: expectedHeader,
    nowSec: timestamp + 900,
    toleranceSec: 300
  });
  assert.equal(stale.signatureValid, true);
  assert.equal(stale.timestampValid, false);
  assert.equal(stale.valid, false);

  // Tampered body fails
  const bad = verifyWebhookSignature({
    provider: "stripe",
    body: `${body} `,
    secret,
    signature: expectedHeader,
    nowSec: timestamp
  });
  assert.equal(bad.valid, false);
  assert.equal(bad.signatureValid, false);
});

test("Slack X-Slack-Signature exact official docs test vector & replay window", () => {
  // Official Slack API verifying requests test vector
  const timestamp = 1531420618;
  const secret = "8f742231b10e8888abcd99yyyzzz85a5";
  const body =
    "token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow" +
    "&channel_id=G8PSS9T3V&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner" +
    "&command=%2Fwebhook-collect&text=&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN" +
    "&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c";
  const expected = "v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503";

  const gen = generateWebhookSignature({ provider: "slack", body, secret, timestamp });
  assert.equal(gen.signature, expected);
  assert.equal(gen.headers["X-Slack-Signature"], expected);
  assert.equal(gen.headers["X-Slack-Request-Timestamp"], String(timestamp));

  const ok = verifyWebhookSignature({
    provider: "slack",
    body,
    secret,
    signature: expected,
    timestamp,
    nowSec: timestamp + 60,
    toleranceSec: 300
  });
  assert.equal(ok.valid, true);

  const expired = verifyWebhookSignature({
    provider: "slack",
    body,
    secret,
    signature: expected,
    timestamp,
    nowSec: timestamp + 500,
    toleranceSec: 300
  });
  assert.equal(expired.valid, false);
  assert.equal(expired.signatureValid, true);
  assert.equal(expired.timestampValid, false);
});

test("Discord / Generic HMAC-SHA256 & SHA-512 (hex and base64)", () => {
  const body = '{"event":"deploy.finished","sha":"abc123"}';
  const secret = "generic-hmac-secret";

  const gen256Hex = generateWebhookSignature({
    provider: "generic",
    body,
    secret,
    algorithm: "sha256",
    encoding: "hex",
    headerName: "X-Custom-Sig",
    prefix: "hmac="
  });
  assert.equal(gen256Hex.headerName, "X-Custom-Sig");
  assert.equal(gen256Hex.signature, `hmac=${computeHmac(body, secret, "sha256", "hex")}`);

  const ok256 = verifyWebhookSignature({
    provider: "generic",
    body,
    secret,
    signature: gen256Hex.signature,
    algorithm: "sha256",
    encoding: "hex",
    prefix: "hmac="
  });
  assert.equal(ok256.valid, true);

  const gen512B64 = generateWebhookSignature({
    provider: "discord",
    body,
    secret,
    algorithm: "sha512",
    encoding: "base64"
  });
  assert.equal(gen512B64.signature, computeHmac(body, secret, "sha512", "base64"));
  const ok512 = verifyWebhookSignature({
    provider: "generic",
    body,
    secret,
    signature: gen512B64.signature,
    algorithm: "sha512",
    encoding: "base64"
  });
  assert.equal(ok512.valid, true);
});

test("Svix / Standard Webhooks whsec_ base64 secret, exact v1,<b64> digest & rotation", () => {
  const rawKey = Buffer.from("MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw", "base64");
  const whsec = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
  const webhookId = "msg_p5jXN8AQM9LWM0D4loKWxJek";
  const timestamp = 1614265330;
  const body = '{"test": 2432232314}';

  const expectedB64 = crypto
    .createHmac("sha256", rawKey)
    .update(`${webhookId}.${timestamp}.${body}`, "utf8")
    .digest("base64");
  const expectedSig = `v1,${expectedB64}`;

  const gen = generateWebhookSignature({
    provider: "svix",
    body,
    secret: whsec,
    timestamp,
    webhookId
  });
  assert.equal(gen.signature, expectedSig);
  assert.equal(gen.headers["webhook-id"], webhookId);
  assert.equal(gen.headers["webhook-timestamp"], String(timestamp));
  assert.equal(gen.headers["webhook-signature"], expectedSig);

  // Verify single signature
  const ok = verifyWebhookSignature({
    provider: "svix",
    body,
    secret: whsec,
    signature: expectedSig,
    timestamp,
    webhookId,
    nowSec: timestamp + 15
  });
  assert.equal(ok.valid, true);

  // Verify space-delimited rotated signatures
  const rotated = verifyWebhookSignature({
    provider: "svix",
    body,
    secret: whsec,
    signature: `v1,invalidOldBase64== ${expectedSig}`,
    timestamp,
    webhookId,
    nowSec: timestamp + 15
  });
  assert.equal(rotated.valid, true);

  // Reject tampered payload
  const bad = verifyWebhookSignature({
    provider: "svix",
    body: '{"test": 999}',
    secret: whsec,
    signature: expectedSig,
    timestamp,
    webhookId,
    nowSec: timestamp
  });
  assert.equal(bad.valid, false);
});

// ---------------------------------------------------------------------------
// 3. Mocked sendSignedWebhook
// ---------------------------------------------------------------------------

test("sendSignedWebhook sends signed POST, captures latency, headers, and preview", async () => {
  let capturedUrl = null;
  let capturedInit = null;

  const mockFetch = async (url, init) => {
    capturedUrl = url;
    capturedInit = init;
    return {
      ok: true,
      status: 200,
      statusText: "OK",
      headers: new Map([
        ["content-type", "application/json"],
        ["x-request-id", "req_abc123"]
      ]),
      async text() {
        return JSON.stringify({ received: true, verified: true });
      }
    };
  };

  const payload = JSON.stringify({ event: "push", ref: "refs/heads/main" });
  const res = await sendSignedWebhook({
    url: "http://localhost:4000/hooks/github",
    method: "POST",
    provider: "github",
    secret: "my-local-secret",
    customHeaders: '{"X-GitHub-Event":"push"}',
    body: payload,
    fetchImpl: mockFetch
  });

  assert.equal(capturedUrl, "http://localhost:4000/hooks/github");
  assert.equal(capturedInit.method, "POST");
  assert.equal(capturedInit.body, payload);
  assert.equal(capturedInit.headers["X-GitHub-Event"], "push");
  assert.ok(capturedInit.headers["X-Hub-Signature-256"].startsWith("sha256="));

  // Verify sent header matches real GitHub signature verification
  const check = verifyWebhookSignature({
    provider: "github",
    body: payload,
    secret: "my-local-secret",
    signature: capturedInit.headers["X-Hub-Signature-256"]
  });
  assert.equal(check.valid, true);

  assert.equal(res.ok, true);
  assert.equal(res.status, 200);
  assert.equal(res.responseHeaders["x-request-id"], "req_abc123");
  assert.equal(res.responseBodyPreview, '{"received":true,"verified":true}');
  assert.equal(typeof res.latencyMs, "number");
  assert.equal(res.error, null);
});

test("sendSignedWebhook handles network errors cleanly and rejects non-http protocols", async () => {
  await assert.rejects(
    () => sendSignedWebhook({ url: "file:///etc/passwd", provider: "none", body: "{}" }),
    /Unsupported URL protocol/
  );

  const failingFetch = async () => {
    throw new Error("connect ECONNREFUSED 127.0.0.1:9999");
  };
  const res = await sendSignedWebhook({
    url: "http://127.0.0.1:9999/webhook",
    provider: "stripe",
    secret: "whsec_test",
    body: '{"ping":true}',
    fetchImpl: failingFetch
  });
  assert.equal(res.ok, false);
  assert.equal(res.status, 0);
  assert.match(res.error, /ECONNREFUSED/);
  assert.ok(res.signatureResult.signature.startsWith("t="));
});

// ---------------------------------------------------------------------------
// 4. Base64 / Base64URL / URL / Timestamp / UUID / Timing-Safe Utilities
// ---------------------------------------------------------------------------

test("Encoding, timestamp, UUID v4, URL validation, and timingSafeEqualStrings", () => {
  const sample = "hello+world/jwt=✓&?space";
  assert.equal(base64UrlDecodeUtf8(base64UrlEncode(sample)), sample);
  assert.ok(!base64UrlEncode(sample).includes("+"));
  assert.ok(!base64UrlEncode(sample).includes("/"));
  assert.ok(!base64UrlEncode(sample).includes("="));

  assert.equal(base64Decode(base64Encode(sample)), sample);
  assert.equal(urlDecode(urlEncode(sample)), sample);

  const tsSec = inspectTimestamp("1765780000", 1765780060000);
  assert.equal(tsSec.epochSeconds, 1765780000);
  assert.equal(tsSec.epochMs, 1765780000000);
  assert.equal(tsSec.isoUtc, "2025-12-15T06:26:40.000Z");
  assert.equal(tsSec.relative, "1m ago");

  const tsIso = inspectTimestamp("2026-12-15T00:00:00Z", Date.parse("2026-12-15T00:00:00Z"));
  assert.equal(tsIso.isoUtc, "2026-12-15T00:00:00.000Z");
  assert.equal(tsIso.relative, "just now");

  const uuid = generateUuidV4();
  assert.match(uuid, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);

  assert.equal(timingSafeEqualStrings("abc123", "abc123"), true);
  assert.equal(timingSafeEqualStrings("abc123", "abc124"), false);
  assert.equal(timingSafeEqualStrings("short", "much-longer-string"), false);

  assert.equal(validateExternalUrl(LINKS.mcpWatchCloud), "https://monitor.monis.dpdns.org/");
  assert.equal(validateExternalUrl(LINKS.moniTools), "https://tools.monis.dpdns.org/");
  assert.throws(() => validateExternalUrl("javascript:alert(1)"), /Unsupported URL protocol/);
});

// ---------------------------------------------------------------------------
// 5. Strict Nonce CSP & Zero Unsafe innerHTML Webview Security Check
// ---------------------------------------------------------------------------

test("Webview renders strict nonce CSP, unique nonces, 5 tabs including Live Catcher, and zero unsafe innerHTML/eval/inline handlers", () => {
  const html1 = renderWebviewHtml({ cspSource: "vscode-webview://unit-test" });
  const html2 = renderWebviewHtml({ cspSource: "vscode-webview://unit-test" });

  const cspMatch1 = html1.match(/script-src 'nonce-([A-Za-z0-9+/=]+)'/);
  const cspMatch2 = html2.match(/script-src 'nonce-([A-Za-z0-9+/=]+)'/);
  assert.ok(cspMatch1, "CSP must declare script-src nonce");
  assert.ok(cspMatch2, "Second render must also declare script-src nonce");
  assert.notEqual(cspMatch1[1], cspMatch2[1], "Each render must generate a fresh nonce");

  assert.ok(html1.includes("default-src 'none'"), "CSP must deny default-src");
  assert.ok(html1.includes(`style-src 'nonce-${cspMatch1[1]}'`), "CSP must enforce style-src nonce");
  assert.ok(html1.includes(`<script nonce="${cspMatch1[1]}">`), "Script tag must match CSP nonce");
  assert.ok(!html1.includes("unsafe-eval"), "CSP must never allow unsafe-eval");

  // Check all 5 tabs exist
  assert.ok(html1.includes('data-tab="jwt"'));
  assert.ok(html1.includes('data-tab="webhook"'));
  assert.ok(html1.includes('data-tab="sender"'));
  assert.ok(html1.includes('data-tab="utils"'));
  assert.ok(html1.includes('data-tab="catcher"'));
  assert.ok(html1.includes("Live Catcher"));
  assert.ok(html1.includes("Free + Pro"));
  assert.ok(html1.includes("Create Free 24h Webhook URL"));
  assert.ok(html1.includes("https://monitor.monis.dpdns.org/#pro"));
  assert.ok(html1.includes("1. Generate Exact USDC Amount"));
  assert.ok(html1.includes("2. Verify &amp; Auto-Activate Key"));

  // Subtle optional companion links present
  assert.ok(html1.includes("https://monitor.monis.dpdns.org"));
  assert.ok(html1.includes("https://tools.monis.dpdns.org"));

  // Static source check: zero unsafe innerHTML / outerHTML / insertAdjacentHTML / eval / inline on*= handlers in src/webview.js
  const webviewSrc = fs.readFileSync(path.join(__dirname, "..", "src", "webview.js"), "utf8");
  assert.equal(/\binnerHTML\b/.test(webviewSrc), false, "src/webview.js must not use innerHTML");
  assert.equal(/\bouterHTML\b/.test(webviewSrc), false, "src/webview.js must not use outerHTML");
  assert.equal(/\binsertAdjacentHTML\b/.test(webviewSrc), false, "src/webview.js must not use insertAdjacentHTML");
  assert.equal(/\beval\s*\(/.test(webviewSrc), false, "src/webview.js must not call eval()");
  const htmlWithoutScript = html1.replace(/<script[\s\S]*?<\/script>/g, "");
  assert.equal(/\son[a-z]+\s*=/i.test(htmlWithoutScript), false, "HTML must not contain inline on*= event handlers");
  assert.equal(/\sstyle\s*=/i.test(htmlWithoutScript), false, "HTML must not contain inline style= attributes");

  // Inline webview script parses cleanly as valid JS
  const scriptMatch = html1.match(/<script nonce="[^"]+">([\s\S]*?)<\/script>/);
  assert.ok(scriptMatch, "Must contain inline script block");
  assert.doesNotThrow(() => new Function(scriptMatch[1]), "Inline webview script must have valid syntax");
});

test("package.json declares zero runtime dependencies and exact publisher/commands", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "package.json"), "utf8"));
  assert.equal(pkg.name, "jwt-webhook-hmac-devkit");
  assert.equal(pkg.publisher, "adityawirawan002");
  assert.equal(pkg.version, "1.2.4");
  assert.equal(pkg.license, "MIT");
  assert.equal(pkg.dependencies, undefined);
  assert.equal(pkg.devDependencies, undefined);
  const cmds = pkg.contributes.commands.map((c) => c.command);
  assert.deepEqual(cmds, [
    "jwtWebhookDevkit.open",
    "jwtWebhookDevkit.decodeJwtSelection",
    "jwtWebhookDevkit.generateHmacSelection",
    "jwtWebhookDevkit.verifyWebhookSelection"
  ]);
});

// ---------------------------------------------------------------------------
// 6. Live Catcher (MCP Watch Cloud Bins, Event Fetch, Delete, Pro List & Replay)
// ---------------------------------------------------------------------------

test("createWebhookBin creates free 24h bin without auth and Pro bin with Bearer + forwarding URL", async () => {
  assert.equal(WATCH_CLOUD_BASE_URL, "https://monitor.monis.dpdns.org");
  assert.equal(WATCH_CLOUD_PRO_URL, "https://monitor.monis.dpdns.org/#pro");

  const calls = [];
  const mockFetch = async (url, init) => {
    calls.push({ url, init });
    const isPro = Boolean(init.headers && init.headers.Authorization);
    const parsedBody = JSON.parse(init.body || "{}");
    return {
      ok: true,
      status: 201,
      statusText: "Created",
      async text() {
        return JSON.stringify({
          ok: true,
          id: isPro ? "bin_pro_777" : "bin_free_123",
          secretToken: isPro ? "sec_pro_tok" : "sec_free_tok",
          hookUrl: `https://monitor.monis.dpdns.org/hook/${isPro ? "bin_pro_777" : "bin_free_123"}`,
          name: parsedBody.name || null,
          forwardUrl: parsedBody.forwardUrl || null,
          isPro,
          maxEvents: isPro ? 200 : 25,
          expiresAt: isPro ? "2026-12-22T00:00:00Z" : "2026-12-16T00:00:00Z"
        });
      }
    };
  };

  const freeBin = await createWebhookBin({ fetchImpl: mockFetch });
  assert.equal(freeBin.ok, true);
  assert.equal(freeBin.id, "bin_free_123");
  assert.equal(freeBin.secretToken, "sec_free_tok");
  assert.equal(freeBin.hookUrl, "https://monitor.monis.dpdns.org/hook/bin_free_123");
  assert.equal(freeBin.isPro, false);
  assert.equal(freeBin.maxEvents, 25);
  assert.equal(calls[0].url, "https://monitor.monis.dpdns.org/api/hooks/bins");
  assert.equal(calls[0].init.method, "POST");
  assert.equal(calls[0].init.headers.Authorization, undefined);

  const proBin = await createWebhookBin({
    apiKey: "mcpw_test_pro_key_123",
    name: "stripe-staging",
    forwardUrl: "https://discord.com/api/webhooks/123/abc",
    fetchImpl: mockFetch
  });
  assert.equal(proBin.ok, true);
  assert.equal(proBin.id, "bin_pro_777");
  assert.equal(proBin.isPro, true);
  assert.equal(proBin.maxEvents, 200);
  assert.equal(proBin.name, "stripe-staging");
  assert.equal(proBin.forwardUrl, "https://discord.com/api/webhooks/123/abc");
  assert.equal(calls[1].init.headers.Authorization, "Bearer mcpw_test_pro_key_123");
  assert.deepEqual(JSON.parse(calls[1].init.body), {
    name: "stripe-staging",
    forwardUrl: "https://discord.com/api/webhooks/123/abc"
  });

  await assert.rejects(
    () => createWebhookBin({ forwardUrl: "javascript:alert(1)", fetchImpl: mockFetch }),
    /Unsupported URL protocol/
  );
});

test("fetchWebhookBinEvents and deleteWebhookBin authenticate via token or Bearer and parse headers_json", async () => {
  const calls = [];
  const mockFetch = async (url, init) => {
    calls.push({ url, init });
    if (init.method === "GET") {
      return {
        ok: true,
        status: 200,
        statusText: "OK",
        async text() {
          return JSON.stringify({
            ok: true,
            bin: { id: "bin_abc", hookUrl: "https://monitor.monis.dpdns.org/hook/bin_abc", isPro: false },
            events: [
              {
                id: "ev_1",
                method: "POST",
                path: "/hook/bin_abc",
                query_string: "source=stripe",
                headers_json: JSON.stringify({
                  "content-type": "application/json",
                  "stripe-signature": "t=1700000000,v1=deadbeef"
                }),
                body: '{"id":"evt_123"}',
                body_bytes: 16,
                country: "US",
                received_at: "2026-12-15T08:00:00Z"
              }
            ]
          });
        }
      };
    }
    return {
      ok: true,
      status: 200,
      statusText: "OK",
      async text() {
        return JSON.stringify({ ok: true, deleted: true });
      }
    };
  };

  const fetched = await fetchWebhookBinEvents({
    binId: "bin_abc",
    secretToken: "tok_secret_99",
    fetchImpl: mockFetch
  });
  assert.equal(fetched.ok, true);
  assert.equal(fetched.events.length, 1);
  assert.equal(fetched.events[0].id, "ev_1");
  assert.equal(fetched.events[0].headers["stripe-signature"], "t=1700000000,v1=deadbeef");
  assert.equal(
    calls[0].url,
    "https://monitor.monis.dpdns.org/api/hooks/bins/bin_abc?token=tok_secret_99"
  );

  const deleted = await deleteWebhookBin({
    binId: "bin_abc",
    secretToken: "tok_secret_99",
    fetchImpl: mockFetch
  });
  assert.equal(deleted.ok, true);
  assert.equal(deleted.deleted, true);
  assert.equal(calls[1].init.method, "DELETE");
  assert.equal(
    calls[1].url,
    "https://monitor.monis.dpdns.org/api/hooks/bins/bin_abc?token=tok_secret_99"
  );

  await assert.rejects(
    () => fetchWebhookBinEvents({ binId: "bin_abc", fetchImpl: mockFetch }),
    /secretToken or Pro API key is required/
  );
});

test("listProWebhookBins requires Pro API key and lists normalized permanent bins", async () => {
  let captured = null;
  const mockFetch = async (url, init) => {
    captured = { url, init };
    return {
      ok: true,
      status: 200,
      statusText: "OK",
      async text() {
        return JSON.stringify({
          ok: true,
          bins: [
            {
              id: "pro_bin_1",
              name: "github-prod",
              hookUrl: "https://monitor.monis.dpdns.org/hook/pro_bin_1",
              forwardUrl: "https://hooks.slack.com/services/T00/B00/XXX",
              isPro: true,
              maxEvents: 200,
              eventCount: 14,
              expiresAt: "2026-12-22T00:00:00Z"
            }
          ]
        });
      }
    };
  };

  await assert.rejects(
    () => listProWebhookBins({ apiKey: "", fetchImpl: mockFetch }),
    /Pro API key/
  );

  const res = await listProWebhookBins({ apiKey: "mcpw_pro_live_999", fetchImpl: mockFetch });
  assert.equal(res.ok, true);
  assert.equal(res.bins.length, 1);
  assert.equal(res.bins[0].id, "pro_bin_1");
  assert.equal(res.bins[0].name, "github-prod");
  assert.equal(res.bins[0].eventCount, 14);
  assert.equal(res.bins[0].isPro, true);
  assert.equal(captured.url, "https://monitor.monis.dpdns.org/api/hooks/bins");
  assert.equal(captured.init.headers.Authorization, "Bearer mcpw_pro_live_999");
});

test("replayCapturedWebhook preserves exact raw body and webhook signature headers while stripping unsafe proxy headers", async () => {
  // Generate a real GitHub signature for a raw JSON body with non-canonical spacing
  const rawBody = '{ "event":  "push",  "ref": "refs/heads/main" }';
  const ghSecret = "whsec_replay_test_secret";
  const ghSig = generateWebhookSignature({ provider: "github", body: rawBody, secret: ghSecret });

  const capturedEvent = {
    id: "ev_replay_42",
    method: "POST",
    path: "/hook/bin_1",
    query_string: "",
    headers_json: JSON.stringify({
      "content-type": "application/json; charset=utf-8",
      "x-hub-signature-256": ghSig.signature,
      "x-github-event": "push",
      "stripe-signature": "t=1700000000,v1=abc123",
      "x-slack-signature": "v0=slackhex",
      "x-slack-request-timestamp": "1700000000",
      "svix-id": "msg_svix_1",
      "svix-timestamp": "1700000000",
      "svix-signature": "v1,base64sig==",
      "host": "monitor.monis.dpdns.org",
      "content-length": "999",
      "cf-connecting-ip": "203.0.113.10",
      "cf-ray": "abc123-IAD",
      "x-forwarded-for": "203.0.113.10",
      "cookie": "session=secret",
      "authorization": "Bearer should-not-forward"
    }),
    body: rawBody,
    body_bytes: Buffer.byteLength(rawBody, "utf8")
  };

  let replayedReq = null;
  const mockFetch = async (url, init) => {
    replayedReq = { url, init };
    return {
      ok: true,
      status: 200,
      statusText: "OK",
      headers: new Map([["content-type", "application/json"]]),
      async text() {
        return JSON.stringify({ received: true });
      }
    };
  };

  const res = await replayCapturedWebhook({
    event: capturedEvent,
    targetUrl: "http://localhost:3000/webhook",
    fetchImpl: mockFetch
  });

  assert.equal(res.ok, true);
  assert.equal(res.status, 200);
  assert.equal(res.method, "POST");
  assert.equal(replayedReq.url, "http://localhost:3000/webhook");
  assert.equal(replayedReq.init.body, rawBody, "Exact raw body must be preserved byte-for-byte");

  // Safe webhook & signature headers preserved
  assert.equal(replayedReq.init.headers["content-type"], "application/json; charset=utf-8");
  assert.equal(replayedReq.init.headers["x-hub-signature-256"], ghSig.signature);
  assert.equal(replayedReq.init.headers["x-github-event"], "push");
  assert.equal(replayedReq.init.headers["stripe-signature"], "t=1700000000,v1=abc123");
  assert.equal(replayedReq.init.headers["x-slack-signature"], "v0=slackhex");
  assert.equal(replayedReq.init.headers["x-slack-request-timestamp"], "1700000000");
  assert.equal(replayedReq.init.headers["svix-id"], "msg_svix_1");
  assert.equal(replayedReq.init.headers["svix-timestamp"], "1700000000");
  assert.equal(replayedReq.init.headers["svix-signature"], "v1,base64sig==");

  // Unsafe proxy/CDN/hop-by-hop/auth headers stripped
  assert.equal(replayedReq.init.headers["host"], undefined);
  assert.equal(replayedReq.init.headers["content-length"], undefined);
  assert.equal(replayedReq.init.headers["cf-connecting-ip"], undefined);
  assert.equal(replayedReq.init.headers["cf-ray"], undefined);
  assert.equal(replayedReq.init.headers["x-forwarded-for"], undefined);
  assert.equal(replayedReq.init.headers["cookie"], undefined);
  assert.equal(replayedReq.init.headers["authorization"], undefined);
  assert.ok(res.droppedHeaders.includes("host"));
  assert.ok(res.droppedHeaders.includes("cf-connecting-ip"));
  assert.ok(res.droppedHeaders.includes("cookie"));
  assert.ok(res.droppedHeaders.includes("authorization"));

  // Replayed raw body + replayed signature still verify cleanly!
  const verified = verifyWebhookSignature({
    provider: "github",
    body: replayedReq.init.body,
    secret: ghSecret,
    signature: replayedReq.init.headers["x-hub-signature-256"]
  });
  assert.equal(verified.valid, true);

  // Reject non-http(s) target URLs
  await assert.rejects(
    () => replayCapturedWebhook({ event: capturedEvent, targetUrl: "file:///etc/passwd", fetchImpl: mockFetch }),
    /Unsupported URL protocol/
  );
});

test("In-IDE 2-step Pro checkout helpers validate inputs and call /api/pro/checkout + /api/pro/activate", async () => {
  await assert.rejects(() => createProCheckout({ chain: "polygon", plan: "30d" }), /base.*solana/i);
  await assert.rejects(() => createProCheckout({ chain: "solana", plan: "14d" }), /7d.*30d.*90d/i);
  await assert.rejects(() => activateProCheckout({ intentId: "", claimSecret: "", txHash: "5sig" }), /Step 1/i);

  const calls = [];
  const mockFetch = async (url, init = {}) => {
    calls.push({ url: String(url), method: init.method, body: JSON.parse(init.body) });
    if (String(url).endsWith("/api/pro/checkout")) {
      return {
        ok: true,
        status: 201,
        statusText: "Created",
        async text() {
          return JSON.stringify({
            ok: true,
            intentId: "chk_sol_1",
            claimSecret: "sec_sol_xyz",
            chain: "solana",
            plan: "30d",
            receiver: "So11111111111111111111111111111111111111112",
            usdcContract: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
            exactAmountMicros: "5001234",
            exactAmountUsdc: "5.001234",
            payerAddress: null,
            createdAt: "2026-12-15T12:00:00.000Z",
            expiresAt: "2026-12-15T12:30:00.000Z",
            expiresAtUnix: 1797337800
          });
        }
      };
    }
    if (String(url).endsWith("/api/pro/activate")) {
      return {
        ok: true,
        status: 201,
        statusText: "Created",
        async text() {
          return JSON.stringify({
            ok: true,
            apiKey: "mcpw_solkey9876543210",
            plan: "30d",
            chain: "solana",
            txHash: "5SolSigDemo11111111111111111111111111111111",
            intentId: "chk_sol_1",
            amountUsdc: "5.001234",
            exactAmountMicros: "5001234",
            expiresAt: "2027-01-14T12:00:00.000Z",
            expiresAtUnix: 1799928000,
            maxMonitors: 15
          });
        }
      };
    }
    return { ok: false, status: 404, statusText: "Not Found", async text() { return "{}"; } };
  };

  const quote = await createProCheckout({ chain: "solana", plan: "30d", fetchImpl: mockFetch });
  assert.equal(quote.exactAmountUsdc, "5.001234");
  assert.equal(calls[0].url, "https://monitor.monis.dpdns.org/api/pro/checkout");

  const act = await activateProCheckout({
    intentId: quote.intentId,
    claimSecret: quote.claimSecret,
    txHash: "5SolSigDemo11111111111111111111111111111111",
    fetchImpl: mockFetch
  });
  assert.equal(act.ok, true);
  assert.equal(act.apiKey, "mcpw_solkey9876543210");
  assert.equal(calls[1].url, "https://monitor.monis.dpdns.org/api/pro/activate");
});

test("createProCheckout supports arbitrum and getProStatus calls GET /api/pro/status", async () => {
  const calls = [];
  const mockFetch = async (url, init = {}) => {
    calls.push({ url: String(url), method: init.method, headers: init.headers, body: init.body ? JSON.parse(init.body) : null });
    if (String(url).endsWith("/api/pro/checkout")) {
      return {
        ok: true,
        status: 201,
        statusText: "Created",
        async text() {
          return JSON.stringify({
            ok: true,
            intentId: "chk_arb_2",
            claimSecret: "sec_arb_2",
            chain: "arbitrum",
            plan: "30d",
            receiver: "0x01407d4879c916aB865B9405a6cbBe98a21117E5",
            usdcContract: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
            exactAmountMicros: "5002345",
            exactAmountUsdc: "5.002345",
            expiresAt: "2026-12-15T12:30:00.000Z",
            expiresAtUnix: 1797337800
          });
        }
      };
    }
    if (String(url).endsWith("/api/pro/status")) {
      return {
        ok: true,
        status: 200,
        statusText: "OK",
        async text() {
          return JSON.stringify({
            ok: true,
            active: true,
            plan: "30d",
            chain: "arbitrum",
            daysRemaining: 28,
            usage: { proWebhookBins: 1 },
            limits: { proWebhookBins: 10 }
          });
        }
      };
    }
    return { ok: false, status: 404, statusText: "Not Found", async text() { return "{}"; } };
  };

  const quote = await createProCheckout({
    chain: "arbitrum",
    plan: "30d",
    payerAddress: "0x4444444444444444444444444444444444444444",
    fetchImpl: mockFetch
  });
  assert.equal(quote.chain, "arbitrum");
  assert.equal(quote.exactAmountUsdc, "5.002345");
  assert.equal(calls[0].body.chain, "arbitrum");

  await assert.rejects(
    () => createProCheckout({ chain: "arbitrum", plan: "30d", payerAddress: "bad-evm", fetchImpl: mockFetch }),
    /EVM address/i
  );

  const st = await getProStatus({ apiKey: "mcpw_jwtkey12345678", fetchImpl: mockFetch });
  assert.equal(st.active, true);
  assert.equal(st.chain, "arbitrum");
  assert.equal(st.daysRemaining, 28);
  assert.equal(calls[1].url, "https://monitor.monis.dpdns.org/api/pro/status");
  assert.equal(calls[1].headers.authorization, "Bearer mcpw_jwtkey12345678");

  const html = renderWebviewHtml({});
  assert.match(html, /<option value="arbitrum">Arbitrum USDC<\/option>/);
  assert.match(html, /id="pro-active-badge"/);
  assert.match(html, /id="link-sharp-perps"/);
  assert.match(html, /id="link-copy-whales"/);
  assert.match(html, /id="link-moni-swap"/);
  assert.match(html, /id="link-agent-route"/);
  assert.match(html, /id="link-hf"/);
  assert.match(html, /sharp\.monis\.dpdns\.org\/perps/);
  assert.match(html, /sharp\.monis\.dpdns\.org\/copy-whales/);
  assert.match(html, /huggingface\.co\/Moni73/);
  assert.equal(/\sstyle\s*=/i.test(html), false);
});

test("Strict https://-only external URL validation & JWT/Webhook conversion deep-link builders", () => {
  const {
    isSafeExternalUrl,
    sanitizeExternalUrl,
    buildWatchCheckoutUrl,
    buildConversionLinks
  } = require("../src/core");

  assert.equal(isSafeExternalUrl("https://monitor.monis.dpdns.org/"), true);
  assert.equal(sanitizeExternalUrl("https://tools.monis.dpdns.org/dev-utils"), "https://tools.monis.dpdns.org/dev-utils");
  assert.equal(sanitizeExternalUrl("https://monis.dpdns.org/"), "https://monis.dpdns.org/");

  const badUrls = [
    "javascript:alert(1)",
    "JAVASCRIPT:void(0)",
    "http://monitor.monis.dpdns.org/",
    "http://localhost:3000/webhook",
    "data:text/html,<script>alert(1)</script>",
    "file:///etc/passwd",
    "ftp://example.com/file",
    "not-a-url",
    "",
    "   ",
    null,
    undefined,
    "https://monitor.monis.dpdns.org/\r\nX-Injected: 1"
  ];
  for (const bad of badUrls) {
    assert.equal(isSafeExternalUrl(bad), false, `Expected reject for ${String(bad)}`);
    assert.throws(() => sanitizeExternalUrl(bad), /Only valid https:\/\/ URLs are permitted/i);
  }

  const checkoutUrl = buildWatchCheckoutUrl({
    chain: "arbitrum",
    plan: "30d",
    microAmount: "5001234",
    receiver: "0x1111111111111111111111111111111111111111",
    amountUsdc: "5.001234",
    intentId: "pi_jwt_1"
  });
  assert.equal(isSafeExternalUrl(checkoutUrl), true);
  assert.match(checkoutUrl, /^https:\/\/monitor\.monis\.dpdns\.org\/\?/);
  assert.match(checkoutUrl, /payChain=arbitrum/);
  assert.match(checkoutUrl, /payPlan=30d/);

  const links = buildConversionLinks();
  assert.ok(links.length >= 5);
  for (const item of links) {
    assert.equal(isSafeExternalUrl(item.url), true, `Unsafe conversion link: ${item.url}`);
  }
  assert.ok(links.some((l) => l.url === "https://monitor.monis.dpdns.org/"));
  assert.ok(links.some((l) => l.url === "https://tools.monis.dpdns.org/"));
  assert.ok(links.some((l) => l.url === "https://tools.monis.dpdns.org/dev-utils"));
  assert.ok(links.some((l) => l.url === "https://monis.dpdns.org/"));

  const html = renderWebviewHtml({ cspSource: "vscode-webview://unit-test" });
  assert.match(html, /id="link-moni-dev-utils"/);
  assert.match(html, /id="link-moni-hub"/);
  assert.ok(html.includes("https://tools.monis.dpdns.org/dev-utils"));
  assert.ok(html.includes("https://monis.dpdns.org/"));
  assert.ok(html.includes("function isSafeExternalUrl("));
  assert.ok(html.includes("function openSafeExternal("));
  assert.equal(/\.innerHTML\s*=|onclick\s*=|\sstyle\s*=/i.test(html), false);
});
