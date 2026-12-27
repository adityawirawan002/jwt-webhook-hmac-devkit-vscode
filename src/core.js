"use strict";

const crypto = require("node:crypto");

const WATCH_CLOUD_BASE_URL = "https://monitor.monis.dpdns.org";
const WATCH_CLOUD_PRO_URL = "https://monitor.monis.dpdns.org/#pro";

const LINKS = Object.freeze({
  mcpWatchCloud: `${WATCH_CLOUD_BASE_URL}/`,
  mcpWatchPro: WATCH_CLOUD_PRO_URL,
  mcpWatchStatusDemo: `${WATCH_CLOUD_BASE_URL}/status/moni-demo`,
  moniTools: "https://tools.monis.dpdns.org/",
  moniDevUtils: "https://tools.monis.dpdns.org/dev-utils",
  sharpPerps: "https://sharp.monis.dpdns.org/perps",
  sharpCopyWhales: "https://sharp.monis.dpdns.org/copy-whales",
  moniSwap: "https://swap.monis.dpdns.org",
  agentRoute: "https://route.monis.dpdns.org",
  huggingface: "https://huggingface.co/Moni73",
  homepage: "https://monis.dpdns.org/"
});

const HS_ALGORITHMS = Object.freeze({
  HS256: "sha256",
  HS384: "sha384",
  HS512: "sha512"
});

const ASYMMETRIC_ALGORITHMS = new Set([
  "RS256",
  "RS384",
  "RS512",
  "ES256",
  "ES384",
  "ES512",
  "ES256K",
  "PS256",
  "PS384",
  "PS512",
  "EdDSA"
]);

const WEBHOOK_PROVIDERS = Object.freeze([
  {
    id: "github",
    label: "GitHub (X-Hub-Signature-256)",
    headerName: "X-Hub-Signature-256",
    usesTimestamp: false,
    usesWebhookId: false,
    sampleBody: JSON.stringify({ action: "opened", repository: { full_name: "acme/api" }, number: 42 }, null, 2)
  },
  {
    id: "stripe",
    label: "Stripe (Stripe-Signature)",
    headerName: "Stripe-Signature",
    usesTimestamp: true,
    usesWebhookId: false,
    sampleBody: JSON.stringify({ id: "evt_1QxTest001", type: "checkout.session.completed", livemode: false }, null, 2)
  },
  {
    id: "slack",
    label: "Slack (X-Slack-Signature)",
    headerName: "X-Slack-Signature",
    usesTimestamp: true,
    usesWebhookId: false,
    sampleBody: JSON.stringify({ type: "event_callback", event: { type: "app_mention", text: "hello" } }, null, 2)
  },
  {
    id: "generic",
    label: "Discord / Generic HMAC (SHA-256 / SHA-512)",
    headerName: "X-Webhook-Signature",
    usesTimestamp: false,
    usesWebhookId: false,
    sampleBody: JSON.stringify({ event: "order.created", id: "ord_98765", amount: 2500 }, null, 2)
  },
  {
    id: "svix",
    label: "Svix / Standard Webhooks (webhook-signature)",
    headerName: "webhook-signature",
    usesTimestamp: true,
    usesWebhookId: true,
    sampleBody: JSON.stringify({ type: "invoice.paid", data: { invoice_id: "inv_1001", paid: true } }, null, 2)
  }
]);

function validateExternalUrl(raw) {
  const parsed = new URL(String(raw ?? "").trim());
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`Unsupported URL protocol: ${parsed.protocol}`);
  }
  return parsed.toString();
}

function isSafeExternalUrl(rawUrl) {
  if (typeof rawUrl !== "string") return false;
  const trimmed = rawUrl.trim();
  if (!trimmed || /[\u0000-\u001f\u007f]/.test(trimmed)) return false;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === "https:" && Boolean(parsed.hostname);
  } catch {
    return false;
  }
}

function sanitizeExternalUrl(rawUrl) {
  if (!isSafeExternalUrl(rawUrl)) {
    throw new Error("Only valid https:// URLs are permitted.");
  }
  return new URL(rawUrl.trim()).toString();
}

function buildWatchCheckoutUrl(options = {}) {
  const chain = PRO_CHECKOUT_CHAINS.has(String(options.chain || "").trim().toLowerCase())
    ? String(options.chain).trim().toLowerCase()
    : "base";
  const plan = PRO_CHECKOUT_PLANS.has(String(options.plan || "").trim().toLowerCase())
    ? String(options.plan).trim().toLowerCase()
    : "30d";
  const params = new URLSearchParams({
    payChain: chain,
    payPlan: plan,
    payIntent: String(options.intentId || "ide_handoff").trim() || "ide_handoff"
  });
  if (options.microAmount !== undefined && options.microAmount !== null && String(options.microAmount).trim()) {
    params.set("payMicros", String(options.microAmount).trim());
  }
  if (options.receiver && String(options.receiver).trim()) {
    params.set("payTo", String(options.receiver).trim());
  }
  if (options.amountUsdc && String(options.amountUsdc).trim()) {
    params.set("payAmount", String(options.amountUsdc).trim());
  }
  return sanitizeExternalUrl(`${WATCH_CLOUD_BASE_URL}/?${params.toString()}`);
}

function buildConversionLinks() {
  return Object.freeze([
    Object.freeze({
      id: "moni-watch-cloud",
      label: "Moni Watch Cloud Webhook Catcher",
      url: sanitizeExternalUrl(LINKS.mcpWatchCloud)
    }),
    Object.freeze({
      id: "moni-watch-pro",
      label: "Moni Watch Pro (mcpw_)",
      url: sanitizeExternalUrl(LINKS.mcpWatchPro)
    }),
    Object.freeze({
      id: "moni-devtools",
      label: "Moni DevTools Workbench",
      url: sanitizeExternalUrl(LINKS.moniTools)
    }),
    Object.freeze({
      id: "moni-dev-utils",
      label: "Online Dev Utils",
      url: sanitizeExternalUrl(LINKS.moniDevUtils)
    }),
    Object.freeze({
      id: "moni-ecosystem-hub",
      label: "Moni Agent Ecosystem Hub",
      url: sanitizeExternalUrl(LINKS.homepage)
    })
  ]);
}

function timingSafeEqualStrings(a, b) {
  const bufA = Buffer.from(String(a ?? ""), "utf8");
  const bufB = Buffer.from(String(b ?? ""), "utf8");
  if (bufA.length !== bufB.length) {
    // Run a dummy constant-time comparison on bufA to avoid early-return branches without throwing RangeError
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

function base64UrlEncode(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input ?? ""), "utf8");
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlDecode(str) {
  const raw = String(str ?? "").trim();
  if (!/^[A-Za-z0-9_-]*={0,2}$/.test(raw)) {
    throw new Error("Invalid Base64URL character sequence.");
  }
  const unpadded = raw.replace(/=+$/g, "");
  if (unpadded.length % 4 === 1) {
    throw new Error("Invalid Base64URL length.");
  }
  const b64 = unpadded.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (b64.length % 4)) % 4;
  return Buffer.from(b64 + "=".repeat(padLen), "base64");
}

function base64UrlDecodeUtf8(str) {
  return base64UrlDecode(str).toString("utf8");
}

function base64Encode(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input ?? ""), "utf8");
  return buf.toString("base64");
}

function base64Decode(str) {
  const raw = String(str ?? "").trim().replace(/\s+/g, "");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(raw) || raw.length % 4 === 1) {
    throw new Error("Invalid Base64 string.");
  }
  const padLen = (4 - (raw.length % 4)) % 4;
  return Buffer.from(raw + "=".repeat(padLen), "base64").toString("utf8");
}

function urlEncode(str) {
  return encodeURIComponent(String(str ?? ""));
}

function urlDecode(str) {
  try {
    return decodeURIComponent(String(str ?? ""));
  } catch {
    throw new Error("Invalid percent-encoded URL string.");
  }
}

function formatRelativeDuration(deltaSec) {
  const abs = Math.abs(Math.round(deltaSec));
  if (abs < 2) return "just now";
  const days = Math.floor(abs / 86400);
  const hours = Math.floor((abs % 86400) / 3600);
  const minutes = Math.floor((abs % 3600) / 60);
  const seconds = abs % 60;
  const parts = [];
  if (days > 0) parts.push(`${days}d`);
  if (hours > 0) parts.push(`${hours}h`);
  if (minutes > 0 && parts.length < 2) parts.push(`${minutes}m`);
  if (parts.length === 0) parts.push(`${seconds}s`);
  const joined = parts.join(" ");
  return deltaSec >= 0 ? `in ${joined}` : `${joined} ago`;
}

function inspectTimestamp(input, nowMs = Date.now()) {
  const raw = String(input ?? "").trim();
  let ms;
  if (!raw || raw.toLowerCase() === "now") {
    ms = nowMs;
  } else if (/^-?\d+(\.\d+)?$/.test(raw)) {
    const num = Number(raw);
    if (!Number.isFinite(num)) {
      throw new Error("Timestamp number is out of range.");
    }
    // Treat >= 1e11 (roughly year 5138 in seconds, or 1973 in ms) as milliseconds
    ms = Math.abs(num) >= 1e11 ? Math.round(num) : Math.round(num * 1000);
  } else {
    const parsed = Date.parse(raw);
    if (Number.isNaN(parsed)) {
      throw new Error("Unrecognized timestamp format. Use Unix seconds, Unix ms, or ISO-8601.");
    }
    ms = parsed;
  }
  const date = new Date(ms);
  if (Number.isNaN(date.getTime())) {
    throw new Error("Timestamp is outside valid Date range.");
  }
  const epochSeconds = Math.floor(ms / 1000);
  const deltaSec = (ms - nowMs) / 1000;
  return {
    epochSeconds,
    epochMs: ms,
    isoUtc: date.toISOString(),
    rfc2822: date.toUTCString(),
    relative: formatRelativeDuration(deltaSec)
  };
}

function generateUuidV4() {
  return crypto.randomUUID();
}

function stripBearerPrefix(token) {
  return String(token ?? "").trim().replace(/^Bearer\s+/i, "").trim();
}

function formatClaimTimestamp(value, nowSec) {
  if (typeof value !== "number" || !Number.isFinite(value)) return null;
  const date = new Date(value * 1000);
  if (Number.isNaN(date.getTime())) return null;
  return {
    epochSeconds: value,
    isoUtc: date.toISOString(),
    relative: formatRelativeDuration(value - nowSec)
  };
}

function classifyJwtAlgorithm(alg) {
  if (!alg || typeof alg !== "string") return "missing";
  if (alg.toLowerCase() === "none") return "none";
  if (Object.prototype.hasOwnProperty.call(HS_ALGORITHMS, alg)) return "symmetric-hmac";
  if (ASYMMETRIC_ALGORITHMS.has(alg)) return "asymmetric";
  return "unknown";
}

function decodeJwt(token, options = {}) {
  const clean = stripBearerPrefix(token);
  if (!clean) {
    throw new Error("JWT input is empty.");
  }
  const parts = clean.split(".");
  if (parts.length !== 3) {
    throw new Error(`Invalid JWT structure: expected 3 dot-separated segments, found ${parts.length}.`);
  }
  const [headerB64, payloadB64, signatureB64] = parts;
  if (!headerB64 || !payloadB64) {
    throw new Error("Invalid JWT: header and payload segments must not be empty.");
  }

  let header;
  try {
    header = JSON.parse(base64UrlDecodeUtf8(headerB64));
  } catch (err) {
    throw new Error(`Failed to decode JWT header JSON: ${err.message}`);
  }
  if (!header || typeof header !== "object" || Array.isArray(header)) {
    throw new Error("JWT header must decode to a JSON object.");
  }

  let payload;
  try {
    payload = JSON.parse(base64UrlDecodeUtf8(payloadB64));
  } catch (err) {
    throw new Error(`Failed to decode JWT payload JSON: ${err.message}`);
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new Error("JWT payload must decode to a JSON object.");
  }

  const nowSec = typeof options.nowSec === "number" ? options.nowSec : Math.floor(Date.now() / 1000);
  const alg = typeof header.alg === "string" ? header.alg : "";
  const algFamily = classifyJwtAlgorithm(alg);

  const exp = formatClaimTimestamp(payload.exp, nowSec);
  const nbf = formatClaimTimestamp(payload.nbf, nowSec);
  const iat = formatClaimTimestamp(payload.iat, nowSec);

  const isExpired = Boolean(exp && payload.exp <= nowSec);
  const isNotYetValid = Boolean(nbf && payload.nbf > nowSec);

  let status = "no_exp";
  if (isExpired) status = "expired";
  else if (isNotYetValid) status = "not_yet_valid";
  else if (exp) status = "active";

  const warnings = [];

  if (algFamily === "none") {
    warnings.push({
      severity: "critical",
      code: "ALG_NONE",
      message: "Unsecured JWT (alg: \"none\") — carries no cryptographic signature. Always reject in production verifiers."
    });
  } else if (algFamily === "missing") {
    warnings.push({
      severity: "critical",
      code: "MISSING_ALG",
      message: "Missing \"alg\" header parameter — verifier cannot determine signature algorithm safely."
    });
  } else if (algFamily === "unknown") {
    warnings.push({
      severity: "warning",
      code: "ALG_UNKNOWN",
      message: `Unrecognized JWS algorithm "${alg}". Confirm verifier allowlist.`
    });
  }

  if (algFamily !== "none" && !signatureB64) {
    warnings.push({
      severity: "critical",
      code: "EMPTY_SIGNATURE",
      message: "Signature segment is empty even though algorithm requires a signature."
    });
  }

  if (algFamily === "none" && signatureB64) {
    warnings.push({
      severity: "warning",
      code: "UNEXPECTED_SIGNATURE",
      message: "Token declares alg: \"none\" but still includes non-empty signature bytes."
    });
  }

  if (!exp) {
    warnings.push({
      severity: "warning",
      code: "MISSING_EXP",
      message: "Missing \"exp\" (expiration) claim — leaked token would remain valid indefinitely."
    });
  } else if (isExpired) {
    warnings.push({
      severity: "warning",
      code: "TOKEN_EXPIRED",
      message: `Token expired ${exp.relative} (${exp.isoUtc}).`
    });
  }

  if (isNotYetValid && nbf) {
    warnings.push({
      severity: "warning",
      code: "TOKEN_NOT_YET_VALID",
      message: `Token is not valid until ${nbf.isoUtc} (${nbf.relative}).`
    });
  }

  if (algFamily === "symmetric-hmac") {
    warnings.push({
      severity: "info",
      code: "ALG_SYMMETRIC",
      message: `Symmetric HMAC (${alg}): verifiable locally with shared secret. Pin allowed algorithms server-side to prevent RS256/HS256 confusion.`
    });
  } else if (algFamily === "asymmetric") {
    warnings.push({
      severity: "info",
      code: "ALG_ASYMMETRIC",
      message: `Asymmetric public-key algorithm (${alg}): verify with the issuer's PEM public key or JWKS endpoint.`
    });
  }

  return {
    raw: clean,
    parts: { headerB64, payloadB64, signatureB64 },
    header,
    payload,
    signature: signatureB64,
    alg: alg || null,
    algFamily,
    claims: { exp, nbf, iat },
    status,
    isExpired,
    isNotYetValid,
    warnings
  };
}

function signJwtHs(headerInput, payloadInput, secret) {
  const secretVal = Buffer.isBuffer(secret) ? secret : String(secret ?? "");
  if (!secretVal || secretVal.length === 0) {
    throw new Error("A non-empty secret is required to sign an HS256/HS384/HS512 JWT.");
  }

  const parsedHeader =
    typeof headerInput === "string" ? JSON.parse(headerInput) : (headerInput || {});
  if (!parsedHeader || typeof parsedHeader !== "object" || Array.isArray(parsedHeader)) {
    throw new Error("JWT header must be a JSON object.");
  }

  const header = {
    alg: "HS256",
    typ: "JWT",
    ...parsedHeader
  };
  const hashAlg = HS_ALGORITHMS[header.alg];
  if (!hashAlg) {
    throw new Error(`Unsupported HMAC JWT algorithm "${header.alg}". Supported: HS256, HS384, HS512.`);
  }

  const payload =
    typeof payloadInput === "string" ? JSON.parse(payloadInput) : payloadInput;
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new Error("JWT payload must be a JSON object.");
  }

  const headerB64 = base64UrlEncode(JSON.stringify(header));
  const payloadB64 = base64UrlEncode(JSON.stringify(payload));
  const signingInput = `${headerB64}.${payloadB64}`;
  const sigDigest = crypto.createHmac(hashAlg, secretVal).update(signingInput, "utf8").digest();
  const signature = base64UrlEncode(sigDigest);

  return {
    token: `${signingInput}.${signature}`,
    alg: header.alg,
    header,
    payload,
    signature
  };
}

function verifyJwtHs(token, secret, options = {}) {
  const decoded = decodeJwt(token, options);
  const alg = decoded.alg || "";

  if (decoded.algFamily === "none") {
    return {
      valid: false,
      signatureValid: false,
      claimsValid: !decoded.isExpired && !decoded.isNotYetValid,
      alg: alg || "none",
      expectedSignature: null,
      actualSignature: decoded.signature,
      reason: "Rejected: alg \"none\" tokens are unsecured and cannot be verified.",
      decoded
    };
  }

  const hashAlg = HS_ALGORITHMS[alg];
  if (!hashAlg) {
    return {
      valid: false,
      signatureValid: false,
      claimsValid: !decoded.isExpired && !decoded.isNotYetValid,
      alg,
      expectedSignature: null,
      actualSignature: decoded.signature,
      reason: `Local HMAC verifier supports HS256, HS384, and HS512 (token uses "${alg || "missing"}").`,
      decoded
    };
  }

  const secretVal = Buffer.isBuffer(secret) ? secret : String(secret ?? "");
  if (!secretVal || secretVal.length === 0) {
    return {
      valid: false,
      signatureValid: false,
      claimsValid: !decoded.isExpired && !decoded.isNotYetValid,
      alg,
      expectedSignature: null,
      actualSignature: decoded.signature,
      reason: "Secret is required to verify HS256/HS384/HS512 signature.",
      decoded
    };
  }

  const signingInput = `${decoded.parts.headerB64}.${decoded.parts.payloadB64}`;
  const expectedSignature = base64UrlEncode(
    crypto.createHmac(hashAlg, secretVal).update(signingInput, "utf8").digest()
  );
  const signatureValid = timingSafeEqualStrings(decoded.signature, expectedSignature);
  const claimsValid = !decoded.isExpired && !decoded.isNotYetValid;
  const ignoreExpiration = Boolean(options.ignoreExpiration);
  const valid = signatureValid && (ignoreExpiration ? true : claimsValid);

  let reason = "Signature and time claims are valid.";
  if (!signatureValid) {
    reason = "Signature mismatch: token was tampered with or signed with a different secret.";
  } else if (decoded.isExpired && !ignoreExpiration) {
    reason = `Signature matches, but token expired ${decoded.claims.exp.relative}.`;
  } else if (decoded.isNotYetValid && !ignoreExpiration) {
    reason = `Signature matches, but token is not valid until ${decoded.claims.nbf.isoUtc}.`;
  } else if (!claimsValid && ignoreExpiration) {
    reason = "Signature matches (expiration/nbf checks ignored).";
  }

  return {
    valid,
    signatureValid,
    claimsValid,
    alg,
    expectedSignature,
    actualSignature: decoded.signature,
    reason,
    decoded
  };
}

function computeHmac(input, secret, algorithm = "sha256", encoding = "hex") {
  const alg = String(algorithm || "sha256").toLowerCase();
  if (alg !== "sha256" && alg !== "sha384" && alg !== "sha512") {
    throw new Error(`Unsupported HMAC algorithm "${algorithm}". Use sha256, sha384, or sha512.`);
  }
  const enc = String(encoding || "hex").toLowerCase();
  if (enc !== "hex" && enc !== "base64" && enc !== "base64url") {
    throw new Error(`Unsupported digest encoding "${encoding}". Use hex, base64, or base64url.`);
  }
  const secretVal = Buffer.isBuffer(secret) ? secret : String(secret ?? "");
  if (!secretVal || secretVal.length === 0) {
    throw new Error("A non-empty secret is required for HMAC computation.");
  }
  const rawDigest = crypto.createHmac(alg, secretVal).update(String(input ?? ""), "utf8").digest();
  return enc === "base64url" ? base64UrlEncode(rawDigest) : rawDigest.toString(enc);
}

function decodeSvixSecret(secret) {
  if (Buffer.isBuffer(secret)) {
    if (secret.length === 0) throw new Error("Svix secret must not be empty.");
    return secret;
  }
  const str = String(secret ?? "").trim();
  if (!str) {
    throw new Error("Svix secret must not be empty.");
  }
  if (str.startsWith("whsec_")) {
    const b64 = str.slice("whsec_".length);
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) {
      throw new Error("Invalid Base64 payload after whsec_ prefix.");
    }
    const decoded = Buffer.from(b64, "base64");
    if (decoded.length === 0) {
      throw new Error("Decoded whsec_ secret is empty.");
    }
    return decoded;
  }
  return Buffer.from(str, "utf8");
}

function shellSingleQuote(value) {
  return `'${String(value ?? "").replace(/'/g, "'\\''")}'`;
}

function buildCurlSnippet(url, headers, body) {
  const lines = [`curl -X POST ${shellSingleQuote(url || "http://localhost:3000/webhook")}`];
  lines.push(`  -H 'Content-Type: application/json'`);
  for (const [k, v] of Object.entries(headers)) {
    lines.push(`  -H ${shellSingleQuote(`${k}: ${v}`)}`);
  }
  lines.push(`  --data-raw ${shellSingleQuote(body)}`);
  return lines.join(" \\\n");
}

function normalizeTimestampSec(ts) {
  if (ts === undefined || ts === null || String(ts).trim() === "") {
    return Math.floor(Date.now() / 1000);
  }
  const num = Number(ts);
  if (!Number.isFinite(num) || !Number.isInteger(num) || num < 0) {
    throw new Error(`Invalid Unix timestamp seconds: "${ts}".`);
  }
  return num;
}

function generateWebhookSignature(options = {}) {
  const provider = String(options.provider || "github").toLowerCase();
  const body = String(options.body ?? "");
  const secret = options.secret;
  if (secret === undefined || secret === null || (Buffer.isBuffer(secret) ? secret.length === 0 : String(secret).length === 0)) {
    throw new Error("Webhook signing secret must not be empty.");
  }

  let headerName;
  let signature;
  let headers;
  let signedPayload;
  let timestamp = null;
  let webhookId = null;
  let algorithm = "sha256";
  let encoding = "hex";

  if (provider === "github") {
    headerName = "X-Hub-Signature-256";
    signedPayload = body;
    const digest = crypto.createHmac("sha256", secret).update(signedPayload, "utf8").digest("hex");
    signature = `sha256=${digest}`;
    headers = { [headerName]: signature };
  } else if (provider === "stripe") {
    timestamp = normalizeTimestampSec(options.timestamp);
    headerName = "Stripe-Signature";
    signedPayload = `${timestamp}.${body}`;
    const digest = crypto.createHmac("sha256", secret).update(signedPayload, "utf8").digest("hex");
    signature = `t=${timestamp},v1=${digest}`;
    headers = { [headerName]: signature };
  } else if (provider === "slack") {
    timestamp = normalizeTimestampSec(options.timestamp);
    headerName = "X-Slack-Signature";
    signedPayload = `v0:${timestamp}:${body}`;
    const digest = crypto.createHmac("sha256", secret).update(signedPayload, "utf8").digest("hex");
    signature = `v0=${digest}`;
    headers = {
      "X-Slack-Request-Timestamp": String(timestamp),
      "X-Slack-Signature": signature
    };
  } else if (provider === "generic" || provider === "discord") {
    algorithm = String(options.algorithm || "sha256").toLowerCase();
    encoding = String(options.encoding || "hex").toLowerCase();
    if (algorithm !== "sha256" && algorithm !== "sha512") {
      throw new Error(`Unsupported generic HMAC algorithm "${algorithm}". Use sha256 or sha512.`);
    }
    if (encoding !== "hex" && encoding !== "base64") {
      throw new Error(`Unsupported generic HMAC encoding "${encoding}". Use hex or base64.`);
    }
    headerName = String(options.headerName || "X-Webhook-Signature").trim() || "X-Webhook-Signature";
    const prefix = typeof options.prefix === "string" ? options.prefix : "";
    signedPayload = body;
    const digest = crypto.createHmac(algorithm, secret).update(signedPayload, "utf8").digest(encoding);
    signature = `${prefix}${digest}`;
    headers = { [headerName]: signature };
  } else if (provider === "svix" || provider === "standard-webhooks") {
    timestamp = normalizeTimestampSec(options.timestamp);
    webhookId = String(options.webhookId || "").trim() || `msg_${crypto.randomBytes(12).toString("hex")}`;
    headerName = "webhook-signature";
    encoding = "base64";
    signedPayload = `${webhookId}.${timestamp}.${body}`;
    const keyBytes = decodeSvixSecret(secret);
    const digest = crypto.createHmac("sha256", keyBytes).update(signedPayload, "utf8").digest("base64");
    signature = `v1,${digest}`;
    headers = {
      "webhook-id": webhookId,
      "webhook-timestamp": String(timestamp),
      "webhook-signature": signature
    };
  } else {
    throw new Error(`Unsupported webhook provider "${provider}". Supported: github, stripe, slack, generic, svix.`);
  }

  return {
    provider: provider === "discord" ? "generic" : (provider === "standard-webhooks" ? "svix" : provider),
    headerName,
    signature,
    headers,
    signedPayload,
    timestamp,
    webhookId,
    algorithm,
    encoding,
    curlSnippet: buildCurlSnippet(options.targetUrl, headers, body)
  };
}

function parseStripeSignatureHeader(headerVal) {
  const parts = String(headerVal ?? "")
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);
  let timestamp = null;
  const v1Signatures = [];
  for (const part of parts) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim();
    const val = part.slice(eq + 1).trim();
    if (key === "t" && /^\d+$/.test(val)) {
      timestamp = Number(val);
    } else if (key === "v1" && val) {
      v1Signatures.push(val);
    }
  }
  return { timestamp, v1Signatures };
}

function evaluateTimestampWindow(ts, nowSec, toleranceSec, ignoreTimestamp) {
  const deltaSeconds = nowSec - ts;
  if (ignoreTimestamp || toleranceSec === 0) {
    return { timestampValid: true, deltaSeconds };
  }
  const tol = typeof toleranceSec === "number" && toleranceSec > 0 ? toleranceSec : 300;
  return {
    timestampValid: Math.abs(deltaSeconds) <= tol,
    deltaSeconds
  };
}

function verifyWebhookSignature(options = {}) {
  const provider = String(options.provider || "github").toLowerCase();
  const body = String(options.body ?? "");
  const secret = options.secret;
  const providedSignature = String(options.signature ?? "").trim();
  const nowSec = typeof options.nowSec === "number" ? options.nowSec : Math.floor(Date.now() / 1000);
  const toleranceSec = options.toleranceSec !== undefined ? Number(options.toleranceSec) : 300;
  const ignoreTimestamp = Boolean(options.ignoreTimestamp);

  if (!providedSignature) {
    throw new Error("Incoming signature header value is required for verification.");
  }
  if (secret === undefined || secret === null || (Buffer.isBuffer(secret) ? secret.length === 0 : String(secret).length === 0)) {
    throw new Error("Webhook verification secret must not be empty.");
  }

  if (provider === "github") {
    const expected = generateWebhookSignature({ provider: "github", body, secret });
    const signatureValid = timingSafeEqualStrings(providedSignature, expected.signature);
    return {
      valid: signatureValid,
      signatureValid,
      timestampValid: true,
      provider: "github",
      headerName: expected.headerName,
      expectedSignature: expected.signature,
      providedSignature,
      timestamp: null,
      deltaSeconds: null,
      reason: signatureValid
        ? "Valid GitHub X-Hub-Signature-256 (constant-time match)."
        : "Signature mismatch for GitHub X-Hub-Signature-256."
    };
  }

  if (provider === "stripe") {
    const parsed = parseStripeSignatureHeader(providedSignature);
    const ts = parsed.timestamp !== null
      ? parsed.timestamp
      : (options.timestamp !== undefined && String(options.timestamp).trim() !== ""
        ? normalizeTimestampSec(options.timestamp)
        : null);
    if (ts === null || parsed.v1Signatures.length === 0) {
      return {
        valid: false,
        signatureValid: false,
        timestampValid: false,
        provider: "stripe",
        headerName: "Stripe-Signature",
        expectedSignature: null,
        providedSignature,
        timestamp: ts,
        deltaSeconds: null,
        reason: "Malformed Stripe-Signature header: expected t=<unix_ts>,v1=<hex>."
      };
    }
    const expected = generateWebhookSignature({ provider: "stripe", body, secret, timestamp: ts });
    const expectedV1 = expected.signature.split(",v1=")[1];
    let signatureValid = false;
    for (const candidate of parsed.v1Signatures) {
      if (timingSafeEqualStrings(candidate, expectedV1)) {
        signatureValid = true;
      }
    }
    const { timestampValid, deltaSeconds } = evaluateTimestampWindow(ts, nowSec, toleranceSec, ignoreTimestamp);
    const valid = signatureValid && timestampValid;
    let reason = "Valid Stripe-Signature (constant-time v1 match within replay window).";
    if (!signatureValid) reason = "Signature mismatch: no v1 signature matched the expected HMAC-SHA256.";
    else if (!timestampValid) reason = `Signature matched, but timestamp drift (${deltaSeconds}s) exceeds tolerance (${toleranceSec}s).`;

    return {
      valid,
      signatureValid,
      timestampValid,
      provider: "stripe",
      headerName: "Stripe-Signature",
      expectedSignature: expected.signature,
      providedSignature,
      timestamp: ts,
      deltaSeconds,
      reason
    };
  }

  if (provider === "slack") {
    const ts = normalizeTimestampSec(options.timestamp);
    const expected = generateWebhookSignature({ provider: "slack", body, secret, timestamp: ts });
    const signatureValid = timingSafeEqualStrings(providedSignature, expected.signature);
    const { timestampValid, deltaSeconds } = evaluateTimestampWindow(ts, nowSec, toleranceSec, ignoreTimestamp);
    const valid = signatureValid && timestampValid;
    let reason = "Valid Slack X-Slack-Signature (constant-time v0 match within replay window).";
    if (!signatureValid) reason = "Signature mismatch for Slack X-Slack-Signature.";
    else if (!timestampValid) reason = `Signature matched, but timestamp drift (${deltaSeconds}s) exceeds tolerance (${toleranceSec}s).`;

    return {
      valid,
      signatureValid,
      timestampValid,
      provider: "slack",
      headerName: "X-Slack-Signature",
      expectedSignature: expected.signature,
      providedSignature,
      timestamp: ts,
      deltaSeconds,
      reason
    };
  }

  if (provider === "generic" || provider === "discord") {
    const expected = generateWebhookSignature({
      provider: "generic",
      body,
      secret,
      algorithm: options.algorithm || "sha256",
      encoding: options.encoding || "hex",
      headerName: options.headerName || "X-Webhook-Signature",
      prefix: options.prefix || ""
    });
    const signatureValid = timingSafeEqualStrings(providedSignature, expected.signature);
    return {
      valid: signatureValid,
      signatureValid,
      timestampValid: true,
      provider: "generic",
      headerName: expected.headerName,
      expectedSignature: expected.signature,
      providedSignature,
      timestamp: null,
      deltaSeconds: null,
      reason: signatureValid
        ? `Valid HMAC-${expected.algorithm.toUpperCase()} (${expected.encoding}) signature.`
        : `Signature mismatch for HMAC-${expected.algorithm.toUpperCase()} (${expected.encoding}).`
    };
  }

  if (provider === "svix" || provider === "standard-webhooks") {
    const webhookId = String(options.webhookId ?? "").trim();
    if (!webhookId) {
      throw new Error("webhook-id is required to verify a Svix / Standard Webhooks signature.");
    }
    const ts = normalizeTimestampSec(options.timestamp);
    const expected = generateWebhookSignature({
      provider: "svix",
      body,
      secret,
      timestamp: ts,
      webhookId
    });
    const candidates = providedSignature.split(/\s+/).filter(Boolean);
    let signatureValid = false;
    for (const candidate of candidates) {
      if (candidate.startsWith("v1,") && timingSafeEqualStrings(candidate, expected.signature)) {
        signatureValid = true;
      }
    }
    const { timestampValid, deltaSeconds } = evaluateTimestampWindow(ts, nowSec, toleranceSec, ignoreTimestamp);
    const valid = signatureValid && timestampValid;
    let reason = "Valid Svix / Standard Webhooks signature (constant-time v1 match within replay window).";
    if (!signatureValid) reason = "Signature mismatch: no v1,<base64> entry matched expected HMAC-SHA256.";
    else if (!timestampValid) reason = `Signature matched, but timestamp drift (${deltaSeconds}s) exceeds tolerance (${toleranceSec}s).`;

    return {
      valid,
      signatureValid,
      timestampValid,
      provider: "svix",
      headerName: "webhook-signature",
      expectedSignature: expected.signature,
      providedSignature,
      timestamp: ts,
      deltaSeconds,
      reason
    };
  }

  throw new Error(`Unsupported webhook provider "${provider}".`);
}

async function sendSignedWebhook(options = {}) {
  const url = validateExternalUrl(options.url);
  const method = String(options.method || "POST").toUpperCase();
  if (!["POST", "PUT", "PATCH"].includes(method)) {
    throw new Error(`Unsupported webhook HTTP method "${method}". Use POST, PUT, or PATCH.`);
  }
  const body = String(options.body ?? "");
  const provider = String(options.provider || "github").toLowerCase();
  const timeoutMs = Number(options.timeoutMs) > 0 ? Math.min(Number(options.timeoutMs), 60000) : 15000;
  const maxPreviewChars = Number(options.maxPreviewChars) > 0 ? Number(options.maxPreviewChars) : 16384;

  let signatureResult = null;
  const requestHeaders = {
    "Content-Type": "application/json",
    "User-Agent": "jwt-webhook-hmac-devkit/1.1.0"
  };

  if (options.customHeaders) {
    const parsedCustom =
      typeof options.customHeaders === "string"
        ? (options.customHeaders.trim() ? JSON.parse(options.customHeaders) : {})
        : options.customHeaders;
    if (parsedCustom && typeof parsedCustom === "object" && !Array.isArray(parsedCustom)) {
      for (const [k, v] of Object.entries(parsedCustom)) {
        const key = String(k).trim();
        if (key) requestHeaders[key] = String(v ?? "");
      }
    } else {
      throw new Error("Custom headers must be a JSON object.");
    }
  }

  if (provider !== "none") {
    signatureResult = generateWebhookSignature({
      provider,
      body,
      secret: options.secret,
      timestamp: options.timestamp,
      webhookId: options.webhookId,
      algorithm: options.algorithm,
      encoding: options.encoding,
      headerName: options.headerName,
      prefix: options.prefix,
      targetUrl: url
    });
    Object.assign(requestHeaders, signatureResult.headers);
  }

  const fetchFn = typeof options.fetchImpl === "function" ? options.fetchImpl : globalThis.fetch;
  if (typeof fetchFn !== "function") {
    throw new Error("Fetch API is unavailable in this runtime.");
  }

  const startedAt = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetchFn(url, {
      method,
      headers: requestHeaders,
      body,
      signal: controller.signal
    });
    const rawText = await res.text();
    const latencyMs = Date.now() - startedAt;
    const responseHeaders = {};
    if (res.headers && typeof res.headers.forEach === "function") {
      res.headers.forEach((value, key) => {
        responseHeaders[key] = value;
      });
    } else if (res.headers && typeof res.headers === "object") {
      for (const [key, value] of Object.entries(res.headers)) {
        responseHeaders[key] = String(value);
      }
    }
    const responseBytes = Buffer.byteLength(rawText, "utf8");
    const truncated = rawText.length > maxPreviewChars;
    const responseBodyPreview = truncated ? rawText.slice(0, maxPreviewChars) : rawText;

    return {
      ok: Boolean(res.ok),
      url,
      method,
      status: res.status,
      statusText: res.statusText || "",
      latencyMs,
      requestHeaders,
      signatureResult,
      responseHeaders,
      responseBodyPreview,
      responseBytes,
      truncated,
      error: null
    };
  } catch (err) {
    const latencyMs = Date.now() - startedAt;
    const isAbort = err && err.name === "AbortError";
    return {
      ok: false,
      url,
      method,
      status: 0,
      statusText: "",
      latencyMs,
      requestHeaders,
      signatureResult,
      responseHeaders: {},
      responseBodyPreview: "",
      responseBytes: 0,
      truncated: false,
      error: isAbort ? `Request timed out after ${timeoutMs}ms.` : (err && err.message ? err.message : String(err))
    };
  } finally {
    clearTimeout(timer);
  }
}

const SAFE_REPLAY_EXACT_HEADERS = new Set([
  "content-type",
  "accept",
  "user-agent",
  "x-hub-signature",
  "x-hub-signature-256",
  "x-github-event",
  "x-github-delivery",
  "x-github-hook-id",
  "x-github-hook-installation-target-id",
  "x-github-hook-installation-target-type",
  "stripe-signature",
  "x-slack-signature",
  "x-slack-request-timestamp",
  "x-slack-retry-num",
  "x-slack-retry-reason",
  "x-signature-ed25519",
  "x-signature-timestamp",
  "x-webhook-signature",
  "x-webhook-id",
  "x-webhook-timestamp",
  "x-webhook-event",
  "webhook-id",
  "webhook-timestamp",
  "webhook-signature",
  "x-shopify-hmac-sha256",
  "x-shopify-topic",
  "x-shopify-shop-domain",
  "x-shopify-webhook-id",
  "x-twilio-signature",
  "x-gitlab-token",
  "x-gitlab-event",
  "x-gitlab-event-uuid",
  "x-linear-signature",
  "x-linear-delivery",
  "x-linear-event",
  "x-vercel-signature",
  "x-paddle-signature",
  "x-signature",
  "x-event-type",
  "x-request-id",
  "x-correlation-id",
  "idempotency-key"
]);

const SAFE_REPLAY_HEADER_PREFIXES = [
  "svix-",
  "webhook-",
  "x-github-",
  "x-slack-",
  "x-stripe-",
  "x-webhook-",
  "x-hub-",
  "x-signature-",
  "x-shopify-",
  "x-linear-",
  "x-discord-"
];

const REPLAY_ALLOWED_METHODS = new Set([
  "GET",
  "HEAD",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "OPTIONS"
]);

const PRO_CHECKOUT_CHAINS = new Set(["base", "arbitrum", "solana"]);
const PRO_CHECKOUT_PLANS = new Set(["7d", "30d", "90d"]);

function normalizeWatchBaseUrl(baseUrl) {
  return validateExternalUrl(baseUrl || WATCH_CLOUD_BASE_URL).replace(/\/+$/, "");
}

function sanitizeWatchApiKey(apiKey) {
  const key = String(apiKey ?? "").trim();
  if (!key) return "";
  if (/[\r\n\s]/.test(key)) {
    throw new Error("API key must not contain whitespace or newline characters.");
  }
  return key;
}

function normalizeBinId(binId) {
  const id = String(binId ?? "").trim();
  if (!id || id === "." || id === ".." || !/^[A-Za-z0-9._-]{2,128}$/.test(id)) {
    throw new Error("Invalid webhook bin ID.");
  }
  return id;
}

function resolveFetch(fetchImpl) {
  const fetchFn = typeof fetchImpl === "function" ? fetchImpl : globalThis.fetch;
  if (typeof fetchFn !== "function") {
    throw new Error("Fetch API is unavailable in this runtime.");
  }
  return fetchFn;
}

function extractResponseHeaders(resHeaders) {
  const out = {};
  if (resHeaders && typeof resHeaders.forEach === "function") {
    resHeaders.forEach((value, key) => {
      out[key] = value;
    });
  } else if (resHeaders && typeof resHeaders === "object") {
    for (const [key, value] of Object.entries(resHeaders)) {
      out[key] = String(value);
    }
  }
  return out;
}

async function fetchWatchJson(url, init, options = {}) {
  const fetchFn = resolveFetch(options.fetchImpl);
  const timeoutMs = Number(options.timeoutMs) > 0 ? Math.min(Number(options.timeoutMs), 60000) : 15000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetchFn(url, {
      ...init,
      signal: controller.signal
    });
    const text = await res.text();
    let parsed = null;
    if (text && text.trim()) {
      try {
        parsed = JSON.parse(text);
      } catch {
        if (!res.ok) {
          throw new Error(`HTTP ${res.status} ${res.statusText || "Request failed"}: ${text.slice(0, 200)}`);
        }
        throw new Error("Unexpected non-JSON response from Watch Cloud API.");
      }
    }
    if (!res.ok) {
      const detail = parsed && (parsed.error || parsed.message);
      throw new Error(detail ? String(detail) : `HTTP ${res.status} ${res.statusText || "Request failed"}`);
    }
    if (parsed && parsed.ok === false) {
      throw new Error(String(parsed.error || parsed.message || "Watch Cloud API returned ok=false."));
    }
    return parsed || { ok: true };
  } catch (err) {
    if (err && err.name === "AbortError") {
      throw new Error(`Watch Cloud request timed out after ${timeoutMs}ms.`);
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

function parseCapturedHeaders(event) {
  if (!event || typeof event !== "object") return {};
  if (event.headers && typeof event.headers === "object" && !Array.isArray(event.headers)) {
    return { ...event.headers };
  }
  const raw = event.headers_json;
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    return { ...raw };
  }
  if (typeof raw === "string" && raw.trim()) {
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return parsed;
      }
    } catch {
      return {};
    }
  }
  return {};
}

function isSafeReplayHeaderName(headerName) {
  const lower = String(headerName || "").trim().toLowerCase();
  if (!lower) return false;
  if (SAFE_REPLAY_EXACT_HEADERS.has(lower)) return true;
  return SAFE_REPLAY_HEADER_PREFIXES.some((prefix) => lower.startsWith(prefix));
}

function selectSafeReplayHeaders(rawHeaders) {
  const replayedHeaders = {};
  const droppedHeaders = [];
  if (!rawHeaders || typeof rawHeaders !== "object" || Array.isArray(rawHeaders)) {
    return { replayedHeaders, droppedHeaders };
  }

  for (const [key, val] of Object.entries(rawHeaders)) {
    const name = String(key ?? "").trim();
    if (!name) continue;
    if (!isSafeReplayHeaderName(name)) {
      droppedHeaders.push(name);
      continue;
    }
    const strVal = Array.isArray(val) ? val.join(", ") : String(val ?? "");
    // Prevent header injection by stripping CR/LF
    const cleanVal = strVal.replace(/[\r\n]+/g, " ").trim();
    replayedHeaders[name] = cleanVal;
  }

  return { replayedHeaders, droppedHeaders };
}

function normalizeBinRecord(raw, apiBase, fallback = {}) {
  const id = String((raw && raw.id) || fallback.id || "").trim();
  return {
    ok: true,
    id,
    secretToken: String((raw && (raw.secretToken ?? raw.secret_token)) || fallback.secretToken || ""),
    hookUrl: String(
      (raw && (raw.hookUrl ?? raw.hook_url)) ||
      (id ? `${apiBase}/hook/${encodeURIComponent(id)}` : "")
    ),
    name: (raw && raw.name) || fallback.name || null,
    forwardUrl: (raw && (raw.forwardUrl ?? raw.forward_url)) || fallback.forwardUrl || null,
    isPro: Boolean(raw && (raw.isPro ?? raw.is_pro ?? fallback.isPro)),
    maxEvents: raw && (raw.maxEvents ?? raw.max_events) !== undefined ? (raw.maxEvents ?? raw.max_events) : null,
    expiresAt: (raw && (raw.expiresAt ?? raw.expires_at)) || null,
    eventCount: raw && (raw.eventCount ?? raw.event_count) !== undefined ? (raw.eventCount ?? raw.event_count) : null
  };
}

async function createWebhookBin(options = {}) {
  const apiBase = normalizeWatchBaseUrl(options.baseUrl);
  const apiKey = sanitizeWatchApiKey(options.apiKey);
  const payload = {};

  if (options.name !== undefined && String(options.name).trim()) {
    payload.name = String(options.name).trim();
  }
  if (options.forwardUrl !== undefined && String(options.forwardUrl).trim()) {
    payload.forwardUrl = validateExternalUrl(options.forwardUrl);
  }

  const headers = {
    "Content-Type": "application/json",
    "Accept": "application/json",
    "User-Agent": "jwt-webhook-hmac-devkit/1.1.0"
  };
  if (apiKey) {
    headers.Authorization = `Bearer ${apiKey}`;
  }

  const data = await fetchWatchJson(
    `${apiBase}/api/hooks/bins`,
    {
      method: "POST",
      headers,
      body: JSON.stringify(payload)
    },
    options
  );

  if (!data || !data.id) {
    throw new Error("Watch Cloud API did not return a webhook bin ID.");
  }

  return normalizeBinRecord(data, apiBase, {
    name: payload.name || null,
    forwardUrl: payload.forwardUrl || null,
    isPro: Boolean(apiKey)
  });
}

async function fetchWebhookBinEvents(options = {}) {
  const apiBase = normalizeWatchBaseUrl(options.baseUrl);
  const binId = normalizeBinId(options.binId);
  const secretToken = String(options.secretToken ?? "").trim();
  const apiKey = sanitizeWatchApiKey(options.apiKey);

  if (!secretToken && !apiKey) {
    throw new Error("A bin secretToken or Pro API key is required to fetch webhook events.");
  }

  const query = secretToken ? `?token=${encodeURIComponent(secretToken)}` : "";
  const headers = {
    "Accept": "application/json",
    "User-Agent": "jwt-webhook-hmac-devkit/1.1.0"
  };
  if (apiKey) {
    headers.Authorization = `Bearer ${apiKey}`;
  }

  const data = await fetchWatchJson(
    `${apiBase}/api/hooks/bins/${encodeURIComponent(binId)}${query}`,
    {
      method: "GET",
      headers
    },
    options
  );

  const rawEvents = Array.isArray(data.events) ? data.events : [];
  const events = rawEvents.map((ev) => ({
    ...ev,
    headers: parseCapturedHeaders(ev)
  }));

  return {
    ok: true,
    bin: data.bin ? normalizeBinRecord(data.bin, apiBase, { id: binId, secretToken }) : null,
    events
  };
}

async function deleteWebhookBin(options = {}) {
  const apiBase = normalizeWatchBaseUrl(options.baseUrl);
  const binId = normalizeBinId(options.binId);
  const secretToken = String(options.secretToken ?? "").trim();
  const apiKey = sanitizeWatchApiKey(options.apiKey);

  if (!secretToken && !apiKey) {
    throw new Error("A bin secretToken or Pro API key is required to delete a webhook bin.");
  }

  const query = secretToken ? `?token=${encodeURIComponent(secretToken)}` : "";
  const headers = {
    "Accept": "application/json",
    "User-Agent": "jwt-webhook-hmac-devkit/1.1.0"
  };
  if (apiKey) {
    headers.Authorization = `Bearer ${apiKey}`;
  }

  const data = await fetchWatchJson(
    `${apiBase}/api/hooks/bins/${encodeURIComponent(binId)}${query}`,
    {
      method: "DELETE",
      headers
    },
    options
  );

  return {
    ok: true,
    id: binId,
    deleted: true,
    raw: data
  };
}

async function listProWebhookBins(options = {}) {
  const apiBase = normalizeWatchBaseUrl(options.baseUrl);
  const apiKey = sanitizeWatchApiKey(options.apiKey);

  if (!apiKey) {
    throw new Error("A Pro API key (mcpw_...) is required to list Pro webhook bins.");
  }

  const headers = {
    "Accept": "application/json",
    "Authorization": `Bearer ${apiKey}`,
    "User-Agent": "jwt-webhook-hmac-devkit/1.1.0"
  };

  const data = await fetchWatchJson(
    `${apiBase}/api/hooks/bins`,
    {
      method: "GET",
      headers
    },
    options
  );

  const rawBins = Array.isArray(data.bins) ? data.bins : (Array.isArray(data) ? data : []);
  const bins = rawBins.map((b) => normalizeBinRecord(b, apiBase, { isPro: true }));

  return {
    ok: true,
    bins
  };
}

async function createProCheckout({ baseUrl, chain, plan = "30d", payerAddress, fetchImpl, timeoutMs } = {}) {
  const cleanChain = String(chain || "").trim().toLowerCase();
  if (!PRO_CHECKOUT_CHAINS.has(cleanChain)) {
    throw new Error('Chain must be "base", "arbitrum", or "solana".');
  }
  const cleanPlan = String(plan || "30d").trim().toLowerCase();
  if (!PRO_CHECKOUT_PLANS.has(cleanPlan)) {
    throw new Error('Plan must be "7d", "30d", or "90d".');
  }
  const body = { chain: cleanChain, plan: cleanPlan };
  const cleanPayer = String(payerAddress || "").trim();
  if (cleanPayer) {
    if ((cleanChain === "base" || cleanChain === "arbitrum") && !/^0x[0-9a-fA-F]{40}$/.test(cleanPayer)) {
      throw new Error("Wallet address must be a 42-character 0x... EVM address.");
    }
    if (cleanChain === "solana" && !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(cleanPayer)) {
      throw new Error("Solana wallet address must be a valid Base58 public key.");
    }
    body.payerAddress = cleanPayer;
  }
  const apiBase = normalizeWatchBaseUrl(baseUrl);
  return fetchWatchJson(
    `${apiBase}/api/pro/checkout`,
    {
      method: "POST",
      headers: {
        "accept": "application/json",
        "content-type": "application/json"
      },
      body: JSON.stringify(body)
    },
    { fetchImpl, timeoutMs }
  );
}

async function activateProCheckout({ baseUrl, intentId, claimSecret, txHash, fetchImpl, timeoutMs } = {}) {
  const cleanIntentId = String(intentId || "").trim();
  const cleanClaimSecret = String(claimSecret || "").trim();
  const cleanTxHash = String(txHash || "").trim();
  if (!cleanIntentId || !cleanClaimSecret) {
    throw new Error("Generate an exact USDC quote (Step 1) before activating.");
  }
  if (!cleanTxHash) {
    throw new Error("Paste your on-chain txHash / transaction signature.");
  }
  const apiBase = normalizeWatchBaseUrl(baseUrl);
  return fetchWatchJson(
    `${apiBase}/api/pro/activate`,
    {
      method: "POST",
      headers: {
        "accept": "application/json",
        "content-type": "application/json"
      },
      body: JSON.stringify({
        intentId: cleanIntentId,
        claimSecret: cleanClaimSecret,
        txHash: cleanTxHash
      })
    },
    { fetchImpl, timeoutMs }
  );
}

async function getProStatus({ baseUrl, apiKey, fetchImpl, timeoutMs } = {}) {
  const cleanKey = String(apiKey || "").trim();
  if (!cleanKey) {
    throw new Error("A Pro API key (mcpw_...) is required to check Pro status.");
  }
  const apiBase = normalizeWatchBaseUrl(baseUrl);
  return fetchWatchJson(
    `${apiBase}/api/pro/status`,
    {
      method: "GET",
      headers: {
        "accept": "application/json",
        "authorization": `Bearer ${cleanKey}`
      }
    },
    { fetchImpl, timeoutMs }
  );
}

async function replayCapturedWebhook(options = {}) {
  const event = options.event;
  if (!event || typeof event !== "object") {
    throw new Error("A captured webhook event object is required for replay.");
  }
  const url = validateExternalUrl(options.targetUrl);
  const method = String(event.method || "POST").trim().toUpperCase();
  if (!REPLAY_ALLOWED_METHODS.has(method)) {
    throw new Error(`Unsupported HTTP method "${method}" for webhook replay.`);
  }

  const timeoutMs = Number(options.timeoutMs) > 0 ? Math.min(Number(options.timeoutMs), 60000) : 15000;
  const maxPreviewChars = Number(options.maxPreviewChars) > 0 ? Number(options.maxPreviewChars) : 16384;

  const parsedHeaders = parseCapturedHeaders(event);
  const { replayedHeaders, droppedHeaders } = selectSafeReplayHeaders(parsedHeaders);
  const hasBody = method !== "GET" && method !== "HEAD";
  const body = event.body !== undefined && event.body !== null ? String(event.body) : "";
  const bodyBytes = hasBody ? Buffer.byteLength(body, "utf8") : 0;

  const hasContentType = Object.keys(replayedHeaders).some((k) => k.toLowerCase() === "content-type");
  if (hasBody && body.length > 0 && !hasContentType) {
    const trimmed = body.trim();
    replayedHeaders["content-type"] =
      trimmed.startsWith("{") || trimmed.startsWith("[")
        ? "application/json"
        : "text/plain; charset=utf-8";
  }

  const fetchFn = resolveFetch(options.fetchImpl);
  const startedAt = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  const fetchInit = {
    method,
    headers: replayedHeaders,
    signal: controller.signal
  };
  if (hasBody) {
    fetchInit.body = body;
  }

  try {
    const res = await fetchFn(url, fetchInit);
    const rawText = await res.text();
    const latencyMs = Date.now() - startedAt;
    const responseHeaders = extractResponseHeaders(res.headers);
    const responseBytes = Buffer.byteLength(rawText, "utf8");
    const truncated = rawText.length > maxPreviewChars;
    const responseBodyPreview = truncated ? rawText.slice(0, maxPreviewChars) : rawText;

    return {
      ok: Boolean(res.ok),
      url,
      method,
      status: res.status,
      statusText: res.statusText || "",
      latencyMs,
      replayedHeaders,
      droppedHeaders,
      bodyBytes,
      responseHeaders,
      responseBodyPreview,
      responseBytes,
      truncated,
      error: null
    };
  } catch (err) {
    const latencyMs = Date.now() - startedAt;
    const isAbort = err && err.name === "AbortError";
    return {
      ok: false,
      url,
      method,
      status: 0,
      statusText: "",
      latencyMs,
      replayedHeaders,
      droppedHeaders,
      bodyBytes,
      responseHeaders: {},
      responseBodyPreview: "",
      responseBytes: 0,
      truncated: false,
      error: isAbort ? `Replay timed out after ${timeoutMs}ms.` : (err && err.message ? err.message : String(err))
    };
  } finally {
    clearTimeout(timer);
  }
}

module.exports = {
  WATCH_CLOUD_BASE_URL,
  WATCH_CLOUD_PRO_URL,
  LINKS,
  HS_ALGORITHMS,
  WEBHOOK_PROVIDERS,
  isSafeExternalUrl,
  sanitizeExternalUrl,
  validateExternalUrl,
  buildWatchCheckoutUrl,
  buildConversionLinks,
  timingSafeEqualStrings,
  base64UrlEncode,
  base64UrlDecode,
  base64UrlDecodeUtf8,
  base64Encode,
  base64Decode,
  urlEncode,
  urlDecode,
  formatRelativeDuration,
  inspectTimestamp,
  generateUuidV4,
  stripBearerPrefix,
  decodeJwt,
  signJwtHs,
  verifyJwtHs,
  computeHmac,
  decodeSvixSecret,
  generateWebhookSignature,
  verifyWebhookSignature,
  sendSignedWebhook,
  parseCapturedHeaders,
  selectSafeReplayHeaders,
  createWebhookBin,
  fetchWebhookBinEvents,
  deleteWebhookBin,
  listProWebhookBins,
  createProCheckout,
  activateProCheckout,
  getProStatus,
  replayCapturedWebhook
};
