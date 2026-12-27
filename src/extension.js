"use strict";

const crypto = require("node:crypto");
const vscode = require("vscode");
const {
  WATCH_CLOUD_PRO_URL,
  WEBHOOK_PROVIDERS,
  sanitizeExternalUrl,
  validateExternalUrl,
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
} = require("./core");
const { renderWebviewHtml } = require("./webview");

const STATE_KEYS = Object.freeze({
  activeBin: "jwtWebhookDevkit.catcher.activeBin",
  proApiKey: "jwtWebhookDevkit.catcher.proApiKey",
  replayUrl: "jwtWebhookDevkit.catcher.replayUrl",
  pendingCheckout: "jwtWebhookDevkit.pro.pendingCheckout"
});

function isUnexpiredCheckout(intent) {
  if (!intent || typeof intent !== "object" || !intent.intentId || !intent.claimSecret) {
    return false;
  }
  const expMs = typeof intent.expiresAtUnix === "number"
    ? intent.expiresAtUnix * 1000
    : Date.parse(intent.expiresAt || "");
  return Number.isFinite(expMs) ? expMs > Date.now() + 5000 : true;
}

function publicCheckoutView(intent) {
  if (!isUnexpiredCheckout(intent)) return null;
  return {
    intentId: intent.intentId,
    chain: intent.chain,
    plan: intent.plan,
    receiver: intent.receiver,
    usdcContract: intent.usdcContract || "",
    exactAmountUsdc: intent.exactAmountUsdc,
    exactAmountMicros: intent.exactAmountMicros,
    payerAddress: intent.payerAddress || null,
    createdAt: intent.createdAt || "",
    expiresAt: intent.expiresAt || "",
    expiresAtUnix: intent.expiresAtUnix || null
  };
}

const DEFAULT_REPLAY_URL = "http://localhost:3000/webhook";

function runEncodeOp(op, input) {
  switch (op) {
    case "b64url-enc":
      return { label: "Base64URL Encoded", output: base64UrlEncode(input) };
    case "b64url-dec":
      return { label: "Base64URL Decoded (UTF-8)", output: base64UrlDecodeUtf8(input) };
    case "b64-enc":
      return { label: "Base64 Encoded", output: base64Encode(input) };
    case "b64-dec":
      return { label: "Base64 Decoded (UTF-8)", output: base64Decode(input) };
    case "url-enc":
      return { label: "URL Encoded", output: urlEncode(input) };
    case "url-dec":
      return { label: "URL Decoded", output: urlDecode(input) };
    default:
      throw new Error(`Unknown encoding operation: ${op}`);
  }
}

class JwtWebhookViewProvider {
  constructor(context) {
    this._context = context;
    this._view = null;
    this._pending = [];
  }

  resolveWebviewView(webviewView) {
    this._view = webviewView;
    webviewView.webview.options = {
      enableScripts: true,
      localResourceRoots: [this._context.extensionUri]
    };
    webviewView.webview.html = renderWebviewHtml(webviewView.webview);
    webviewView.webview.onDidReceiveMessage((msg) => {
      this._handleMessage(msg).catch((err) => {
        vscode.window.showErrorMessage(`JWT & Webhook DevKit: ${err.message}`);
      });
    });
    webviewView.onDidDispose(() => {
      this._view = null;
    });

    if (this._pending.length > 0) {
      const queued = this._pending.splice(0, this._pending.length);
      for (const item of queued) {
        webviewView.webview.postMessage(item);
      }
    }
  }

  postToWebview(payload) {
    if (this._view && this._view.webview) {
      this._view.webview.postMessage(payload);
    } else {
      this._pending.push(payload);
    }
  }

  _getCatcherState() {
    const store = this._context && this._context.globalState;
    const activeBin = store ? store.get(STATE_KEYS.activeBin, null) : null;
    const proApiKey = store ? store.get(STATE_KEYS.proApiKey, "") : "";
    const replayUrl = store ? store.get(STATE_KEYS.replayUrl, DEFAULT_REPLAY_URL) : DEFAULT_REPLAY_URL;
    const rawCheckout = store ? store.get(STATE_KEYS.pendingCheckout, null) : null;
    return {
      activeBin: activeBin && activeBin.id ? activeBin : null,
      proApiKey: typeof proApiKey === "string" ? proApiKey : "",
      replayUrl: typeof replayUrl === "string" && replayUrl.trim() ? replayUrl : DEFAULT_REPLAY_URL,
      pendingCheckout: isUnexpiredCheckout(rawCheckout) ? rawCheckout : null
    };
  }

  async _setStateValue(key, value) {
    if (this._context && this._context.globalState) {
      await this._context.globalState.update(key, value);
    }
  }

  _postCatcherState() {
    const state = this._getCatcherState();
    this.postToWebview({
      type: "catcherState",
      activeBin: state.activeBin,
      proApiKey: state.proApiKey,
      replayUrl: state.replayUrl,
      pendingCheckout: publicCheckoutView(state.pendingCheckout),
      proUrl: WATCH_CLOUD_PRO_URL
    });
  }

  async _pushProStatus(apiKey) {
    const state = this._getCatcherState();
    const key = String(apiKey !== undefined ? apiKey : state.proApiKey || "").trim();
    if (!key) {
      this.postToWebview({ type: "proStatusResult", data: null });
      return;
    }
    try {
      const data = await getProStatus({ apiKey: key });
      this.postToWebview({ type: "proStatusResult", data });
    } catch (err) {
      this.postToWebview({ type: "proStatusResult", error: err.message });
    }
  }

  async _handleMessage(msg) {
    if (!msg || typeof msg !== "object") return;

    if (msg.type === "decodeJwt") {
      try {
        const data = decodeJwt(msg.token);
        this.postToWebview({ type: "jwtDecoded", data });
      } catch (err) {
        this.postToWebview({ type: "jwtError", error: err.message });
      }
      return;
    }

    if (msg.type === "verifyJwt") {
      try {
        const data = verifyJwtHs(msg.token, msg.secret, {
          ignoreExpiration: Boolean(msg.ignoreExpiration)
        });
        this.postToWebview({ type: "jwtVerified", data });
      } catch (err) {
        this.postToWebview({ type: "jwtError", error: err.message });
      }
      return;
    }

    if (msg.type === "signJwt") {
      try {
        const data = signJwtHs({ alg: msg.alg || "HS256", typ: "JWT" }, msg.payload, msg.secret);
        this.postToWebview({ type: "jwtSigned", data });
      } catch (err) {
        this.postToWebview({ type: "jwtSignError", error: err.message });
      }
      return;
    }

    if (msg.type === "generateWebhookId") {
      this.postToWebview({
        type: "webhookIdGenerated",
        webhookId: `msg_${crypto.randomBytes(12).toString("hex")}`
      });
      return;
    }

    if (msg.type === "generateWebhook") {
      try {
        const data = generateWebhookSignature({
          provider: msg.provider,
          body: msg.body,
          secret: msg.secret,
          timestamp: msg.timestamp,
          webhookId: msg.webhookId,
          algorithm: msg.algorithm,
          encoding: msg.encoding,
          headerName: msg.headerName,
          prefix: msg.prefix,
          targetUrl: msg.targetUrl
        });
        this.postToWebview({ type: "webhookGenerated", data });
      } catch (err) {
        this.postToWebview({ type: "webhookError", error: err.message });
      }
      return;
    }

    if (msg.type === "verifyWebhook") {
      try {
        const data = verifyWebhookSignature({
          provider: msg.provider,
          body: msg.body,
          secret: msg.secret,
          signature: msg.signature,
          timestamp: msg.timestamp,
          webhookId: msg.webhookId,
          algorithm: msg.algorithm,
          encoding: msg.encoding,
          headerName: msg.headerName,
          prefix: msg.prefix,
          toleranceSec: msg.toleranceSec
        });
        this.postToWebview({ type: "webhookVerified", data });
      } catch (err) {
        this.postToWebview({ type: "webhookVerifyError", error: err.message });
      }
      return;
    }

    if (msg.type === "sendWebhook") {
      try {
        const data = await sendSignedWebhook({
          url: msg.url,
          method: msg.method,
          provider: msg.provider,
          secret: msg.secret,
          customHeaders: msg.customHeaders,
          body: msg.body
        });
        this.postToWebview({ type: "webhookSent", data });
      } catch (err) {
        this.postToWebview({ type: "webhookSendError", error: err.message });
      }
      return;
    }

    if (msg.type === "encodeTool") {
      try {
        const res = runEncodeOp(msg.op, msg.input);
        this.postToWebview({ type: "encodeResult", label: res.label, output: res.output });
      } catch (err) {
        this.postToWebview({ type: "encodeError", error: err.message });
      }
      return;
    }

    if (msg.type === "inspectTimestamp") {
      try {
        const data = inspectTimestamp(msg.input);
        this.postToWebview({ type: "timestampResult", data });
      } catch (err) {
        this.postToWebview({ type: "timestampError", error: err.message });
      }
      return;
    }

    if (msg.type === "generateUuid") {
      this.postToWebview({ type: "uuidResult", uuid: generateUuidV4() });
      return;
    }

    if (msg.type === "catcherInit") {
      this._postCatcherState();
      const st = this._getCatcherState();
      if (st.proApiKey) {
        this._pushProStatus(st.proApiKey).catch(() => {});
      }
      return;
    }

    if (msg.type === "proStatus") {
      await this._pushProStatus(msg.apiKey);
      return;
    }

    if (msg.type === "catcherCreateBin") {
      const usePro = Boolean(msg.usePro);
      const state = this._getCatcherState();
      const providedKey = typeof msg.apiKey === "string" ? msg.apiKey.trim() : "";
      const apiKey = usePro ? (providedKey || state.proApiKey) : "";
      try {
        if (usePro && !apiKey) {
          throw new Error("Paste your mcpw_... Pro API key first to create a permanent Pro bin.");
        }
        if (usePro && providedKey && providedKey !== state.proApiKey) {
          await this._setStateValue(STATE_KEYS.proApiKey, providedKey);
        }
        const bin = await createWebhookBin({
          apiKey: usePro ? apiKey : undefined,
          name: usePro ? msg.name : undefined,
          forwardUrl: usePro ? msg.forwardUrl : undefined
        });
        const persistedBin = {
          id: bin.id,
          secretToken: bin.secretToken,
          hookUrl: bin.hookUrl,
          name: bin.name,
          forwardUrl: bin.forwardUrl,
          isPro: bin.isPro,
          maxEvents: bin.maxEvents,
          expiresAt: bin.expiresAt
        };
        await this._setStateValue(STATE_KEYS.activeBin, persistedBin);
        this.postToWebview({
          type: "catcherBinCreated",
          bin: persistedBin,
          usePro
        });
      } catch (err) {
        this.postToWebview({
          type: "catcherError",
          scope: usePro ? "pro" : "free",
          error: err.message
        });
      }
      return;
    }

    if (msg.type === "catcherFetchEvents") {
      const state = this._getCatcherState();
      const active = state.activeBin;
      const binId = msg.binId || (active && active.id);
      const secretToken = msg.secretToken !== undefined ? msg.secretToken : (active && active.secretToken);
      const apiKey = (active && active.isPro) || msg.usePro ? state.proApiKey : "";
      try {
        if (!binId) {
          throw new Error("Create a webhook URL first before refreshing incoming requests.");
        }
        const data = await fetchWebhookBinEvents({
          binId,
          secretToken,
          apiKey: apiKey || undefined
        });
        this.postToWebview({
          type: "catcherEvents",
          bin: data.bin || active,
          events: data.events,
          fetchedAt: new Date().toISOString()
        });
      } catch (err) {
        this.postToWebview({
          type: "catcherEventsError",
          error: err.message
        });
      }
      return;
    }

    if (msg.type === "catcherDeleteBin") {
      const state = this._getCatcherState();
      const active = state.activeBin;
      const binId = msg.binId || (active && active.id);
      const secretToken = msg.secretToken !== undefined ? msg.secretToken : (active && active.secretToken);
      const apiKey = msg.usePro || (active && active.isPro) ? state.proApiKey : "";
      try {
        if (!binId) {
          throw new Error("No active webhook bin to delete.");
        }
        await deleteWebhookBin({
          binId,
          secretToken,
          apiKey: apiKey || undefined
        });
        if (active && active.id === binId) {
          await this._setStateValue(STATE_KEYS.activeBin, null);
        }
        this.postToWebview({
          type: "catcherBinDeleted",
          binId,
          wasActive: Boolean(active && active.id === binId),
          scope: msg.scope || "free"
        });
      } catch (err) {
        this.postToWebview({
          type: "catcherError",
          scope: msg.scope || "free",
          error: err.message
        });
      }
      return;
    }

    if (msg.type === "catcherReplayEvent") {
      const targetUrl = String(msg.targetUrl || DEFAULT_REPLAY_URL).trim();
      const eventKey = msg.eventKey !== undefined ? String(msg.eventKey) : (msg.event && msg.event.id !== undefined ? String(msg.event.id) : null);
      try {
        const safeTarget = validateExternalUrl(targetUrl);
        await this._setStateValue(STATE_KEYS.replayUrl, safeTarget);
        const data = await replayCapturedWebhook({
          event: msg.event,
          targetUrl: safeTarget
        });
        this.postToWebview({
          type: "catcherReplayResult",
          eventId: eventKey,
          data
        });
      } catch (err) {
        this.postToWebview({
          type: "catcherReplayError",
          eventId: eventKey,
          error: err.message
        });
      }
      return;
    }

    if (msg.type === "catcherSaveProKey") {
      const key = String(msg.apiKey || "").trim();
      await this._setStateValue(STATE_KEYS.proApiKey, key);
      this.postToWebview({
        type: "catcherProKeySaved",
        hasKey: Boolean(key),
        apiKey: key
      });
      await this._pushProStatus(key);
      return;
    }

    if (msg.type === "catcherClearProKey") {
      await this._setStateValue(STATE_KEYS.proApiKey, "");
      this.postToWebview({
        type: "catcherProKeySaved",
        hasKey: false,
        apiKey: ""
      });
      this.postToWebview({ type: "proStatusResult", data: null });
      return;
    }

    if (msg.type === "catcherListProBins") {
      const state = this._getCatcherState();
      const providedKey = typeof msg.apiKey === "string" ? msg.apiKey.trim() : "";
      const apiKey = providedKey || state.proApiKey;
      try {
        if (!apiKey) {
          throw new Error("Enter your mcpw_... Pro API key to load permanent bins.");
        }
        if (providedKey && providedKey !== state.proApiKey) {
          await this._setStateValue(STATE_KEYS.proApiKey, providedKey);
        }
        const data = await listProWebhookBins({ apiKey });
        this.postToWebview({
          type: "catcherProBins",
          bins: data.bins
        });
        await this._pushProStatus(apiKey);
      } catch (err) {
        this.postToWebview({
          type: "catcherProError",
          error: err.message
        });
      }
      return;
    }

    if (msg.type === "proCheckout") {
      try {
        const quote = await createProCheckout({
          chain: msg.chain,
          plan: msg.plan,
          payerAddress: msg.payerAddress
        });
        const record = {
          intentId: quote.intentId,
          claimSecret: quote.claimSecret,
          chain: quote.chain,
          plan: quote.plan,
          receiver: quote.receiver,
          usdcContract: quote.usdcContract || "",
          exactAmountUsdc: quote.exactAmountUsdc,
          exactAmountMicros: quote.exactAmountMicros,
          payerAddress: quote.payerAddress || null,
          createdAt: quote.createdAt || "",
          expiresAt: quote.expiresAt || "",
          expiresAtUnix: quote.expiresAtUnix || null
        };
        await this._setStateValue(STATE_KEYS.pendingCheckout, record);
        this.postToWebview({
          type: "proCheckoutResult",
          data: publicCheckoutView(record)
        });
      } catch (err) {
        this.postToWebview({
          type: "proCheckoutResult",
          error: err.message
        });
      }
      return;
    }

    if (msg.type === "proClearCheckout") {
      await this._setStateValue(STATE_KEYS.pendingCheckout, null);
      this.postToWebview({ type: "proCheckoutCleared" });
      return;
    }

    if (msg.type === "proActivate") {
      const state = this._getCatcherState();
      const pending = state.pendingCheckout;
      const intentId = String((pending && pending.intentId) || msg.intentId || "").trim();
      const claimSecret = String((pending && pending.claimSecret) || msg.claimSecret || "").trim();
      try {
        const activated = await activateProCheckout({
          intentId,
          claimSecret,
          txHash: msg.txHash
        });
        const apiKey = String(activated.apiKey || "").trim();
        if (!apiKey) {
          throw new Error("Activation succeeded without an API key.");
        }
        await this._setStateValue(STATE_KEYS.proApiKey, apiKey);
        await this._setStateValue(STATE_KEYS.pendingCheckout, null);
        let bins = [];
        try {
          const listed = await listProWebhookBins({ apiKey });
          bins = listed.bins || [];
        } catch {
          bins = [];
        }
        this.postToWebview({
          type: "proActivateResult",
          ok: true,
          activated: {
            apiKey,
            plan: activated.plan,
            chain: activated.chain,
            expiresAt: activated.expiresAt,
            maxMonitors: activated.maxMonitors
          },
          bins
        });
        await this._pushProStatus(apiKey);
      } catch (err) {
        this.postToWebview({
          type: "proActivateResult",
          error: err.message
        });
      }
      return;
    }

    if (msg.type === "catcherSelectBin") {
      const bin = msg.bin;
      if (bin && bin.id) {
        const persistedBin = {
          id: bin.id,
          secretToken: bin.secretToken || "",
          hookUrl: bin.hookUrl,
          name: bin.name || null,
          forwardUrl: bin.forwardUrl || null,
          isPro: Boolean(bin.isPro),
          maxEvents: bin.maxEvents ?? null,
          expiresAt: bin.expiresAt || null
        };
        await this._setStateValue(STATE_KEYS.activeBin, persistedBin);
        this.postToWebview({ type: "catcherBinSelected", bin: persistedBin });
        const state = this._getCatcherState();
        try {
          const data = await fetchWebhookBinEvents({
            binId: persistedBin.id,
            secretToken: persistedBin.secretToken,
            apiKey: persistedBin.isPro ? state.proApiKey : undefined
          });
          this.postToWebview({
            type: "catcherEvents",
            bin: data.bin || persistedBin,
            events: data.events,
            fetchedAt: new Date().toISOString()
          });
        } catch (err) {
          this.postToWebview({
            type: "catcherEventsError",
            error: err.message
          });
        }
      }
      return;
    }

    if (msg.type === "copy") {
      await vscode.env.clipboard.writeText(String(msg.text || ""));
      vscode.window.showInformationMessage("Copied to clipboard.");
      return;
    }

    if (msg.type === "openExternal") {
      try {
        const safe = sanitizeExternalUrl(msg.url);
        await vscode.env.openExternal(vscode.Uri.parse(safe));
      } catch {
        // ignore unsafe or non-https external URLs
      }
    }
  }
}

function getSelectedText() {
  const editor = vscode.window.activeTextEditor;
  if (!editor || editor.selection.isEmpty) return "";
  return editor.document.getText(editor.selection);
}

async function pickWebhookProvider(placeHolder) {
  const picked = await vscode.window.showQuickPick(
    WEBHOOK_PROVIDERS.map((p) => ({
      label: p.label,
      description: p.headerName,
      id: p.id
    })),
    { placeHolder }
  );
  return picked ? picked.id : null;
}

function activate(context) {
  const provider = new JwtWebhookViewProvider(context);

  context.subscriptions.push(
    vscode.window.registerWebviewViewProvider("jwtWebhookDevkit.sidebarView", provider, {
      webviewOptions: { retainContextWhenHidden: true }
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand("jwtWebhookDevkit.open", async () => {
      await vscode.commands.executeCommand("workbench.view.extension.jwt-webhook-devkit");
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand("jwtWebhookDevkit.decodeJwtSelection", async () => {
      let raw = getSelectedText().trim();
      if (!raw) {
        raw = (await vscode.window.showInputBox({
          prompt: "Paste JWT token (optional Bearer prefix)",
          placeHolder: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
        })) || "";
      }
      if (!raw.trim()) return;
      try {
        const decoded = decodeJwt(raw);
        await vscode.commands.executeCommand("workbench.view.extension.jwt-webhook-devkit");
        provider.postToWebview({ type: "activateTab", tab: "jwt" });
        provider.postToWebview({ type: "jwtDecoded", input: raw, data: decoded });
        const summary = `JWT (${decoded.alg || "missing alg"}) · ${decoded.status.toUpperCase()}` +
          (decoded.claims.exp ? ` · exp ${decoded.claims.exp.relative}` : "");
        vscode.window.showInformationMessage(summary);
      } catch (err) {
        vscode.window.showErrorMessage(`JWT decode failed: ${err.message}`);
      }
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand("jwtWebhookDevkit.generateHmacSelection", async () => {
      let body = getSelectedText();
      if (!body) {
        body = await vscode.window.showInputBox({
          prompt: "Enter raw webhook payload body to sign",
          placeHolder: '{"event":"webhook.test"}'
        });
      }
      if (body === undefined) return;
      const providerId = await pickWebhookProvider("Select HMAC / Webhook signature format");
      if (!providerId) return;
      const secret = await vscode.window.showInputBox({
        prompt: "Enter signing secret",
        password: true,
        placeHolder: providerId === "svix" ? "whsec_..." : "your-webhook-secret"
      });
      if (!secret) return;
      try {
        const res = generateWebhookSignature({ provider: providerId, body, secret });
        await vscode.commands.executeCommand("workbench.view.extension.jwt-webhook-devkit");
        provider.postToWebview({ type: "activateTab", tab: "webhook" });
        provider.postToWebview({
          type: "webhookGenerated",
          provider: providerId,
          body,
          secret,
          data: res
        });
        const choice = await vscode.window.showInformationMessage(
          `${res.headerName}: ${res.signature}`,
          "Copy Signature",
          "Copy curl"
        );
        if (choice === "Copy Signature") {
          await vscode.env.clipboard.writeText(res.signature);
        } else if (choice === "Copy curl") {
          await vscode.env.clipboard.writeText(res.curlSnippet);
        }
      } catch (err) {
        vscode.window.showErrorMessage(`Signature generation failed: ${err.message}`);
      }
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand("jwtWebhookDevkit.verifyWebhookSelection", async () => {
      let body = getSelectedText();
      if (!body) {
        body = await vscode.window.showInputBox({
          prompt: "Enter raw webhook payload body to verify",
          placeHolder: '{"event":"webhook.test"}'
        });
      }
      if (body === undefined) return;
      const providerId = await pickWebhookProvider("Select webhook signature format to verify");
      if (!providerId) return;
      const signature = await vscode.window.showInputBox({
        prompt: "Paste incoming signature header value",
        placeHolder: "sha256=... | t=...,v1=... | v0=... | v1,..."
      });
      if (!signature) return;
      const secret = await vscode.window.showInputBox({
        prompt: "Enter webhook signing secret",
        password: true
      });
      if (!secret) return;

      let timestamp;
      let webhookId;
      if (providerId === "slack" || providerId === "svix") {
        timestamp = await vscode.window.showInputBox({
          prompt: "Enter webhook timestamp header (Unix seconds)",
          value: String(Math.floor(Date.now() / 1000))
        });
        if (!timestamp) return;
      }
      if (providerId === "svix") {
        webhookId = await vscode.window.showInputBox({
          prompt: "Enter webhook-id header value",
          placeHolder: "msg_..."
        });
        if (!webhookId) return;
      }

      try {
        const res = verifyWebhookSignature({
          provider: providerId,
          body,
          secret,
          signature,
          timestamp,
          webhookId
        });
        await vscode.commands.executeCommand("workbench.view.extension.jwt-webhook-devkit");
        provider.postToWebview({ type: "activateTab", tab: "webhook" });
        provider.postToWebview({
          type: "webhookVerified",
          provider: providerId,
          body,
          signature,
          data: res
        });
        if (res.valid) {
          vscode.window.showInformationMessage(`VALID: ${res.reason}`);
        } else {
          vscode.window.showWarningMessage(`INVALID: ${res.reason}`);
        }
      } catch (err) {
        vscode.window.showErrorMessage(`Webhook verification failed: ${err.message}`);
      }
    })
  );
}

function deactivate() {}

module.exports = {
  activate,
  deactivate,
  runEncodeOp
};
