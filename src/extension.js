"use strict";

const crypto = require("node:crypto");
const vscode = require("vscode");
const {
  WEBHOOK_PROVIDERS,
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
  sendSignedWebhook
} = require("./core");
const { renderWebviewHtml } = require("./webview");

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

    if (msg.type === "copy") {
      await vscode.env.clipboard.writeText(String(msg.text || ""));
      vscode.window.showInformationMessage("Copied to clipboard.");
      return;
    }

    if (msg.type === "openExternal") {
      try {
        const safe = validateExternalUrl(msg.url);
        await vscode.env.openExternal(vscode.Uri.parse(safe));
      } catch {
        // ignore invalid external URLs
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
