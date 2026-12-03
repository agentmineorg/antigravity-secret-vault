#!/usr/bin/env node

// src/admin-entry.mjs
import fs2 from "node:fs";
import path2 from "node:path";
import readline from "node:readline";

// src/vault-store.mjs
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";

// src/host-policy.mjs
var KNOWN_PROVIDER_HOSTS = Object.freeze({
  OPENAI_API_KEY: ["api.openai.com"],
  OPENAI_KEY: ["api.openai.com"],
  GEMINI_API_KEY: ["generativelanguage.googleapis.com"],
  GOOGLE_API_KEY: ["generativelanguage.googleapis.com"],
  ANTHROPIC_API_KEY: ["api.anthropic.com"],
  CLAUDE_API_KEY: ["api.anthropic.com"],
  CLOUDFLARE_API_TOKEN: ["api.cloudflare.com"],
  CLOUDFLARE_API_KEY: ["api.cloudflare.com"],
  CLOUDFLARE_FOCALIS_API_KEY: ["api.cloudflare.com"],
  CF_API_TOKEN: ["api.cloudflare.com"],
  GITHUB_TOKEN: ["api.github.com", "uploads.github.com"],
  GH_TOKEN: ["api.github.com", "uploads.github.com"],
  STRIPE_API_KEY: ["api.stripe.com"],
  STRIPE_SECRET_KEY: ["api.stripe.com"],
  ELEVENLABS_API_KEY: ["api.elevenlabs.io"],
  FAL_KEY: ["fal.run", "queue.fal.run", "*.fal.run"],
  FAL_API_KEY: ["fal.run", "queue.fal.run", "*.fal.run"],
  REPLICATE_API_TOKEN: ["api.replicate.com"],
  GROQ_API_KEY: ["api.groq.com"],
  OPENROUTER_API_KEY: ["openrouter.ai"],
  RESEND_API_KEY: ["api.resend.com"],
  XAI_API_KEY: ["api.x.ai"],
  PERPLEXITY_API_KEY: ["api.perplexity.ai"],
  SLACK_BOT_TOKEN: ["slack.com", "*.slack.com"],
  SLACK_TOKEN: ["slack.com", "*.slack.com"],
  NOTION_API_KEY: ["api.notion.com"],
  NOTION_TOKEN: ["api.notion.com"],
  VERCEL_TOKEN: ["api.vercel.com"],
  NETLIFY_AUTH_TOKEN: ["api.netlify.com"],
  TELEGRAM_BOT_TOKEN: ["api.telegram.org"],
  DISCORD_BOT_TOKEN: ["discord.com"],
  HF_TOKEN: ["huggingface.co", "*.huggingface.co"],
  HUGGINGFACE_TOKEN: ["huggingface.co", "*.huggingface.co"],
  SUPABASE_SERVICE_ROLE_KEY: ["*.supabase.co"],
  SUPABASE_ANON_KEY: ["*.supabase.co"]
});

// src/vault-store.mjs
var SECRET_NAME_RE = /^[A-Z][A-Z0-9_]{0,127}$/;
var VAULT_VERSION = 2;
var VAULT_CIPHER = "aes-256-gcm";
var ENCRYPTED_PREFIX = "v2:aes-256-gcm:";
var AAD_PREFIX = "antigravity-secret-vault:v2:";
var POINTER_DIR = path.join(os.homedir(), ".config", "antigravity-secret-vault");
var POINTER_FILE = path.join(POINTER_DIR, "active-vault-path");
var DEFAULT_DATA_DIR = path.join(POINTER_DIR, "data");
var PLUGIN_DATA_DIR = path.join(os.homedir(), ".gemini", "antigravity", "plugin_data", "secret-vault");
var DEFAULT_MASTER_KEY_FILE = path.join(POINTER_DIR, ".master.key");
function normalizeSecretName(raw) {
  return String(raw ?? "").trim().toUpperCase();
}
function validateSecretName(name) {
  if (!SECRET_NAME_RE.test(name)) {
    throw new Error(
      `Invalid secret name "${name}". Use uppercase letters, digits, and underscores starting with a letter (e.g. GEMINI_API_KEY).`
    );
  }
  return name;
}
function maskSecret(value) {
  const str = String(value ?? "");
  if (!str) return "";
  if (str.length <= 8) return "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022";
  return `${str.slice(0, 4)}\u2022\u2022\u2022\u2022${str.slice(-4)}`;
}
function ensurePrivateDir(dirPath) {
  fs.mkdirSync(dirPath, { recursive: true, mode: 448 });
  try {
    fs.chmodSync(dirPath, 448);
  } catch {
  }
}
function isInsideDir(targetPath, parentDir) {
  const rel = path.relative(path.resolve(parentDir), path.resolve(targetPath));
  return rel === "" || !rel.startsWith("..") && !path.isAbsolute(rel);
}
function deriveKeyFromRawInput(raw) {
  const trimmed = String(raw ?? "").trim();
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return Buffer.from(trimmed, "hex");
  }
  return Buffer.from(
    crypto.hkdfSync(
      "sha256",
      Buffer.from(trimmed, "utf8"),
      Buffer.from("antigravity-secret-vault:salt:v2", "utf8"),
      Buffer.from("antigravity-secret-vault:master-key:v2", "utf8"),
      32
    )
  );
}
function computeKeyId(keyBuf) {
  return crypto.createHash("sha256").update(keyBuf).digest("hex").slice(0, 8);
}
function resolveKeyFilePath(vaultPath) {
  const explicitKeyPath = process.env.SECRET_VAULT_KEY_PATH && process.env.SECRET_VAULT_KEY_PATH.trim();
  if (explicitKeyPath) {
    return path.resolve(explicitKeyPath);
  }
  const absVault = path.resolve(vaultPath);
  if (isInsideDir(absVault, PLUGIN_DATA_DIR) || isInsideDir(absVault, POINTER_DIR)) {
    return DEFAULT_MASTER_KEY_FILE;
  }
  return path.join(path.dirname(absVault), ".vault.key");
}
function loadOrCreateMasterKey(vaultPath, { createIfMissing = true } = {}) {
  if (process.env.SECRET_VAULT_KEY && process.env.SECRET_VAULT_KEY.trim()) {
    return deriveKeyFromRawInput(process.env.SECRET_VAULT_KEY);
  }
  const keyPath = resolveKeyFilePath(vaultPath);
  if (fs.existsSync(keyPath)) {
    const raw = fs.readFileSync(keyPath, "utf8").trim();
    if (!raw) {
      throw new Error(`Secret Vault key file is empty: ${keyPath}`);
    }
    return deriveKeyFromRawInput(raw);
  }
  if (!createIfMissing) {
    throw new Error(
      `Secret Vault master key not found at ${keyPath}. Set SECRET_VAULT_KEY or restore the key file.`
    );
  }
  const keyDir = path.dirname(keyPath);
  ensurePrivateDir(keyDir);
  const keyBuf = crypto.randomBytes(32);
  const tmpKeyPath = path.join(keyDir, `.key.${crypto.randomBytes(6).toString("hex")}.tmp`);
  fs.writeFileSync(tmpKeyPath, `${keyBuf.toString("hex")}
`, { mode: 384 });
  try {
    fs.chmodSync(tmpKeyPath, 384);
  } catch {
  }
  fs.renameSync(tmpKeyPath, keyPath);
  try {
    fs.chmodSync(keyPath, 384);
  } catch {
  }
  return keyBuf;
}
function decryptPayloadWithAad(encryptedPayload, aadLabel, keyBuf) {
  const str = String(encryptedPayload ?? "");
  if (!str.startsWith(ENCRYPTED_PREFIX)) {
    throw new Error(`Unsupported encrypted payload format for ${aadLabel}.`);
  }
  const rest = str.slice(ENCRYPTED_PREFIX.length);
  const parts = rest.split(":");
  if (parts.length !== 3) {
    throw new Error(`Malformed encrypted payload for ${aadLabel}.`);
  }
  const [ivHex, tagHex, ctHex] = parts;
  const iv = Buffer.from(ivHex, "hex");
  const tag = Buffer.from(tagHex, "hex");
  const ct = Buffer.from(ctHex, "hex");
  if (iv.length !== 12 || tag.length !== 16) {
    throw new Error(`Invalid AES-256-GCM parameters for ${aadLabel}.`);
  }
  const decipher = crypto.createDecipheriv(VAULT_CIPHER, keyBuf, iv);
  decipher.setAAD(Buffer.from(`${AAD_PREFIX}${aadLabel}`, "utf8"));
  decipher.setAuthTag(tag);
  const pt = Buffer.concat([decipher.update(ct), decipher.final()]);
  return pt.toString("utf8");
}
function decryptSecretValue(encryptedPayload, name, keyBuf) {
  const cleanName = validateSecretName(normalizeSecretName(name));
  return decryptPayloadWithAad(encryptedPayload, cleanName, keyBuf);
}
function readRawVault(vaultPath) {
  if (!fs.existsSync(vaultPath)) {
    return { version: VAULT_VERSION, cipher: VAULT_CIPHER, keyId: null, security: {}, secrets: {} };
  }
  const text = fs.readFileSync(vaultPath, "utf8");
  if (!text.trim()) {
    return { version: VAULT_VERSION, cipher: VAULT_CIPHER, keyId: null, security: {}, secrets: {} };
  }
  const parsed = JSON.parse(text);
  if (!parsed || typeof parsed !== "object" || typeof parsed.secrets !== "object") {
    return { version: VAULT_VERSION, cipher: VAULT_CIPHER, keyId: null, security: {}, secrets: {} };
  }
  return {
    version: parsed.version || 1,
    cipher: parsed.cipher || null,
    keyId: parsed.keyId || null,
    security: parsed.security && typeof parsed.security === "object" ? parsed.security : {},
    secrets: parsed.secrets
  };
}
function loadSecretsWithPolicy(vaultPath, names) {
  const data = readRawVault(vaultPath);
  const result = {};
  const missing = [];
  let keyBuf = null;
  for (const rawName of names) {
    const name = validateSecretName(normalizeSecretName(rawName));
    const entry = data.secrets[name];
    if (!entry) {
      missing.push(name);
      continue;
    }
    let value = null;
    if (entry.encrypted) {
      if (!keyBuf) {
        keyBuf = loadOrCreateMasterKey(vaultPath, { createIfMissing: false });
        if (data.keyId && data.keyId !== computeKeyId(keyBuf)) {
          throw new Error(
            `Secret Vault master key mismatch (expected keyId ${data.keyId}, got ${computeKeyId(keyBuf)}).`
          );
        }
      }
      value = decryptSecretValue(entry.encrypted, name, keyBuf);
    } else if (entry.value) {
      value = entry.value;
    } else {
      missing.push(name);
      continue;
    }
    result[name] = {
      name,
      value,
      masked: entry.masked || maskSecret(value),
      description: entry.description || "",
      allowedHosts: Array.isArray(entry.allowedHosts) ? entry.allowedHosts : []
    };
  }
  if (missing.length > 0) {
    throw new Error(`Missing secret(s) in Secret Vault: ${missing.join(", ")}`);
  }
  return result;
}

// src/admin-entry.mjs
var DEFAULT_ENV_FILE = "/var/lib/secret-vault/daemon.env";
function parseEnvFile(filePath) {
  if (!fs2.existsSync(filePath)) return {};
  const out = {};
  for (const line of fs2.readFileSync(filePath, "utf8").split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eq = trimmed.indexOf("=");
    if (eq > 0) {
      out[trimmed.slice(0, eq).trim()] = trimmed.slice(eq + 1).trim();
    }
  }
  return out;
}
function loadConfig() {
  const envFile = process.env.SECRET_VAULT_ADMIN_ENV_FILE || DEFAULT_ENV_FILE;
  const fromFile = parseEnvFile(envFile);
  const host = process.env.SECRET_VAULT_CONTROL_HOST || fromFile.SECRET_VAULT_CONTROL_HOST || "127.0.0.1";
  const port = process.env.SECRET_VAULT_CONTROL_PORT || fromFile.SECRET_VAULT_CONTROL_PORT || "48124";
  const controlUrl = process.env.SECRET_VAULT_DAEMON_URL || `http://${host}:${port}`;
  const adminToken = process.env.SECRET_VAULT_ADMIN_TOKEN || fromFile.SECRET_VAULT_ADMIN_TOKEN || "";
  return { controlUrl: controlUrl.replace(/\/$/, ""), adminToken };
}
async function api(cfg2, endpoint, { method = "GET", body } = {}) {
  const headers = { "content-type": "application/json" };
  if (cfg2.adminToken) headers.authorization = `Bearer ${cfg2.adminToken}`;
  const res = await fetch(`${cfg2.controlUrl}${endpoint}`, {
    method,
    headers,
    body: body !== void 0 ? JSON.stringify(body) : void 0
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}
function promptHidden(promptText) {
  return new Promise((resolve) => {
    process.stderr.write(promptText);
    const stdin = process.stdin;
    if (!stdin.isTTY) {
      const rl = readline.createInterface({ input: stdin });
      rl.once("line", (line) => {
        rl.close();
        resolve(line);
      });
      return;
    }
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding("utf8");
    let value = "";
    const onData = (ch) => {
      if (ch === "\r" || ch === "\n") {
        stdin.setRawMode(false);
        stdin.pause();
        stdin.off("data", onData);
        process.stderr.write("\n");
        resolve(value);
      } else if (ch === "") {
        stdin.setRawMode(false);
        process.stderr.write("\nAborted.\n");
        process.exit(130);
      } else if (ch === "\x7F" || ch === "\b") {
        value = value.slice(0, -1);
      } else {
        value += ch;
      }
    };
    stdin.on("data", onData);
  });
}
function usage() {
  console.log(`Usage: sudo secret-vault-admin <command> [args...]

Commands:
  status                              Show daemon health, proxy port, TOTP & Passkeys count
  list                                List stored secrets (names, masked previews, allowedHosts)
  set <NAME> [--hosts h1,h2] [--desc D]  Prompt securely (no echo) and save a secret
  hosts <NAME> <h1,h2>                Update allowed proxy hosts for an existing secret
  delete <NAME>                       Delete a secret from the daemon vault
  enroll-passkey [--url BASE_URL]     Generate a 5-min single-use Passkey enrollment link for your phone
  passkeys                            List registered Passkeys
  revoke-all                          Emergency kill switch: revoke all active proxy leases
  import-vault <vault.json>           Re-encrypt & import secrets from a legacy user vault.json
`);
}
var args = process.argv.slice(2);
var cmd = args[0];
if (!cmd || cmd === "--help" || cmd === "-h") {
  usage();
  process.exit(0);
}
var cfg = loadConfig();
try {
  if (cmd === "status") {
    const [health, auth] = await Promise.all([api(cfg, "/health"), api(cfg, "/auth/status")]);
    console.log(
      JSON.stringify(
        {
          ok: health.ok,
          proxy: `${health.proxyHost}:${health.proxyPort}`,
          controlUrl: cfg.controlUrl,
          caCertPath: health.caCertPath,
          activeLeases: health.activeLeaseCount,
          totpEnabled: Boolean(health.totp?.enabled),
          passkeysEnrolled: (auth.passkeys || []).length
        },
        null,
        2
      )
    );
  } else if (cmd === "list") {
    const data = await api(cfg, "/secrets");
    if (!data.secrets?.length) {
      console.log("No secrets stored in daemon vault yet.");
    } else {
      for (const s of data.secrets) {
        const hosts = s.allowedHosts?.length ? s.allowedHosts.join(", ") : "(none)";
        console.log(`${s.name}  ${s.masked}  hosts=[${hosts}]${s.description ? `  # ${s.description}` : ""}`);
      }
    }
  } else if (cmd === "set") {
    const name = args[1];
    if (!name) throw new Error("Usage: secret-vault-admin set <NAME> [--hosts h1,h2] [--desc D]");
    let hosts = "";
    let desc = "";
    for (let i = 2; i < args.length; i++) {
      if (args[i] === "--hosts") hosts = args[++i] || "";
      else if (args[i] === "--desc") desc = args[++i] || "";
    }
    const value = await promptHidden(`Enter value for ${name} (hidden): `);
    if (!value.trim()) throw new Error("Secret value cannot be empty.");
    const res = await api(cfg, "/admin/secrets", {
      method: "POST",
      body: { name, value: value.trim(), allowedHosts: hosts, description: desc }
    });
    console.log(`Saved ${res.saved.name} (${res.saved.masked}) hosts=[${(res.saved.allowedHosts || []).join(", ")}]`);
  } else if (cmd === "hosts") {
    const name = args[1];
    const hosts = args[2];
    if (!name || hosts === void 0) throw new Error("Usage: secret-vault-admin hosts <NAME> <h1,h2>");
    const res = await api(cfg, `/admin/secrets/${encodeURIComponent(name)}/policy`, {
      method: "PATCH",
      body: { allowedHosts: hosts }
    });
    console.log(`Updated ${res.updated.name} hosts=[${(res.updated.allowedHosts || []).join(", ")}]`);
  } else if (cmd === "delete") {
    const name = args[1];
    if (!name) throw new Error("Usage: secret-vault-admin delete <NAME>");
    await api(cfg, `/admin/secrets/${encodeURIComponent(name)}`, { method: "DELETE", body: {} });
    console.log(`Deleted ${name}.`);
  } else if (cmd === "enroll-passkey") {
    let baseUrl = cfg.controlUrl;
    for (let i = 1; i < args.length; i++) {
      if (args[i] === "--url") baseUrl = (args[++i] || baseUrl).replace(/\/$/, "");
    }
    const res = await api(cfg, "/admin/passkeys/enroll-token", { method: "POST", body: {} });
    const link = `${baseUrl}/?enroll=${encodeURIComponent(res.enrollToken)}`;
    console.log(`One-time Passkey enrollment link (valid 5 minutes):

  ${link}
`);
    console.log("Open this link on your phone (over Tailscale HTTPS) or laptop to register your fingerprint.");
  } else if (cmd === "passkeys") {
    const auth = await api(cfg, "/auth/status");
    console.log(JSON.stringify(auth.passkeys || [], null, 2));
  } else if (cmd === "revoke-all") {
    const res = await api(cfg, "/leases/revoke-all", { method: "POST", body: {} });
    console.log(`Revoked ${res.revokedCount} active lease(s).`);
  } else if (cmd === "import-vault") {
    const srcVault = args[1];
    if (!srcVault || !fs2.existsSync(srcVault)) {
      throw new Error("Usage: secret-vault-admin import-vault /path/to/old/vault.json");
    }
    const raw = JSON.parse(fs2.readFileSync(srcVault, "utf8"));
    const names = Object.keys(raw.secrets || {});
    if (names.length === 0) {
      console.log("No secrets found in source vault.");
      process.exit(0);
    }
    const loaded = loadSecretsWithPolicy(path2.resolve(srcVault), names);
    let count = 0;
    for (const item of Object.values(loaded)) {
      await api(cfg, "/admin/secrets", {
        method: "POST",
        body: {
          name: item.name,
          value: item.value,
          description: item.description,
          allowedHosts: item.allowedHosts
        }
      });
      count += 1;
    }
    console.log(`Imported and re-encrypted ${count} secret(s) into isolated secret-vaultd.`);
  } else {
    usage();
    process.exit(2);
  }
} catch (err) {
  console.error(`Error: ${err.message}`);
  process.exit(1);
}
