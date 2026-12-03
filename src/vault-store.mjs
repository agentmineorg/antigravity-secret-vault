import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { normalizeHostList, suggestAllowedHosts } from './host-policy.mjs';
import { buildOtpAuthUri, generateTotpSecret, verifyTotpCode } from './totp.mjs';

export const SECRET_NAME_RE = /^[A-Z][A-Z0-9_]{0,127}$/;
export const VAULT_VERSION = 2;
export const VAULT_CIPHER = 'aes-256-gcm';
const ENCRYPTED_PREFIX = 'v2:aes-256-gcm:';
const AAD_PREFIX = 'antigravity-secret-vault:v2:';
const TOTP_AAD_LABEL = '__TOTP_SECRET__';

const POINTER_DIR = path.join(os.homedir(), '.config', 'antigravity-secret-vault');
const POINTER_FILE = path.join(POINTER_DIR, 'active-vault-path');
const DEFAULT_DATA_DIR = path.join(POINTER_DIR, 'data');
const PLUGIN_DATA_DIR = path.join(os.homedir(), '.gemini', 'antigravity', 'plugin_data', 'secret-vault');
const DEFAULT_MASTER_KEY_FILE = path.join(POINTER_DIR, '.master.key');

export function normalizeSecretName(raw) {
  return String(raw ?? '').trim().toUpperCase();
}

export function validateSecretName(name) {
  if (!SECRET_NAME_RE.test(name)) {
    throw new Error(
      `Invalid secret name "${name}". Use uppercase letters, digits, and underscores starting with a letter (e.g. GEMINI_API_KEY).`
    );
  }
  return name;
}

export function maskSecret(value) {
  const str = String(value ?? '');
  if (!str) return '';
  if (str.length <= 8) return '••••••••';
  return `${str.slice(0, 4)}••••${str.slice(-4)}`;
}

export function ensurePrivateDir(dirPath) {
  fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(dirPath, 0o700);
  } catch {
    // Ignore on filesystems that don't support chmod.
  }
}

function isInsideDir(targetPath, parentDir) {
  const rel = path.relative(path.resolve(parentDir), path.resolve(targetPath));
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function deriveKeyFromRawInput(raw) {
  const trimmed = String(raw ?? '').trim();
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return Buffer.from(trimmed, 'hex');
  }
  return Buffer.from(
    crypto.hkdfSync(
      'sha256',
      Buffer.from(trimmed, 'utf8'),
      Buffer.from('antigravity-secret-vault:salt:v2', 'utf8'),
      Buffer.from('antigravity-secret-vault:master-key:v2', 'utf8'),
      32
    )
  );
}

export function computeKeyId(keyBuf) {
  return crypto.createHash('sha256').update(keyBuf).digest('hex').slice(0, 8);
}

/**
 * Resolves where the 256-bit master key file lives for a given vaultPath.
 * - Standard user vaults (~/.gemini/antigravity/plugin_data/secret-vault or ~/.config/antigravity-secret-vault)
 *   store their master key separately at ~/.config/antigravity-secret-vault/.master.key (0600).
 * - Isolated/custom vaults (--data-dir /tmp/...) store a colocated .vault.key (0600) so tests stay self-contained.
 */
export function resolveKeyFilePath(vaultPath) {
  const explicitKeyPath = process.env.SECRET_VAULT_KEY_PATH && process.env.SECRET_VAULT_KEY_PATH.trim();
  if (explicitKeyPath) {
    return path.resolve(explicitKeyPath);
  }
  const absVault = path.resolve(vaultPath);
  if (isInsideDir(absVault, PLUGIN_DATA_DIR) || isInsideDir(absVault, POINTER_DIR)) {
    return DEFAULT_MASTER_KEY_FILE;
  }
  return path.join(path.dirname(absVault), '.vault.key');
}

export function loadOrCreateMasterKey(vaultPath, { createIfMissing = true } = {}) {
  if (process.env.SECRET_VAULT_KEY && process.env.SECRET_VAULT_KEY.trim()) {
    return deriveKeyFromRawInput(process.env.SECRET_VAULT_KEY);
  }

  const keyPath = resolveKeyFilePath(vaultPath);
  if (fs.existsSync(keyPath)) {
    const raw = fs.readFileSync(keyPath, 'utf8').trim();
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
  const tmpKeyPath = path.join(keyDir, `.key.${crypto.randomBytes(6).toString('hex')}.tmp`);
  fs.writeFileSync(tmpKeyPath, `${keyBuf.toString('hex')}\n`, { mode: 0o600 });
  try {
    fs.chmodSync(tmpKeyPath, 0o600);
  } catch {
    // Ignore on filesystems that don't support chmod.
  }
  fs.renameSync(tmpKeyPath, keyPath);
  try {
    fs.chmodSync(keyPath, 0o600);
  } catch {
    // Ignore on filesystems that don't support chmod.
  }
  return keyBuf;
}

function encryptPayloadWithAad(plaintext, aadLabel, keyBuf) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(VAULT_CIPHER, keyBuf, iv);
  cipher.setAAD(Buffer.from(`${AAD_PREFIX}${aadLabel}`, 'utf8'));
  const ct = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${ENCRYPTED_PREFIX}${iv.toString('hex')}:${tag.toString('hex')}:${ct.toString('hex')}`;
}

function decryptPayloadWithAad(encryptedPayload, aadLabel, keyBuf) {
  const str = String(encryptedPayload ?? '');
  if (!str.startsWith(ENCRYPTED_PREFIX)) {
    throw new Error(`Unsupported encrypted payload format for ${aadLabel}.`);
  }
  const rest = str.slice(ENCRYPTED_PREFIX.length);
  const parts = rest.split(':');
  if (parts.length !== 3) {
    throw new Error(`Malformed encrypted payload for ${aadLabel}.`);
  }
  const [ivHex, tagHex, ctHex] = parts;
  const iv = Buffer.from(ivHex, 'hex');
  const tag = Buffer.from(tagHex, 'hex');
  const ct = Buffer.from(ctHex, 'hex');
  if (iv.length !== 12 || tag.length !== 16) {
    throw new Error(`Invalid AES-256-GCM parameters for ${aadLabel}.`);
  }
  const decipher = crypto.createDecipheriv(VAULT_CIPHER, keyBuf, iv);
  decipher.setAAD(Buffer.from(`${AAD_PREFIX}${aadLabel}`, 'utf8'));
  decipher.setAuthTag(tag);
  const pt = Buffer.concat([decipher.update(ct), decipher.final()]);
  return pt.toString('utf8');
}

export function encryptSecretValue(plaintext, name, keyBuf) {
  const cleanName = validateSecretName(normalizeSecretName(name));
  return encryptPayloadWithAad(plaintext, cleanName, keyBuf);
}

export function decryptSecretValue(encryptedPayload, name, keyBuf) {
  const cleanName = validateSecretName(normalizeSecretName(name));
  return decryptPayloadWithAad(encryptedPayload, cleanName, keyBuf);
}

export function resolveVaultFile(dataDirArg) {
  const dir = dataDirArg && String(dataDirArg).trim() ? String(dataDirArg).trim() : DEFAULT_DATA_DIR;
  ensurePrivateDir(dir);
  const vaultPath = path.join(dir, 'vault.json');

  // Record active vault path so CLI runners (secret-vault-run) find the exact same store.
  try {
    ensurePrivateDir(POINTER_DIR);
    fs.writeFileSync(POINTER_FILE, `${vaultPath}\n`, { mode: 0o600 });
    fs.chmodSync(POINTER_FILE, 0o600);
  } catch {
    // Non-fatal if pointer directory isn't writable.
  }

  return vaultPath;
}

export function discoverVaultFile(explicitDataDir) {
  if (explicitDataDir && String(explicitDataDir).trim()) {
    return path.join(String(explicitDataDir).trim(), 'vault.json');
  }
  try {
    const pointed = fs.readFileSync(POINTER_FILE, 'utf8').trim();
    if (pointed && fs.existsSync(pointed)) return pointed;
  } catch {
    // Fall through to default path.
  }
  return path.join(DEFAULT_DATA_DIR, 'vault.json');
}

function readRawVault(vaultPath) {
  if (!fs.existsSync(vaultPath)) {
    return { version: VAULT_VERSION, cipher: VAULT_CIPHER, keyId: null, security: {}, secrets: {} };
  }
  const text = fs.readFileSync(vaultPath, 'utf8');
  if (!text.trim()) {
    return { version: VAULT_VERSION, cipher: VAULT_CIPHER, keyId: null, security: {}, secrets: {} };
  }
  const parsed = JSON.parse(text);
  if (!parsed || typeof parsed !== 'object' || typeof parsed.secrets !== 'object') {
    return { version: VAULT_VERSION, cipher: VAULT_CIPHER, keyId: null, security: {}, secrets: {} };
  }
  return {
    version: parsed.version || 1,
    cipher: parsed.cipher || null,
    keyId: parsed.keyId || null,
    security: parsed.security && typeof parsed.security === 'object' ? parsed.security : {},
    secrets: parsed.secrets,
  };
}

function writeRawVault(vaultPath, data) {
  const dir = path.dirname(vaultPath);
  ensurePrivateDir(dir);
  const payload = {
    version: data.version || VAULT_VERSION,
    cipher: data.cipher || VAULT_CIPHER,
    keyId: data.keyId || null,
    ...(data.security && Object.keys(data.security).length > 0 ? { security: data.security } : {}),
    secrets: data.secrets || {},
  };
  const tmpPath = path.join(dir, `.vault.${crypto.randomBytes(6).toString('hex')}.tmp`);
  fs.writeFileSync(tmpPath, JSON.stringify(payload, null, 2) + '\n', { mode: 0o600 });
  try {
    fs.chmodSync(tmpPath, 0o600);
  } catch {
    // Ignore on unsupported filesystems.
  }
  fs.renameSync(tmpPath, vaultPath);
  try {
    fs.chmodSync(vaultPath, 0o600);
  } catch {
    // Ignore on unsupported filesystems.
  }
}

function buildEncryptedEntry(name, cleanValue, description, updatedAt, keyBuf, allowedHosts = []) {
  const normalizedHosts = normalizeHostList(allowedHosts);
  return {
    encrypted: encryptSecretValue(cleanValue, name, keyBuf),
    masked: maskSecret(cleanValue),
    length: cleanValue.length,
    description: String(description ?? '').trim(),
    allowedHosts: normalizedHosts,
    updatedAt,
  };
}

/**
 * Transparently upgrades any legacy v1 plaintext entries in vault.json to v2 AES-256-GCM at rest.
 * Never returns or logs raw secret values.
 */
export function migrateVaultToEncrypted(vaultPath) {
  if (!fs.existsSync(vaultPath)) {
    return { migratedCount: 0, totalCount: 0, alreadyEncrypted: true, keyId: null };
  }
  const data = readRawVault(vaultPath);
  const entries = Object.entries(data.secrets);
  let migratedCount = 0;
  let needsWrite = data.version !== VAULT_VERSION || data.cipher !== VAULT_CIPHER || !data.keyId;

  const keyBuf = loadOrCreateMasterKey(vaultPath, { createIfMissing: true });
  const keyId = computeKeyId(keyBuf);
  const nextSecrets = {};

  for (const [rawName, entry] of entries) {
    if (!entry || typeof entry !== 'object') continue;
    if (entry.encrypted && !entry.value) {
      nextSecrets[rawName] = entry;
      continue;
    }
    if (entry.value) {
      const cleanName = validateSecretName(normalizeSecretName(rawName));
      const cleanVal = String(entry.value).trim();
      if (cleanVal) {
        nextSecrets[cleanName] = buildEncryptedEntry(
          cleanName,
          cleanVal,
          entry.description || '',
          entry.updatedAt || new Date().toISOString(),
          keyBuf,
          entry.allowedHosts || []
        );
        migratedCount += 1;
        needsWrite = true;
      }
    }
  }

  if (needsWrite) {
    writeRawVault(vaultPath, {
      version: VAULT_VERSION,
      cipher: VAULT_CIPHER,
      keyId: data.keyId || keyId,
      security: data.security || {},
      secrets: nextSecrets,
    });
  }

  return {
    migratedCount,
    totalCount: Object.keys(nextSecrets).length,
    alreadyEncrypted: migratedCount === 0 && !needsWrite,
    keyId: data.keyId || keyId,
  };
}

function extractEntryMetadata(name, entry) {
  const hasEncrypted = Boolean(entry && typeof entry.encrypted === 'string' && entry.encrypted.startsWith(ENCRYPTED_PREFIX));
  const hasPlain = Boolean(entry && typeof entry.value === 'string' && entry.value.length > 0);
  if (!hasEncrypted && !hasPlain) return null;
  const allowedHosts = Array.isArray(entry.allowedHosts) ? entry.allowedHosts : [];
  return {
    name,
    description: entry.description || '',
    masked: hasEncrypted ? (entry.masked || '••••••••') : maskSecret(entry.value),
    length: hasEncrypted ? Number(entry.length || 0) : String(entry.value ?? '').length,
    allowedHosts,
    suggestedHosts: suggestAllowedHosts(name),
    updatedAt: entry.updatedAt || null,
    encrypted: hasEncrypted,
  };
}

export class SecretVaultStore {
  constructor(dataDir) {
    this.vaultPath = resolveVaultFile(dataDir);
    if (fs.existsSync(this.vaultPath)) {
      try {
        migrateVaultToEncrypted(this.vaultPath);
      } catch {
        // Non-fatal on constructor; explicit operations surface any key errors.
      }
    }
  }

  listMetadata() {
    const data = readRawVault(this.vaultPath);
    return Object.entries(data.secrets)
      .map(([name, entry]) => extractEntryMetadata(name, entry))
      .filter(Boolean)
      .sort((a, b) => a.name.localeCompare(b.name));
  }

  has(rawName) {
    const name = validateSecretName(normalizeSecretName(rawName));
    const data = readRawVault(this.vaultPath);
    const meta = extractEntryMetadata(name, data.secrets[name]);
    if (!meta) {
      return {
        exists: false,
        name,
        masked: null,
        description: '',
        allowedHosts: [],
        suggestedHosts: suggestAllowedHosts(name),
        updatedAt: null,
        encrypted: false,
      };
    }
    return {
      exists: true,
      name,
      masked: meta.masked,
      description: meta.description,
      allowedHosts: meta.allowedHosts,
      suggestedHosts: meta.suggestedHosts,
      updatedAt: meta.updatedAt,
      encrypted: meta.encrypted,
    };
  }

  getTotpStatus() {
    const data = readRawVault(this.vaultPath);
    const totp = data.security?.totp;
    return {
      enabled: Boolean(totp?.enabled && totp?.encryptedSecret),
      updatedAt: totp?.updatedAt || null,
    };
  }

  listPasskeys() {
    const data = readRawVault(this.vaultPath);
    const list = Array.isArray(data.security?.passkeys) ? data.security.passkeys : [];
    return list.map((p) => ({
      credentialId: p.credentialId,
      label: p.label || 'Passkey',
      rpId: p.rpId || '',
      signCount: Number(p.signCount || 0),
      createdAt: p.createdAt || null,
      lastUsedAt: p.lastUsedAt || null,
    }));
  }

  getPasskeyRecord(credentialId) {
    const data = readRawVault(this.vaultPath);
    const list = Array.isArray(data.security?.passkeys) ? data.security.passkeys : [];
    return list.find((p) => p.credentialId === credentialId) || null;
  }

  addPasskey({ credentialId, label = 'Phone Passkey', publicKeyPem, rpId, signCount = 0 }) {
    const data = readRawVault(this.vaultPath);
    const keyBuf = loadOrCreateMasterKey(this.vaultPath, { createIfMissing: true });
    const keyId = data.keyId || computeKeyId(keyBuf);
    const existing = Array.isArray(data.security?.passkeys) ? data.security.passkeys : [];
    const filtered = existing.filter((p) => p.credentialId !== credentialId);
    const now = new Date().toISOString();
    filtered.push({
      credentialId,
      label: String(label || 'Phone Passkey').trim().slice(0, 64),
      publicKeyPem,
      rpId,
      signCount: Number(signCount || 0),
      createdAt: now,
      lastUsedAt: null,
    });
    writeRawVault(this.vaultPath, {
      version: VAULT_VERSION,
      cipher: VAULT_CIPHER,
      keyId,
      security: {
        ...(data.security || {}),
        passkeys: filtered,
      },
      secrets: data.secrets,
    });
    return { ok: true, credentialId, label, rpId, createdAt: now };
  }

  updatePasskeyUsage(credentialId, nextSignCount) {
    const data = readRawVault(this.vaultPath);
    const list = Array.isArray(data.security?.passkeys) ? data.security.passkeys : [];
    let changed = false;
    const now = new Date().toISOString();
    const updated = list.map((p) => {
      if (p.credentialId !== credentialId) return p;
      changed = true;
      return { ...p, signCount: Number(nextSignCount || 0), lastUsedAt: now };
    });
    if (changed) {
      writeRawVault(this.vaultPath, {
        version: data.version || VAULT_VERSION,
        cipher: data.cipher || VAULT_CIPHER,
        keyId: data.keyId || null,
        security: {
          ...(data.security || {}),
          passkeys: updated,
        },
        secrets: data.secrets,
      });
    }
  }

  removePasskey(credentialId) {
    const data = readRawVault(this.vaultPath);
    const list = Array.isArray(data.security?.passkeys) ? data.security.passkeys : [];
    const next = list.filter((p) => p.credentialId !== credentialId);
    const deleted = next.length !== list.length;
    if (deleted) {
      writeRawVault(this.vaultPath, {
        version: data.version || VAULT_VERSION,
        cipher: data.cipher || VAULT_CIPHER,
        keyId: data.keyId || null,
        security: {
          ...(data.security || {}),
          passkeys: next,
        },
        secrets: data.secrets,
      });
    }
    return { ok: true, credentialId, deleted };
  }

  createTotpSetup(account = 'VaultAdmin') {
    const secretBase32 = generateTotpSecret();
    const otpauthUri = buildOtpAuthUri({ secret: secretBase32, account });
    return { secretBase32, otpauthUri };
  }

  enableTotp(secretBase32, verificationCode, { timestampMs = Date.now() } = {}) {
    const cleanSecret = String(secretBase32 ?? '').trim().toUpperCase().replace(/\s+/g, '');
    if (!cleanSecret) {
      throw new Error('TOTP setup secret is required.');
    }
    const check = verifyTotpCode(cleanSecret, verificationCode, { timestampMs, lastUsedStep: -1 });
    if (!check.valid) {
      throw new Error('Invalid 6-digit 2FA verification code. Check your authenticator clock and try again.');
    }

    const keyBuf = loadOrCreateMasterKey(this.vaultPath, { createIfMissing: true });
    const keyId = computeKeyId(keyBuf);
    const data = readRawVault(this.vaultPath);
    if (data.keyId && data.keyId !== keyId) {
      throw new Error(`Secret Vault master key mismatch (expected keyId ${data.keyId}, got ${keyId}).`);
    }

    const updatedAt = new Date().toISOString();
    const nextSecurity = {
      ...(data.security || {}),
      totp: {
        enabled: true,
        encryptedSecret: encryptPayloadWithAad(cleanSecret, TOTP_AAD_LABEL, keyBuf),
        lastUsedStep: check.matchedStep,
        updatedAt,
      },
    };

    writeRawVault(this.vaultPath, {
      version: VAULT_VERSION,
      cipher: VAULT_CIPHER,
      keyId: data.keyId || keyId,
      security: nextSecurity,
      secrets: data.secrets,
    });

    return { ok: true, enabled: true, updatedAt };
  }

  verifyTotp(code, { timestampMs = Date.now() } = {}) {
    const data = readRawVault(this.vaultPath);
    const totp = data.security?.totp;
    if (!totp?.enabled || !totp?.encryptedSecret) {
      return { valid: true, enabled: false, reason: 'totp_not_enabled' };
    }
    const keyBuf = loadOrCreateMasterKey(this.vaultPath, { createIfMissing: false });
    if (data.keyId && data.keyId !== computeKeyId(keyBuf)) {
      throw new Error(
        `Secret Vault master key mismatch (expected keyId ${data.keyId}, got ${computeKeyId(keyBuf)}).`
      );
    }
    const secretBase32 = decryptPayloadWithAad(totp.encryptedSecret, TOTP_AAD_LABEL, keyBuf);
    const check = verifyTotpCode(secretBase32, code, {
      timestampMs,
      lastUsedStep: Number.isInteger(totp.lastUsedStep) ? totp.lastUsedStep : -1,
    });
    if (!check.valid) {
      return { valid: false, enabled: true, reason: check.reason };
    }

    // Persist monotonic lastUsedStep for strict replay protection.
    const nextSecurity = {
      ...(data.security || {}),
      totp: {
        ...totp,
        lastUsedStep: check.matchedStep,
      },
    };
    writeRawVault(this.vaultPath, {
      version: data.version || VAULT_VERSION,
      cipher: data.cipher || VAULT_CIPHER,
      keyId: data.keyId || null,
      security: nextSecurity,
      secrets: data.secrets,
    });
    return { valid: true, enabled: true, matchedStep: check.matchedStep, reason: 'ok' };
  }

  requireTotpIfEnabled(code, { timestampMs = Date.now() } = {}) {
    const status = this.getTotpStatus();
    if (!status.enabled) return { verified: true, enabled: false };
    if (!code || !String(code).trim()) {
      throw new Error('2FA verification code required. Enter your 6-digit authenticator code.');
    }
    const res = this.verifyTotp(code, { timestampMs });
    if (!res.valid) {
      if (res.reason === 'replayed') {
        throw new Error('That 2FA code was already used. Wait for the next 6-digit code.');
      }
      throw new Error('Invalid 6-digit 2FA code.');
    }
    return { verified: true, enabled: true };
  }

  disableTotp(code, { timestampMs = Date.now() } = {}) {
    const status = this.getTotpStatus();
    if (!status.enabled) return { ok: true, enabled: false };
    this.requireTotpIfEnabled(code, { timestampMs });
    const data = readRawVault(this.vaultPath);
    const nextSecurity = { ...(data.security || {}) };
    delete nextSecurity.totp;
    writeRawVault(this.vaultPath, {
      version: data.version || VAULT_VERSION,
      cipher: data.cipher || VAULT_CIPHER,
      keyId: data.keyId || null,
      security: nextSecurity,
      secrets: data.secrets,
    });
    return { ok: true, enabled: false };
  }

  save(rawName, value, description = '', options = {}) {
    const name = validateSecretName(normalizeSecretName(rawName));
    const cleanValue = String(value ?? '').trim();
    if (!cleanValue) {
      throw new Error('Secret value cannot be empty.');
    }

    if (options.requireTotp !== false) {
      this.requireTotpIfEnabled(options.totpCode);
    }

    const keyBuf = loadOrCreateMasterKey(this.vaultPath, { createIfMissing: true });
    const keyId = computeKeyId(keyBuf);
    const data = readRawVault(this.vaultPath);
    if (data.keyId && data.keyId !== keyId) {
      throw new Error(
        `Secret Vault master key mismatch (expected keyId ${data.keyId}, got ${keyId}).`
      );
    }

    // Opportunistically encrypt any legacy plaintext entries on write.
    const nextSecrets = {};
    for (const [k, existing] of Object.entries(data.secrets)) {
      if (!existing || typeof existing !== 'object') continue;
      if (existing.encrypted && !existing.value) {
        nextSecrets[k] = existing;
      } else if (existing.value) {
        const cleanK = validateSecretName(normalizeSecretName(k));
        nextSecrets[cleanK] = buildEncryptedEntry(
          cleanK,
          String(existing.value).trim(),
          existing.description || '',
          existing.updatedAt || new Date().toISOString(),
          keyBuf,
          existing.allowedHosts || []
        );
      }
    }

    const prevEntry = nextSecrets[name];
    const allowedHosts =
      options.allowedHosts !== undefined
        ? normalizeHostList(options.allowedHosts)
        : Array.isArray(prevEntry?.allowedHosts)
          ? prevEntry.allowedHosts
          : [];

    const updatedAt = new Date().toISOString();
    nextSecrets[name] = buildEncryptedEntry(name, cleanValue, description, updatedAt, keyBuf, allowedHosts);

    writeRawVault(this.vaultPath, {
      version: VAULT_VERSION,
      cipher: VAULT_CIPHER,
      keyId,
      security: data.security || {},
      secrets: nextSecrets,
    });

    return {
      ok: true,
      name,
      masked: nextSecrets[name].masked,
      description: nextSecrets[name].description,
      allowedHosts: nextSecrets[name].allowedHosts,
      updatedAt,
      encrypted: true,
    };
  }

  updatePolicy(rawName, { allowedHosts, description, totpCode, requireTotp = true } = {}) {
    const name = validateSecretName(normalizeSecretName(rawName));
    if (requireTotp) {
      this.requireTotpIfEnabled(totpCode);
    }
    const data = readRawVault(this.vaultPath);
    const existing = data.secrets[name];
    if (!existing) {
      throw new Error(`Secret ${name} not found in Secret Vault.`);
    }
    const nextHosts =
      allowedHosts !== undefined ? normalizeHostList(allowedHosts) : existing.allowedHosts || [];
    const nextDesc =
      description !== undefined ? String(description ?? '').trim() : existing.description || '';
    const updatedAt = new Date().toISOString();
    data.secrets[name] = {
      ...existing,
      allowedHosts: nextHosts,
      description: nextDesc,
      updatedAt,
    };
    writeRawVault(this.vaultPath, {
      version: data.version || VAULT_VERSION,
      cipher: data.cipher || VAULT_CIPHER,
      keyId: data.keyId || null,
      security: data.security || {},
      secrets: data.secrets,
    });
    return {
      ok: true,
      name,
      masked: existing.masked || '••••••••',
      description: nextDesc,
      allowedHosts: nextHosts,
      updatedAt,
    };
  }

  remove(rawName, { totpCode, requireTotp = true } = {}) {
    const name = validateSecretName(normalizeSecretName(rawName));
    if (requireTotp) {
      this.requireTotpIfEnabled(totpCode);
    }
    const data = readRawVault(this.vaultPath);
    const existed = Object.prototype.hasOwnProperty.call(data.secrets, name);
    if (existed) {
      delete data.secrets[name];
      writeRawVault(this.vaultPath, {
        version: data.version || VAULT_VERSION,
        cipher: data.cipher || VAULT_CIPHER,
        keyId: data.keyId || null,
        security: data.security || {},
        secrets: data.secrets,
      });
    }
    return { ok: true, name, deleted: existed };
  }
}

export function loadSecretsWithPolicy(vaultPath, names) {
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
      description: entry.description || '',
      allowedHosts: Array.isArray(entry.allowedHosts) ? entry.allowedHosts : [],
    };
  }
  if (missing.length > 0) {
    throw new Error(`Missing secret(s) in Secret Vault: ${missing.join(', ')}`);
  }
  return result;
}

export function loadSecretsForExec(vaultPath, names) {
  const loaded = loadSecretsWithPolicy(vaultPath, names);
  const result = {};
  for (const [k, v] of Object.entries(loaded)) {
    result[k] = v.value;
  }
  return result;
}
