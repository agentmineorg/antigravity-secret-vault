import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';

export const SECRET_NAME_RE = /^[A-Z][A-Z0-9_]{0,127}$/;
export const VAULT_VERSION = 2;
export const VAULT_CIPHER = 'aes-256-gcm';
const ENCRYPTED_PREFIX = 'v2:aes-256-gcm:';
const AAD_PREFIX = 'antigravity-secret-vault:v2:';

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

export function encryptSecretValue(plaintext, name, keyBuf) {
  const cleanName = validateSecretName(normalizeSecretName(name));
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(VAULT_CIPHER, keyBuf, iv);
  cipher.setAAD(Buffer.from(`${AAD_PREFIX}${cleanName}`, 'utf8'));
  const ct = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${ENCRYPTED_PREFIX}${iv.toString('hex')}:${tag.toString('hex')}:${ct.toString('hex')}`;
}

export function decryptSecretValue(encryptedPayload, name, keyBuf) {
  const cleanName = validateSecretName(normalizeSecretName(name));
  const str = String(encryptedPayload ?? '');
  if (!str.startsWith(ENCRYPTED_PREFIX)) {
    throw new Error(`Unsupported encrypted secret format for ${cleanName}.`);
  }
  const rest = str.slice(ENCRYPTED_PREFIX.length);
  const parts = rest.split(':');
  if (parts.length !== 3) {
    throw new Error(`Malformed encrypted secret payload for ${cleanName}.`);
  }
  const [ivHex, tagHex, ctHex] = parts;
  const iv = Buffer.from(ivHex, 'hex');
  const tag = Buffer.from(tagHex, 'hex');
  const ct = Buffer.from(ctHex, 'hex');
  if (iv.length !== 12 || tag.length !== 16) {
    throw new Error(`Invalid AES-256-GCM parameters for ${cleanName}.`);
  }
  const decipher = crypto.createDecipheriv(VAULT_CIPHER, keyBuf, iv);
  decipher.setAAD(Buffer.from(`${AAD_PREFIX}${cleanName}`, 'utf8'));
  decipher.setAuthTag(tag);
  const pt = Buffer.concat([decipher.update(ct), decipher.final()]);
  return pt.toString('utf8');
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
    return { version: VAULT_VERSION, cipher: VAULT_CIPHER, keyId: null, secrets: {} };
  }
  const text = fs.readFileSync(vaultPath, 'utf8');
  if (!text.trim()) {
    return { version: VAULT_VERSION, cipher: VAULT_CIPHER, keyId: null, secrets: {} };
  }
  const parsed = JSON.parse(text);
  if (!parsed || typeof parsed !== 'object' || typeof parsed.secrets !== 'object') {
    return { version: VAULT_VERSION, cipher: VAULT_CIPHER, keyId: null, secrets: {} };
  }
  return {
    version: parsed.version || 1,
    cipher: parsed.cipher || null,
    keyId: parsed.keyId || null,
    secrets: parsed.secrets,
  };
}

function writeRawVault(vaultPath, data) {
  const dir = path.dirname(vaultPath);
  ensurePrivateDir(dir);
  const tmpPath = path.join(dir, `.vault.${crypto.randomBytes(6).toString('hex')}.tmp`);
  fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2) + '\n', { mode: 0o600 });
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

function buildEncryptedEntry(name, cleanValue, description, updatedAt, keyBuf) {
  return {
    encrypted: encryptSecretValue(cleanValue, name, keyBuf),
    masked: maskSecret(cleanValue),
    length: cleanValue.length,
    description: String(description ?? '').trim(),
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
          keyBuf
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
  return {
    name,
    description: entry.description || '',
    masked: hasEncrypted ? (entry.masked || '••••••••') : maskSecret(entry.value),
    length: hasEncrypted ? Number(entry.length || 0) : String(entry.value ?? '').length,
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
      return { exists: false, name, masked: null, description: '', updatedAt: null, encrypted: false };
    }
    return {
      exists: true,
      name,
      masked: meta.masked,
      description: meta.description,
      updatedAt: meta.updatedAt,
      encrypted: meta.encrypted,
    };
  }

  save(rawName, value, description = '') {
    const name = validateSecretName(normalizeSecretName(rawName));
    const cleanValue = String(value ?? '').trim();
    if (!cleanValue) {
      throw new Error('Secret value cannot be empty.');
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
          keyBuf
        );
      }
    }

    const updatedAt = new Date().toISOString();
    nextSecrets[name] = buildEncryptedEntry(name, cleanValue, description, updatedAt, keyBuf);

    writeRawVault(this.vaultPath, {
      version: VAULT_VERSION,
      cipher: VAULT_CIPHER,
      keyId,
      secrets: nextSecrets,
    });

    return {
      ok: true,
      name,
      masked: nextSecrets[name].masked,
      description: nextSecrets[name].description,
      updatedAt,
      encrypted: true,
    };
  }

  remove(rawName) {
    const name = validateSecretName(normalizeSecretName(rawName));
    const data = readRawVault(this.vaultPath);
    const existed = Object.prototype.hasOwnProperty.call(data.secrets, name);
    if (existed) {
      delete data.secrets[name];
      writeRawVault(this.vaultPath, {
        version: data.version || VAULT_VERSION,
        cipher: data.cipher || VAULT_CIPHER,
        keyId: data.keyId || null,
        secrets: data.secrets,
      });
    }
    return { ok: true, name, deleted: existed };
  }
}

export function loadSecretsForExec(vaultPath, names) {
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
    if (entry.encrypted) {
      if (!keyBuf) {
        keyBuf = loadOrCreateMasterKey(vaultPath, { createIfMissing: false });
        if (data.keyId && data.keyId !== computeKeyId(keyBuf)) {
          throw new Error(
            `Secret Vault master key mismatch (expected keyId ${data.keyId}, got ${computeKeyId(keyBuf)}).`
          );
        }
      }
      result[name] = decryptSecretValue(entry.encrypted, name, keyBuf);
    } else if (entry.value) {
      result[name] = entry.value;
    } else {
      missing.push(name);
    }
  }
  if (missing.length > 0) {
    throw new Error(`Missing secret(s) in Secret Vault: ${missing.join(', ')}`);
  }
  return result;
}
