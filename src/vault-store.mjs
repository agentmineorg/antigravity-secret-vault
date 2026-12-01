import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';

export const SECRET_NAME_RE = /^[A-Z][A-Z0-9_]{0,127}$/;

const POINTER_DIR = path.join(os.homedir(), '.config', 'antigravity-secret-vault');
const POINTER_FILE = path.join(POINTER_DIR, 'active-vault-path');
const DEFAULT_DATA_DIR = path.join(POINTER_DIR, 'data');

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
    return { version: 1, secrets: {} };
  }
  const text = fs.readFileSync(vaultPath, 'utf8');
  if (!text.trim()) return { version: 1, secrets: {} };
  const parsed = JSON.parse(text);
  if (!parsed || typeof parsed !== 'object' || typeof parsed.secrets !== 'object') {
    return { version: 1, secrets: {} };
  }
  return { version: 1, secrets: parsed.secrets };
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

export class SecretVaultStore {
  constructor(dataDir) {
    this.vaultPath = resolveVaultFile(dataDir);
  }

  listMetadata() {
    const data = readRawVault(this.vaultPath);
    return Object.entries(data.secrets)
      .map(([name, entry]) => ({
        name,
        description: entry.description || '',
        masked: maskSecret(entry.value),
        length: String(entry.value ?? '').length,
        updatedAt: entry.updatedAt || null,
      }))
      .sort((a, b) => a.name.localeCompare(b.name));
  }

  has(rawName) {
    const name = validateSecretName(normalizeSecretName(rawName));
    const data = readRawVault(this.vaultPath);
    const entry = data.secrets[name];
    if (!entry || !entry.value) {
      return { exists: false, name, masked: null, description: '', updatedAt: null };
    }
    return {
      exists: true,
      name,
      masked: maskSecret(entry.value),
      description: entry.description || '',
      updatedAt: entry.updatedAt || null,
    };
  }

  save(rawName, value, description = '') {
    const name = validateSecretName(normalizeSecretName(rawName));
    const cleanValue = String(value ?? '').trim();
    if (!cleanValue) {
      throw new Error('Secret value cannot be empty.');
    }
    const data = readRawVault(this.vaultPath);
    const updatedAt = new Date().toISOString();
    data.secrets[name] = {
      value: cleanValue,
      description: String(description ?? '').trim(),
      updatedAt,
    };
    writeRawVault(this.vaultPath, data);
    return {
      ok: true,
      name,
      masked: maskSecret(cleanValue),
      description: data.secrets[name].description,
      updatedAt,
    };
  }

  remove(rawName) {
    const name = validateSecretName(normalizeSecretName(rawName));
    const data = readRawVault(this.vaultPath);
    const existed = Object.prototype.hasOwnProperty.call(data.secrets, name);
    if (existed) {
      delete data.secrets[name];
      writeRawVault(this.vaultPath, data);
    }
    return { ok: true, name, deleted: existed };
  }
}

export function loadSecretsForExec(vaultPath, names) {
  const data = readRawVault(vaultPath);
  const result = {};
  const missing = [];
  for (const rawName of names) {
    const name = validateSecretName(normalizeSecretName(rawName));
    const entry = data.secrets[name];
    if (!entry || !entry.value) {
      missing.push(name);
    } else {
      result[name] = entry.value;
    }
  }
  if (missing.length > 0) {
    throw new Error(`Missing secret(s) in Secret Vault: ${missing.join(', ')}`);
  }
  return result;
}
