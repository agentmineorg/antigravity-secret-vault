#!/usr/bin/env node
/**
 * secret-vault-run: Execute a command with secrets injected from Antigravity Secret Vault
 * without ever exposing secret values to the agent or terminal output.
 *
 * Supports both v2 AES-256-GCM encrypted vaults and legacy v1 plaintext vaults.
 *
 * Usage:
 *   secret-vault-run --secret GEMINI_API_KEY [--secret OTHER] [--map GEMINI_API_KEY=GOOGLE_API_KEY] [--unset GOOGLE_API_KEY] -- <cmd> [args...]
 *   secret-vault-run --migrate [--data-dir DIR]
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';

const VAULT_VERSION = 2;
const VAULT_CIPHER = 'aes-256-gcm';
const ENCRYPTED_PREFIX = 'v2:aes-256-gcm:';
const AAD_PREFIX = 'antigravity-secret-vault:v2:';

const POINTER_DIR = path.join(os.homedir(), '.config', 'antigravity-secret-vault');
const POINTER_FILE = path.join(POINTER_DIR, 'active-vault-path');
const PLUGIN_DATA_DIR = path.join(os.homedir(), '.gemini', 'antigravity', 'plugin_data', 'secret-vault');
const PLUGIN_DATA_VAULT = path.join(PLUGIN_DATA_DIR, 'vault.json');
const DEFAULT_VAULT = path.join(POINTER_DIR, 'data', 'vault.json');
const DEFAULT_MASTER_KEY_FILE = path.join(POINTER_DIR, '.master.key');

function resolveVault(explicitDir) {
  if (explicitDir) return path.join(explicitDir, 'vault.json');
  try {
    const pointed = fs.readFileSync(POINTER_FILE, 'utf8').trim();
    if (pointed && fs.existsSync(pointed)) return pointed;
  } catch {
    // Fallback
  }
  if (fs.existsSync(PLUGIN_DATA_VAULT)) return PLUGIN_DATA_VAULT;
  return DEFAULT_VAULT;
}

function isInsideDir(targetPath, parentDir) {
  const rel = path.relative(path.resolve(parentDir), path.resolve(targetPath));
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function ensurePrivateDir(dirPath) {
  fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(dirPath, 0o700);
  } catch {
    // Ignore on filesystems without POSIX chmod.
  }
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

function computeKeyId(keyBuf) {
  return crypto.createHash('sha256').update(keyBuf).digest('hex').slice(0, 8);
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
  return path.join(path.dirname(absVault), '.vault.key');
}

function loadOrCreateMasterKey(vaultPath, { createIfMissing = false } = {}) {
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
    // Ignore
  }
  fs.renameSync(tmpKeyPath, keyPath);
  try {
    fs.chmodSync(keyPath, 0o600);
  } catch {
    // Ignore
  }
  return keyBuf;
}

function maskSecret(value) {
  const str = String(value ?? '');
  if (!str) return '';
  if (str.length <= 8) return '••••••••';
  return `${str.slice(0, 4)}••••${str.slice(-4)}`;
}

function encryptSecretValue(plaintext, name, keyBuf) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(VAULT_CIPHER, keyBuf, iv);
  cipher.setAAD(Buffer.from(`${AAD_PREFIX}${name}`, 'utf8'));
  const ct = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${ENCRYPTED_PREFIX}${iv.toString('hex')}:${tag.toString('hex')}:${ct.toString('hex')}`;
}

function decryptSecretValue(encryptedPayload, name, keyBuf) {
  const str = String(encryptedPayload ?? '');
  if (!str.startsWith(ENCRYPTED_PREFIX)) {
    throw new Error(`Unsupported encrypted secret format for ${name}.`);
  }
  const parts = str.slice(ENCRYPTED_PREFIX.length).split(':');
  if (parts.length !== 3) {
    throw new Error(`Malformed encrypted secret payload for ${name}.`);
  }
  const [ivHex, tagHex, ctHex] = parts;
  const iv = Buffer.from(ivHex, 'hex');
  const tag = Buffer.from(tagHex, 'hex');
  const ct = Buffer.from(ctHex, 'hex');
  if (iv.length !== 12 || tag.length !== 16) {
    throw new Error(`Invalid AES-256-GCM parameters for ${name}.`);
  }
  const decipher = crypto.createDecipheriv(VAULT_CIPHER, keyBuf, iv);
  decipher.setAAD(Buffer.from(`${AAD_PREFIX}${name}`, 'utf8'));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
}

function writeVaultAtomic(vaultPath, data) {
  const dir = path.dirname(vaultPath);
  ensurePrivateDir(dir);
  const tmpPath = path.join(dir, `.vault.${crypto.randomBytes(6).toString('hex')}.tmp`);
  fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2) + '\n', { mode: 0o600 });
  try {
    fs.chmodSync(tmpPath, 0o600);
  } catch {
    // Ignore
  }
  fs.renameSync(tmpPath, vaultPath);
  try {
    fs.chmodSync(vaultPath, 0o600);
  } catch {
    // Ignore
  }
}

function parseArgs(argv) {
  const secrets = [];
  const mappings = [];
  const unsets = [];
  let dataDir = null;
  let all = false;
  let migrate = false;
  let cmdIndex = -1;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--') {
      cmdIndex = i + 1;
      break;
    } else if (arg === '--secret' || arg === '-s') {
      secrets.push(argv[++i]);
    } else if (arg.startsWith('--secret=')) {
      secrets.push(arg.slice('--secret='.length));
    } else if (arg === '--map' || arg === '-m') {
      mappings.push(argv[++i]);
    } else if (arg.startsWith('--map=')) {
      mappings.push(arg.slice('--map='.length));
    } else if (arg === '--unset' || arg === '-u') {
      unsets.push(argv[++i]);
    } else if (arg.startsWith('--unset=')) {
      unsets.push(arg.slice('--unset='.length));
    } else if (arg === '--data-dir') {
      dataDir = argv[++i];
    } else if (arg.startsWith('--data-dir=')) {
      dataDir = arg.slice('--data-dir='.length);
    } else if (arg === '--all') {
      all = true;
    } else if (arg === '--migrate') {
      migrate = true;
    } else if (arg === '--help' || arg === '-h') {
      console.error(
        'Usage:\n' +
          '  secret-vault-run --secret NAME [--map SRC=DEST] [--unset VAR] [--all] -- <command> [args...]\n' +
          '  secret-vault-run --migrate [--data-dir DIR]'
      );
      process.exit(0);
    } else {
      console.error(`Unknown flag: ${arg}. Separate command with --`);
      process.exit(2);
    }
  }

  if (!migrate && (cmdIndex === -1 || cmdIndex >= argv.length)) {
    console.error('Error: missing command after --');
    process.exit(2);
  }

  return {
    secrets,
    mappings,
    unsets,
    dataDir,
    all,
    migrate,
    cmd: cmdIndex >= 0 ? argv[cmdIndex] : null,
    cmdArgs: cmdIndex >= 0 ? argv.slice(cmdIndex + 1) : [],
  };
}

function redact(chunk, secretValues) {
  let text = chunk.toString('utf8');
  for (const val of secretValues) {
    if (val && val.length >= 4 && text.includes(val)) {
      text = text.split(val).join('[REDACTED_SECRET]');
    }
  }
  return text;
}

const opts = parseArgs(process.argv.slice(2));
const vaultPath = resolveVault(opts.dataDir);

if (!fs.existsSync(vaultPath)) {
  console.error(`Error: Secret Vault not found at ${vaultPath}. Store secrets via the Secret Vault UI first.`);
  process.exit(1);
}

const vault = JSON.parse(fs.readFileSync(vaultPath, 'utf8'));
const store = vault?.secrets || {};

if (opts.migrate) {
  const keyBuf = loadOrCreateMasterKey(vaultPath, { createIfMissing: true });
  const keyId = computeKeyId(keyBuf);
  if (vault.keyId && vault.keyId !== keyId) {
    console.error(`Error: Secret Vault master key mismatch (expected keyId ${vault.keyId}, got ${keyId}).`);
    process.exit(1);
  }
  let migratedCount = 0;
  let needsWrite = vault.version !== VAULT_VERSION || vault.cipher !== VAULT_CIPHER || !vault.keyId;
  const nextSecrets = {};

  for (const [rawName, entry] of Object.entries(store)) {
    if (!entry || typeof entry !== 'object') continue;
    const name = String(rawName || '').trim().toUpperCase();
    if (entry.encrypted && !entry.value) {
      nextSecrets[name] = entry;
      continue;
    }
    if (entry.value) {
      const cleanVal = String(entry.value).trim();
      if (cleanVal) {
        nextSecrets[name] = {
          encrypted: encryptSecretValue(cleanVal, name, keyBuf),
          masked: maskSecret(cleanVal),
          length: cleanVal.length,
          description: String(entry.description ?? '').trim(),
          updatedAt: entry.updatedAt || new Date().toISOString(),
        };
        migratedCount += 1;
        needsWrite = true;
      }
    }
  }

  if (needsWrite) {
    writeVaultAtomic(vaultPath, {
      version: VAULT_VERSION,
      cipher: VAULT_CIPHER,
      keyId,
      secrets: nextSecrets,
    });
  }

  console.log(
    JSON.stringify({
      ok: true,
      vaultPath,
      cipher: VAULT_CIPHER,
      keyId,
      migratedCount,
      totalCount: Object.keys(nextSecrets).length,
    })
  );
  process.exit(0);
}

let cachedKeyBuf = null;
function resolveEntryValue(name, entry) {
  if (!entry) return null;
  if (entry.encrypted) {
    if (!cachedKeyBuf) {
      cachedKeyBuf = loadOrCreateMasterKey(vaultPath, { createIfMissing: false });
      if (vault.keyId && vault.keyId !== computeKeyId(cachedKeyBuf)) {
        throw new Error(
          `Secret Vault master key mismatch (expected keyId ${vault.keyId}, got ${computeKeyId(cachedKeyBuf)}).`
        );
      }
    }
    return decryptSecretValue(entry.encrypted, name, cachedKeyBuf);
  }
  return entry.value || null;
}

const env = { ...process.env };
const injectedValues = [];

for (const u of opts.unsets) {
  delete env[u];
}

const namesToLoad = opts.all ? Object.keys(store) : opts.secrets;
const missing = [];
try {
  for (const raw of namesToLoad) {
    const name = String(raw || '').trim().toUpperCase();
    const val = resolveEntryValue(name, store[name]);
    if (!val) {
      missing.push(name);
    } else {
      env[name] = val;
      injectedValues.push(val);
    }
  }

  for (const mapping of opts.mappings) {
    const [srcRaw, dstRaw] = String(mapping || '').split('=');
    const src = (srcRaw || '').trim().toUpperCase();
    const dst = (dstRaw || '').trim();
    if (!src || !dst) {
      console.error(`Invalid --map format "${mapping}". Expected SECRET_NAME=TARGET_ENV_VAR`);
      process.exit(2);
    }
    const val = resolveEntryValue(src, store[src]);
    if (!val) {
      missing.push(src);
    } else {
      env[dst] = val;
      injectedValues.push(val);
    }
  }
} catch (err) {
  console.error(`Error decrypting Secret Vault: ${err.message}`);
  process.exit(1);
}

if (missing.length > 0) {
  console.error(`Error: Missing secret(s) in Secret Vault: ${[...new Set(missing)].join(', ')}`);
  process.exit(1);
}

const child = spawn(opts.cmd, opts.cmdArgs, {
  env,
  stdio: ['inherit', 'pipe', 'pipe'],
});

child.stdout.on('data', (chunk) => {
  process.stdout.write(redact(chunk, injectedValues));
});

child.stderr.on('data', (chunk) => {
  process.stderr.write(redact(chunk, injectedValues));
});

child.on('error', (err) => {
  console.error(`Failed to spawn "${opts.cmd}": ${err.message}`);
  process.exit(1);
});

child.on('close', (code, signal) => {
  if (signal) {
    process.kill(process.pid, signal);
  } else {
    process.exit(code ?? 1);
  }
});
