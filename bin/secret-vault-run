#!/usr/bin/env node
/**
 * secret-vault-run: Execute a command with secrets injected from Antigravity Secret Vault
 * without ever exposing secret values to the agent or terminal output.
 *
 * Usage:
 *   secret-vault-run --secret GEMINI_API_KEY [--secret OTHER] [--map GEMINI_API_KEY=GOOGLE_API_KEY] [--unset GOOGLE_API_KEY] -- <cmd> [args...]
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';

const POINTER_FILE = path.join(os.homedir(), '.config', 'antigravity-secret-vault', 'active-vault-path');
const PLUGIN_DATA_VAULT = path.join(os.homedir(), '.gemini', 'antigravity', 'plugin_data', 'secret-vault', 'vault.json');
const DEFAULT_VAULT = path.join(os.homedir(), '.config', 'antigravity-secret-vault', 'data', 'vault.json');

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

function parseArgs(argv) {
  const secrets = [];
  const mappings = [];
  const unsets = [];
  let dataDir = null;
  let all = false;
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
    } else if (arg === '--help' || arg === '-h') {
      console.error(
        'Usage: secret-vault-run --secret NAME [--map SRC=DEST] [--unset VAR] [--all] -- <command> [args...]'
      );
      process.exit(0);
    } else {
      console.error(`Unknown flag: ${arg}. Separate command with --`);
      process.exit(2);
    }
  }

  if (cmdIndex === -1 || cmdIndex >= argv.length) {
    console.error('Error: missing command after --');
    process.exit(2);
  }

  return { secrets, mappings, unsets, dataDir, all, cmd: argv[cmdIndex], cmdArgs: argv.slice(cmdIndex + 1) };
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
const env = { ...process.env };
const injectedValues = [];

for (const u of opts.unsets) {
  delete env[u];
}

const namesToLoad = opts.all ? Object.keys(store) : opts.secrets;
const missing = [];
for (const raw of namesToLoad) {
  const name = String(raw || '').trim().toUpperCase();
  const entry = store[name];
  if (!entry || !entry.value) {
    missing.push(name);
  } else {
    env[name] = entry.value;
    injectedValues.push(entry.value);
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
  const entry = store[src];
  if (!entry || !entry.value) {
    missing.push(src);
  } else {
    env[dst] = entry.value;
    injectedValues.push(entry.value);
  }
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
