#!/usr/bin/env node
/**
 * secret-vault-admin: Human administrative CLI for managing an OS-isolated secret-vaultd daemon.
 *
 * Intended to be run by the human (e.g. `sudo secret-vault-admin ...`) so AI agents running
 * under a regular user cannot directly read /var/lib/secret-vault or enroll Passkeys.
 */
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { loadSecretsWithPolicy } from './vault-store.mjs';

const DEFAULT_ENV_FILE = '/var/lib/secret-vault/daemon.env';

function parseEnvFile(filePath) {
  if (!fs.existsSync(filePath)) return {};
  const out = {};
  for (const line of fs.readFileSync(filePath, 'utf8').split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq > 0) {
      out[trimmed.slice(0, eq).trim()] = trimmed.slice(eq + 1).trim();
    }
  }
  return out;
}

function loadConfig() {
  const envFile = process.env.SECRET_VAULT_ADMIN_ENV_FILE || DEFAULT_ENV_FILE;
  const fromFile = parseEnvFile(envFile);
  const host = process.env.SECRET_VAULT_CONTROL_HOST || fromFile.SECRET_VAULT_CONTROL_HOST || '127.0.0.1';
  const port = process.env.SECRET_VAULT_CONTROL_PORT || fromFile.SECRET_VAULT_CONTROL_PORT || '48124';
  const controlUrl = process.env.SECRET_VAULT_DAEMON_URL || `http://${host}:${port}`;
  const adminToken = process.env.SECRET_VAULT_ADMIN_TOKEN || fromFile.SECRET_VAULT_ADMIN_TOKEN || '';
  return { controlUrl: controlUrl.replace(/\/$/, ''), adminToken };
}

async function api(cfg, endpoint, { method = 'GET', body } = {}) {
  const headers = { 'content-type': 'application/json' };
  if (cfg.adminToken) headers.authorization = `Bearer ${cfg.adminToken}`;
  const res = await fetch(`${cfg.controlUrl}${endpoint}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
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
      rl.once('line', (line) => {
        rl.close();
        resolve(line);
      });
      return;
    }
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');
    let value = '';
    const onData = (ch) => {
      if (ch === '\r' || ch === '\n') {
        stdin.setRawMode(false);
        stdin.pause();
        stdin.off('data', onData);
        process.stderr.write('\n');
        resolve(value);
      } else if (ch === '\u0003') {
        stdin.setRawMode(false);
        process.stderr.write('\nAborted.\n');
        process.exit(130);
      } else if (ch === '\u007f' || ch === '\b') {
        value = value.slice(0, -1);
      } else {
        value += ch;
      }
    };
    stdin.on('data', onData);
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

const args = process.argv.slice(2);
const cmd = args[0];
if (!cmd || cmd === '--help' || cmd === '-h') {
  usage();
  process.exit(0);
}

const cfg = loadConfig();

try {
  if (cmd === 'status') {
    const [health, auth] = await Promise.all([api(cfg, '/health'), api(cfg, '/auth/status')]);
    console.log(
      JSON.stringify(
        {
          ok: health.ok,
          proxy: `${health.proxyHost}:${health.proxyPort}`,
          controlUrl: cfg.controlUrl,
          caCertPath: health.caCertPath,
          activeLeases: health.activeLeaseCount,
          totpEnabled: Boolean(health.totp?.enabled),
          passkeysEnrolled: (auth.passkeys || []).length,
        },
        null,
        2
      )
    );
  } else if (cmd === 'list') {
    const data = await api(cfg, '/secrets');
    if (!data.secrets?.length) {
      console.log('No secrets stored in daemon vault yet.');
    } else {
      for (const s of data.secrets) {
        const hosts = s.allowedHosts?.length ? s.allowedHosts.join(', ') : '(none)';
        console.log(`${s.name}  ${s.masked}  hosts=[${hosts}]${s.description ? `  # ${s.description}` : ''}`);
      }
    }
  } else if (cmd === 'set') {
    const name = args[1];
    if (!name) throw new Error('Usage: secret-vault-admin set <NAME> [--hosts h1,h2] [--desc D]');
    let hosts = '';
    let desc = '';
    for (let i = 2; i < args.length; i++) {
      if (args[i] === '--hosts') hosts = args[++i] || '';
      else if (args[i] === '--desc') desc = args[++i] || '';
    }
    const value = await promptHidden(`Enter value for ${name} (hidden): `);
    if (!value.trim()) throw new Error('Secret value cannot be empty.');
    const res = await api(cfg, '/admin/secrets', {
      method: 'POST',
      body: { name, value: value.trim(), allowedHosts: hosts, description: desc },
    });
    console.log(`Saved ${res.saved.name} (${res.saved.masked}) hosts=[${(res.saved.allowedHosts || []).join(', ')}]`);
  } else if (cmd === 'hosts') {
    const name = args[1];
    const hosts = args[2];
    if (!name || hosts === undefined) throw new Error('Usage: secret-vault-admin hosts <NAME> <h1,h2>');
    const res = await api(cfg, `/admin/secrets/${encodeURIComponent(name)}/policy`, {
      method: 'PATCH',
      body: { allowedHosts: hosts },
    });
    console.log(`Updated ${res.updated.name} hosts=[${(res.updated.allowedHosts || []).join(', ')}]`);
  } else if (cmd === 'delete') {
    const name = args[1];
    if (!name) throw new Error('Usage: secret-vault-admin delete <NAME>');
    await api(cfg, `/admin/secrets/${encodeURIComponent(name)}`, { method: 'DELETE', body: {} });
    console.log(`Deleted ${name}.`);
  } else if (cmd === 'enroll-passkey') {
    let baseUrl = cfg.controlUrl;
    for (let i = 1; i < args.length; i++) {
      if (args[i] === '--url') baseUrl = (args[++i] || baseUrl).replace(/\/$/, '');
    }
    const res = await api(cfg, '/admin/passkeys/enroll-token', { method: 'POST', body: {} });
    const link = `${baseUrl}/?enroll=${encodeURIComponent(res.enrollToken)}`;
    console.log(`One-time Passkey enrollment link (valid 5 minutes):\n\n  ${link}\n`);
    console.log('Open this link on your phone (over Tailscale HTTPS) or laptop to register your fingerprint.');
  } else if (cmd === 'passkeys') {
    const auth = await api(cfg, '/auth/status');
    console.log(JSON.stringify(auth.passkeys || [], null, 2));
  } else if (cmd === 'revoke-all') {
    const res = await api(cfg, '/leases/revoke-all', { method: 'POST', body: {} });
    console.log(`Revoked ${res.revokedCount} active lease(s).`);
  } else if (cmd === 'import-vault') {
    const srcVault = args[1];
    if (!srcVault || !fs.existsSync(srcVault)) {
      throw new Error('Usage: secret-vault-admin import-vault /path/to/old/vault.json');
    }
    const raw = JSON.parse(fs.readFileSync(srcVault, 'utf8'));
    const names = Object.keys(raw.secrets || {});
    if (names.length === 0) {
      console.log('No secrets found in source vault.');
      process.exit(0);
    }
    // Look for sibling .master.key in standard user config if needed
    const loaded = loadSecretsWithPolicy(path.resolve(srcVault), names);
    let count = 0;
    for (const item of Object.values(loaded)) {
      await api(cfg, '/admin/secrets', {
        method: 'POST',
        body: {
          name: item.name,
          value: item.value,
          description: item.description,
          allowedHosts: item.allowedHosts,
        },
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
