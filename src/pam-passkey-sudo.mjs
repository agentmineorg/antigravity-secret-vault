#!/usr/bin/env node
/**
 * pam-passkey-sudo: Linux PAM (pam_exec.so) helper that requests a fresh hardware
 * Passkey (phone/laptop fingerprint) approval from secret-vaultd before granting sudo.
 *
 * Exit codes:
 *   0 -> Approved via verified WebAuthn Passkey signature (PAM `sufficient` grants sudo)
 *   1 -> Rejected, expired, hard-blocked, or daemon unavailable (PAM falls back to password)
 */
import fs from 'node:fs';
import os from 'node:os';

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

function readParentCommandLine() {
  // pam_exec is a direct child of `sudo`, so /proc/<ppid>/cmdline holds the exact unforgeable argv
  const candidates = [process.ppid];
  for (const pid of candidates) {
    if (!pid || pid <= 1) continue;
    try {
      const raw = fs.readFileSync(`/proc/${pid}/cmdline`);
      const parts = raw
        .toString('utf8')
        .split('\0')
        .filter((x) => x.length > 0);
      if (parts.length > 0) {
        return parts.join(' ');
      }
    } catch {
      // Ignore if /proc not readable
    }
  }
  return process.env.SUDO_COMMAND || 'sudo (unknown command)';
}

async function main() {
  const envFile = process.env.SECRET_VAULT_ADMIN_ENV_FILE || DEFAULT_ENV_FILE;
  const fromFile = parseEnvFile(envFile);
  const host = process.env.SECRET_VAULT_CONTROL_HOST || fromFile.SECRET_VAULT_CONTROL_HOST || '127.0.0.1';
  const port = process.env.SECRET_VAULT_CONTROL_PORT || fromFile.SECRET_VAULT_CONTROL_PORT || '48124';
  const controlUrl = (process.env.SECRET_VAULT_DAEMON_URL || `http://${host}:${port}`).replace(/\/$/, '');
  const adminToken = process.env.SECRET_VAULT_ADMIN_TOKEN || fromFile.SECRET_VAULT_ADMIN_TOKEN || '';
  const publicUrl = (process.env.SECRET_VAULT_PUBLIC_URL || fromFile.SECRET_VAULT_PUBLIC_URL || `http://localhost:${port}`).replace(/\/$/, '');
  const timeoutSeconds = Number(process.env.SECRET_VAULT_SUDO_TIMEOUT || fromFile.SECRET_VAULT_SUDO_TIMEOUT || 90);

  if (!adminToken) {
    process.exit(1);
  }

  // 1. Verify daemon is reachable and has at least 1 Passkey registered
  let health;
  try {
    const res = await fetch(`${controlUrl}/health`, { signal: AbortSignal.timeout(1500) });
    if (!res.ok) process.exit(1);
    health = await res.json();
  } catch {
    process.exit(1);
  }

  if (!health?.ok || Number(health.passkeysCount || 0) < 1) {
    process.exit(1);
  }

  const command = readParentCommandLine();
  const user = process.env.PAM_RUSER || process.env.SUDO_USER || process.env.PAM_USER || 'unknown';
  const tty = process.env.PAM_TTY || '';
  const hostname = os.hostname();

  // 2. Submit approval request (daemon enforces hard-deny anti-tamper policy)
  const createRes = await fetch(`${controlUrl}/admin/approvals`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${adminToken}`,
    },
    body: JSON.stringify({
      user,
      targetUser: 'root',
      hostname,
      command,
      tty,
      timeoutSeconds,
    }),
    signal: AbortSignal.timeout(3000),
  });

  const createData = await createRes.json().catch(() => ({}));
  if (!createRes.ok || !createData?.approval?.id) {
    if (createRes.status === 403) {
      console.log(`[Secret Vault] Passkey sudo blocked for sensitive path. Use manual terminal password.`);
    }
    process.exit(1);
  }

  const apr = createData.approval;
  console.log(
    `[Secret Vault] Fingerprint approval requested (${timeoutSeconds}s) for: ${apr.command}\n` +
      `[Secret Vault] Approve on your phone: ${publicUrl}/?approve=${encodeURIComponent(apr.id)}`
  );

  // 3. Long-poll waiting for biometric WebAuthn Passkey signature
  const waitRes = await fetch(`${controlUrl}/admin/approvals/${encodeURIComponent(apr.id)}/wait`, {
    method: 'GET',
    headers: { authorization: `Bearer ${adminToken}` },
    signal: AbortSignal.timeout((timeoutSeconds + 15) * 1000),
  });
  const waitData = await waitRes.json().catch(() => ({}));
  const status = waitData?.approval?.status || 'expired';

  if (status === 'approved') {
    console.log('[Secret Vault] Sudo approved via Passkey fingerprint.');
    process.exit(0);
  }

  console.log(`[Secret Vault] Sudo approval ${status}.`);
  process.exit(1);
}

main().catch(() => {
  process.exit(1);
});
