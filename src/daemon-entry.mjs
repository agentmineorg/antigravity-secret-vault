#!/usr/bin/env node
/**
 * secret-vault-daemon: Persistent deterministic HTTP(S) MITM proxy & capability lease daemon.
 *
 * Designed to run either:
 *   - Locally under your user (zero setup), OR
 *   - Under a dedicated OS user (e.g. "secret-vaultd" via systemd) so agents on the same
 *     machine cannot read vault.json or .master.key from disk, OR
 *   - On a separate machine/VM over Tailscale.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { SecretVaultProxyDaemon } from './proxy-daemon.mjs';

function parseArgs(argv) {
  const opts = {
    dataDir: process.env.SECRET_VAULT_DATA_DIR || '',
    proxyHost: process.env.SECRET_VAULT_PROXY_HOST || '127.0.0.1',
    proxyPort: Number(process.env.SECRET_VAULT_PROXY_PORT || 48123),
    controlHost: process.env.SECRET_VAULT_CONTROL_HOST || '127.0.0.1',
    controlPort: Number(process.env.SECRET_VAULT_CONTROL_PORT || 48124),
    defaultTtlSeconds: Number(process.env.SECRET_VAULT_DEFAULT_TTL || 900),
    blockExfil: process.env.SECRET_VAULT_BLOCK_EXFIL !== '0',
    adminToken: process.env.SECRET_VAULT_ADMIN_TOKEN || null,
    caExportPath: process.env.SECRET_VAULT_CA_EXPORT_PATH || '',
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--data-dir') opts.dataDir = argv[++i];
    else if (arg.startsWith('--data-dir=')) opts.dataDir = arg.slice('--data-dir='.length);
    else if (arg === '--proxy-host') opts.proxyHost = argv[++i];
    else if (arg.startsWith('--proxy-host=')) opts.proxyHost = arg.slice('--proxy-host='.length);
    else if (arg === '--proxy-port') opts.proxyPort = Number(argv[++i]);
    else if (arg.startsWith('--proxy-port=')) opts.proxyPort = Number(arg.slice('--proxy-port='.length));
    else if (arg === '--control-host') opts.controlHost = argv[++i];
    else if (arg.startsWith('--control-host=')) opts.controlHost = arg.slice('--control-host='.length);
    else if (arg === '--control-port') opts.controlPort = Number(argv[++i]);
    else if (arg.startsWith('--control-port=')) opts.controlPort = Number(arg.slice('--control-port='.length));
    else if (arg === '--ttl') opts.defaultTtlSeconds = Number(argv[++i]);
    else if (arg.startsWith('--ttl=')) opts.defaultTtlSeconds = Number(arg.slice('--ttl='.length));
    else if (arg === '--passthrough-dummy') opts.blockExfil = false;
    else if (arg === '--ca-export') opts.caExportPath = argv[++i];
    else if (arg.startsWith('--ca-export=')) opts.caExportPath = arg.slice('--ca-export='.length);
    else if (arg === '--help' || arg === '-h') {
      console.error(
        'Usage: secret-vault-daemon [--data-dir DIR] [--proxy-port 48123] [--control-port 48124] [--ttl 900] [--passthrough-dummy] [--ca-export PATH]'
      );
      process.exit(0);
    }
  }
  return opts;
}

const opts = parseArgs(process.argv.slice(2));
const daemon = new SecretVaultProxyDaemon({
  dataDir: opts.dataDir,
  proxyHost: opts.proxyHost,
  proxyPort: opts.proxyPort,
  controlHost: opts.controlHost,
  controlPort: opts.controlPort,
  defaultTtlSeconds: opts.defaultTtlSeconds,
  blockExfil: opts.blockExfil,
  adminToken: opts.adminToken,
});

const info = await daemon.start();

// Optionally export public CA certificate to a world-readable path (e.g. /run/secret-vaultd/ca.crt)
if (opts.caExportPath) {
  try {
    fs.mkdirSync(path.dirname(opts.caExportPath), { recursive: true, mode: 0o755 });
    fs.writeFileSync(opts.caExportPath, daemon.ca.getCaCertPem(), { mode: 0o644 });
    fs.chmodSync(opts.caExportPath, 0o644);
  } catch (err) {
    console.error(`Warning: failed to export CA cert to ${opts.caExportPath}: ${err.message}`);
  }
}

// Write discovery file when running under regular user home so local tools auto-detect daemon
try {
  const runtimeDir = path.join(os.homedir(), '.config', 'antigravity-secret-vault');
  if (fs.existsSync(runtimeDir)) {
    const infoPath = path.join(runtimeDir, 'daemon.json');
    fs.writeFileSync(
      infoPath,
      JSON.stringify(
        {
          pid: process.pid,
          proxyUrl: info.proxyUrl,
          controlUrl: info.controlUrl,
          caCertPath: opts.caExportPath || info.caCertPath,
          startedAt: new Date().toISOString(),
        },
        null,
        2
      ) + '\n',
      { mode: 0o600 }
    );
  }
} catch {
  // Non-fatal under restricted system users like secret-vaultd
}

console.log(
  JSON.stringify({
    ok: true,
    service: 'secret-vault-daemon',
    proxyUrl: info.proxyUrl,
    controlUrl: info.controlUrl,
    caCertPath: opts.caExportPath || info.caCertPath,
  })
);

const shutdown = async () => {
  await daemon.stop();
  process.exit(0);
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
