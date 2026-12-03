#!/usr/bin/env node
/**
 * secret-vault-run: Execute a command with secrets from Antigravity Secret Vault.
 *
 * Modes:
 *   1. Deterministic Proxy Mode (--proxy, RECOMMENDED for API keys):
 *      Child process NEVER receives raw secrets — only opaque placeholder tokens (sv_tok_...)
 *      plus HTTPS_PROXY + local CA trust bundle. The proxy swaps real credentials onto the wire
 *      ONLY when the destination hostname matches the secret's allowed_hosts policy.
 *      Works both zero-setup (ephemeral proxy) and against an OS-isolated/remote secret-vault-daemon.
 *
 *   2. Direct Injection Mode (default for backward compatibility / non-HTTP protocols):
 *      Decrypts secrets into child process env and redacts literal matches from stdout/stderr.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { SecretVaultProxyDaemon } from './proxy-daemon.mjs';
import {
  discoverVaultFile,
  loadSecretsForExec,
  migrateVaultToEncrypted,
  normalizeSecretName,
  validateSecretName,
} from './vault-store.mjs';

const SYSTEM_CA_CANDIDATES = [
  '/etc/ssl/certs/ca-certificates.crt', // Debian / Ubuntu / Alpine
  '/etc/pki/tls/certs/ca-bundle.crt',   // RHEL / Fedora / CentOS
  '/etc/ssl/ca-bundle.pem',             // openSUSE
  '/etc/ssl/cert.pem',                  // macOS / BSD
];

function parseArgs(argv) {
  const secrets = [];
  const mappings = [];
  const unsets = [];
  const hosts = [];
  let dataDir = null;
  let daemonUrl = process.env.SECRET_VAULT_DAEMON_URL || null;
  let all = false;
  let migrate = false;
  let proxy = false;
  let blockExfil = true;
  let ttlSeconds = 900;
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
    } else if (arg === '--host' || arg === '-H') {
      hosts.push(argv[++i]);
    } else if (arg.startsWith('--host=')) {
      hosts.push(arg.slice('--host='.length));
    } else if (arg === '--data-dir') {
      dataDir = argv[++i];
    } else if (arg.startsWith('--data-dir=')) {
      dataDir = arg.slice('--data-dir='.length);
    } else if (arg === '--daemon-url') {
      daemonUrl = argv[++i];
    } else if (arg.startsWith('--daemon-url=')) {
      daemonUrl = arg.slice('--daemon-url='.length);
    } else if (arg === '--ttl') {
      ttlSeconds = Number(argv[++i]);
    } else if (arg.startsWith('--ttl=')) {
      ttlSeconds = Number(arg.slice('--ttl='.length));
    } else if (arg === '--proxy' || arg === '-p') {
      proxy = true;
    } else if (arg === '--passthrough-dummy') {
      blockExfil = false;
    } else if (arg === '--all') {
      all = true;
    } else if (arg === '--migrate') {
      migrate = true;
    } else if (arg === '--help' || arg === '-h') {
      console.error(
        'Usage:\n' +
          '  secret-vault-run [--proxy] [--ttl 900] [--host HOST] [--daemon-url URL] --secret NAME [--map SRC=DEST] [--unset VAR] [--all] -- <command> [args...]\n' +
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
    hosts,
    dataDir,
    daemonUrl,
    all,
    migrate,
    proxy,
    blockExfil,
    ttlSeconds,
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

function buildCombinedCaBundle(localCaPem) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-ca-bundle-'));
  const bundlePath = path.join(tmpDir, 'ca-bundle.pem');
  const localOnlyPath = path.join(tmpDir, 'local-ca.pem');
  fs.writeFileSync(localOnlyPath, localCaPem, { mode: 0o644 });

  let systemPem = '';
  for (const candidate of SYSTEM_CA_CANDIDATES) {
    if (fs.existsSync(candidate)) {
      try {
        systemPem = fs.readFileSync(candidate, 'utf8');
        break;
      } catch {
        // Ignore unreadable system CA file
      }
    }
  }

  const combined = systemPem ? `${systemPem.trimEnd()}\n\n${localCaPem.trimEnd()}\n` : `${localCaPem.trimEnd()}\n`;
  fs.writeFileSync(bundlePath, combined, { mode: 0o644 });
  return {
    tmpDir,
    bundlePath,
    localOnlyPath,
    cleanup: () => fs.rmSync(tmpDir, { recursive: true, force: true }),
  };
}

function discoverRunningDaemonUrl() {
  const candidates = [
    '/run/secret-vaultd/daemon.json',
    path.join(os.homedir(), '.config', 'antigravity-secret-vault', 'daemon.json'),
  ];
  for (const file of candidates) {
    if (!fs.existsSync(file)) continue;
    try {
      const info = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (info?.controlUrl) return info.controlUrl;
    } catch {
      // Ignore malformed discovery file
    }
  }
  return null;
}

async function isDaemonHealthy(controlUrl) {
  if (!controlUrl) return false;
  try {
    const res = await fetch(`${controlUrl.replace(/\/$/, '')}/health`, {
      signal: AbortSignal.timeout(1200),
    });
    return res.ok;
  } catch {
    return false;
  }
}

async function runProxyMode(opts) {
  const env = { ...process.env };
  for (const u of opts.unsets) {
    delete env[u];
  }

  const mappingPairs = [];
  for (const mapping of opts.mappings) {
    const [srcRaw, dstRaw] = String(mapping || '').split('=');
    const src = (srcRaw || '').trim().toUpperCase();
    const dst = (dstRaw || '').trim();
    if (!src || !dst) {
      console.error(`Invalid --map format "${mapping}". Expected SECRET_NAME=TARGET_ENV_VAR`);
      process.exit(2);
    }
    mappingPairs.push({ src, dst });
  }

  // Determine daemon vs ephemeral in-process proxy
  let controlUrl = opts.daemonUrl;
  if (!controlUrl && !opts.dataDir) {
    const discovered = discoverRunningDaemonUrl();
    if (discovered && (await isDaemonHealthy(discovered))) {
      controlUrl = discovered;
    }
  }

  let ephemeralDaemon = null;
  let caBundle = null;
  let issuedLeases = [];
  let proxyUrl = '';

  const cleanup = async () => {
    if (controlUrl && issuedLeases.length > 0) {
      await Promise.allSettled(
        issuedLeases.map((l) =>
          fetch(`${controlUrl.replace(/\/$/, '')}/leases/${encodeURIComponent(l.leaseId)}`, {
            method: 'DELETE',
            signal: AbortSignal.timeout(1500),
          })
        )
      );
    }
    if (ephemeralDaemon) {
      await ephemeralDaemon.stop();
      ephemeralDaemon = null;
    }
    if (caBundle) {
      caBundle.cleanup();
      caBundle = null;
    }
  };

  try {
    const requestedNames = new Set(opts.secrets.map((s) => validateSecretName(normalizeSecretName(s))));
    for (const pair of mappingPairs) {
      requestedNames.add(validateSecretName(normalizeSecretName(pair.src)));
    }

    if (controlUrl) {
      const base = controlUrl.replace(/\/$/, '');
      if (opts.all) {
        const listRes = await fetch(`${base}/secrets`);
        if (!listRes.ok) throw new Error(`Failed to list secrets from daemon at ${base}`);
        const listData = await listRes.json();
        for (const s of listData.secrets || []) {
          if (Array.isArray(s.allowedHosts) && s.allowedHosts.length > 0) {
            requestedNames.add(s.name);
          }
        }
      }
      const secretList = [...requestedNames];
      if (secretList.length === 0) {
        throw new Error('No secrets specified. Use --secret NAME or --map SRC=DEST.');
      }

      const leaseRes = await fetch(`${base}/leases`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          secrets: secretList,
          ttlSeconds: opts.ttlSeconds,
          allowedHosts: opts.hosts.length > 0 ? opts.hosts : undefined,
        }),
      });
      const leaseBody = await leaseRes.json();
      if (!leaseRes.ok || !leaseBody.ok) {
        throw new Error(leaseBody.error || `Daemon rejected lease request (${leaseRes.status})`);
      }

      issuedLeases = leaseBody.leases || [];
      proxyUrl = leaseBody.proxyUrl;

      const caRes = await fetch(`${base}/ca.crt`);
      if (!caRes.ok) throw new Error(`Failed to fetch CA certificate from ${base}/ca.crt`);
      const caPem = await caRes.text();
      caBundle = buildCombinedCaBundle(caPem);
    } else {
      const vaultPath = discoverVaultFile(opts.dataDir);
      if (!fs.existsSync(vaultPath)) {
        throw new Error(`Secret Vault not found at ${vaultPath}. Store secrets via the Secret Vault UI first.`);
      }

      const upstreamCaCertPath = process.env.SECRET_VAULT_UPSTREAM_CA_CERT;
      const upstreamCaCert =
        upstreamCaCertPath && fs.existsSync(upstreamCaCertPath)
          ? fs.readFileSync(upstreamCaCertPath, 'utf8')
          : null;

      ephemeralDaemon = new SecretVaultProxyDaemon({
        dataDir: opts.dataDir || path.dirname(vaultPath),
        proxyPort: 0,
        controlPort: null,
        blockExfil: opts.blockExfil,
        defaultTtlSeconds: opts.ttlSeconds,
        upstreamCaCert,
      });

      if (opts.all) {
        for (const s of ephemeralDaemon.store.listMetadata()) {
          if (Array.isArray(s.allowedHosts) && s.allowedHosts.length > 0) {
            requestedNames.add(s.name);
          }
        }
      }
      const secretList = [...requestedNames];
      if (secretList.length === 0) {
        throw new Error('No secrets specified. Use --secret NAME or --map SRC=DEST.');
      }

      const info = await ephemeralDaemon.start();
      proxyUrl = info.proxyUrl;
      issuedLeases = ephemeralDaemon.issueLeases({
        secrets: secretList,
        ttlSeconds: opts.ttlSeconds,
        allowedHosts: opts.hosts.length > 0 ? opts.hosts : undefined,
      });
      caBundle = buildCombinedCaBundle(ephemeralDaemon.ca.getCaCertPem());
    }

    const placeholderBySecret = new Map(issuedLeases.map((l) => [l.secretName, l.placeholder]));

    for (const raw of opts.secrets) {
      const name = validateSecretName(normalizeSecretName(raw));
      env[name] = placeholderBySecret.get(name);
    }
    for (const { src, dst } of mappingPairs) {
      env[dst] = placeholderBySecret.get(src);
    }
    if (opts.all) {
      for (const [name, ph] of placeholderBySecret.entries()) {
        env[name] = ph;
      }
    }

    // Inject deterministic MITM proxy & CA trust variables for Node, Python, curl, Go, etc.
    env.HTTP_PROXY = proxyUrl;
    env.HTTPS_PROXY = proxyUrl;
    env.http_proxy = proxyUrl;
    env.https_proxy = proxyUrl;
    env.NODE_EXTRA_CA_CERTS = caBundle.localOnlyPath;
    env.SSL_CERT_FILE = caBundle.bundlePath;
    env.REQUESTS_CA_BUNDLE = caBundle.bundlePath;
    env.CURL_CA_BUNDLE = caBundle.bundlePath;
    env.SECRET_VAULT_PROXY_MODE = '1';

    const exitCode = await new Promise((resolve, reject) => {
      const child = spawn(opts.cmd, opts.cmdArgs, {
        env,
        stdio: 'inherit',
      });
      child.on('error', reject);
      child.on('close', (code, signal) => {
        if (signal) {
          resolve({ code: null, signal });
        } else {
          resolve({ code: code ?? 1, signal: null });
        }
      });
    });

    if (ephemeralDaemon) {
      const blocked = ephemeralDaemon.getAuditLog(50).filter((e) => e.action === 'BLOCKED_EXFIL');
      if (blocked.length > 0) {
        console.error(
          `[Secret Vault] Blocked ${blocked.length} exfiltration attempt(s): ${blocked
            .map((b) => `${b.secretName} -> ${b.targetHost}`)
            .join(', ')}`
        );
      }
    }

    await cleanup();
    if (exitCode.signal) {
      process.kill(process.pid, exitCode.signal);
    } else {
      process.exit(exitCode.code);
    }
  } catch (err) {
    await cleanup();
    console.error(`Error (Secret Vault proxy mode): ${err.message}`);
    process.exit(1);
  }
}

function runDirectMode(opts) {
  const vaultPath = discoverVaultFile(opts.dataDir);
  if (!fs.existsSync(vaultPath)) {
    console.error(`Error: Secret Vault not found at ${vaultPath}. Store secrets via the Secret Vault UI first.`);
    process.exit(1);
  }

  if (opts.migrate) {
    const res = migrateVaultToEncrypted(vaultPath);
    console.log(
      JSON.stringify({
        ok: true,
        vaultPath,
        cipher: 'aes-256-gcm',
        keyId: res.keyId,
        migratedCount: res.migratedCount,
        totalCount: res.totalCount,
      })
    );
    process.exit(0);
  }

  const env = { ...process.env };
  for (const u of opts.unsets) {
    delete env[u];
  }

  const mappingPairs = [];
  for (const mapping of opts.mappings) {
    const [srcRaw, dstRaw] = String(mapping || '').split('=');
    const src = (srcRaw || '').trim().toUpperCase();
    const dst = (dstRaw || '').trim();
    if (!src || !dst) {
      console.error(`Invalid --map format "${mapping}". Expected SECRET_NAME=TARGET_ENV_VAR`);
      process.exit(2);
    }
    mappingPairs.push({ src, dst });
  }

  const rawVault = JSON.parse(fs.readFileSync(vaultPath, 'utf8'));
  const namesToLoad = new Set(
    opts.all ? Object.keys(rawVault?.secrets || {}) : opts.secrets.map((s) => normalizeSecretName(s))
  );
  for (const pair of mappingPairs) {
    namesToLoad.add(pair.src);
  }

  let loaded;
  try {
    loaded = loadSecretsForExec(vaultPath, [...namesToLoad]);
  } catch (err) {
    console.error(`Error loading Secret Vault: ${err.message}`);
    process.exit(1);
  }

  const injectedValues = [];
  for (const name of opts.all ? Object.keys(loaded) : opts.secrets.map((s) => normalizeSecretName(s))) {
    env[name] = loaded[name];
    injectedValues.push(loaded[name]);
  }
  for (const { src, dst } of mappingPairs) {
    env[dst] = loaded[src];
    injectedValues.push(loaded[src]);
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
}

const opts = parseArgs(process.argv.slice(2));
if (opts.proxy && !opts.migrate) {
  await runProxyMode(opts);
} else {
  runDirectMode(opts);
}
