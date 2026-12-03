/**
 * Local Certificate Authority & on-the-fly per-host leaf certificate generator
 * for Secret Vault's deterministic HTTPS MITM proxy.
 *
 * - CA private key is stored with 0600 permissions inside a 0700 directory.
 * - CA public certificate (ca.crt) is safe to share with child processes via SSL_CERT_FILE / NODE_EXTRA_CA_CERTS.
 * - Leaf certificates are signed per target hostname/IP and cached in memory.
 */
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { ensurePrivateDir } from './vault-store.mjs';

const MAX_CERT_CACHE = 256;

function chmodSafe(filePath, mode) {
  try {
    fs.chmodSync(filePath, mode);
  } catch {
    // Ignore on filesystems without POSIX chmod.
  }
}

export class LocalCertificateAuthority {
  constructor(caDir) {
    this.caDir = caDir;
    this.caKeyPath = path.join(caDir, 'ca.key');
    this.caCertPath = path.join(caDir, 'ca.crt');
    this.caSerialPath = path.join(caDir, 'ca.srl');
    this._leafCache = new Map();
    this._ensureCa();
  }

  _ensureCa() {
    ensurePrivateDir(this.caDir);
    if (fs.existsSync(this.caKeyPath) && fs.existsSync(this.caCertPath)) {
      chmodSafe(this.caKeyPath, 0o600);
      chmodSafe(this.caCertPath, 0o644);
      return;
    }

    const tmpKey = path.join(this.caDir, `.ca.${crypto.randomBytes(6).toString('hex')}.key`);
    const tmpCert = path.join(this.caDir, `.ca.${crypto.randomBytes(6).toString('hex')}.crt`);
    try {
      execFileSync(
        'openssl',
        [
          'req',
          '-x509',
          '-newkey',
          'rsa:2048',
          '-nodes',
          '-sha256',
          '-days',
          '3650',
          '-subj',
          '/CN=Antigravity Secret Vault Local Proxy CA/O=Antigravity Secret Vault',
          '-addext',
          'basicConstraints=critical,CA:TRUE,pathlen:0',
          '-addext',
          'keyUsage=critical,keyCertSign,cRLSign',
          '-keyout',
          tmpKey,
          '-out',
          tmpCert,
        ],
        { stdio: 'pipe' }
      );
      chmodSafe(tmpKey, 0o600);
      chmodSafe(tmpCert, 0o644);
      fs.renameSync(tmpKey, this.caKeyPath);
      fs.renameSync(tmpCert, this.caCertPath);
    } finally {
      if (fs.existsSync(tmpKey)) fs.rmSync(tmpKey, { force: true });
      if (fs.existsSync(tmpCert)) fs.rmSync(tmpCert, { force: true });
    }
  }

  getCaCertPem() {
    return fs.readFileSync(this.caCertPath, 'utf8');
  }

  getLeafCertForHost(rawHost) {
    const host = String(rawHost ?? '')
      .trim()
      .toLowerCase()
      .replace(/^\[|\]$/g, '')
      .replace(/\.$/, '');
    if (!host) {
      throw new Error('Cannot issue leaf certificate for empty host.');
    }

    const cached = this._leafCache.get(host);
    if (cached && cached.expiresAt > Date.now() + 60_000) {
      return cached;
    }

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-leaf-'));
    try {
      const leafKeyPath = path.join(tmpDir, 'leaf.key');
      const leafCsrPath = path.join(tmpDir, 'leaf.csr');
      const leafCertPath = path.join(tmpDir, 'leaf.crt');
      const extPath = path.join(tmpDir, 'ext.cnf');

      const ipVersion = net.isIP(host);
      const sanLine = ipVersion > 0 ? `IP:${host}` : `DNS:${host}`;
      const cn = host.length <= 64 ? host : host.slice(0, 64);

      fs.writeFileSync(
        extPath,
        [
          'basicConstraints=CA:FALSE',
          'keyUsage=critical,digitalSignature,keyEncipherment',
          'extendedKeyUsage=serverAuth',
          `subjectAltName=${sanLine}`,
          '',
        ].join('\n'),
        { mode: 0o600 }
      );

      execFileSync(
        'openssl',
        [
          'req',
          '-new',
          '-newkey',
          'rsa:2048',
          '-nodes',
          '-keyout',
          leafKeyPath,
          '-out',
          leafCsrPath,
          '-subj',
          `/CN=${cn}`,
        ],
        { stdio: 'pipe' }
      );

      const signArgs = [
        'x509',
        '-req',
        '-in',
        leafCsrPath,
        '-CA',
        this.caCertPath,
        '-CAkey',
        this.caKeyPath,
        '-CAserial',
        this.caSerialPath,
        '-CAcreateserial',
        '-out',
        leafCertPath,
        '-days',
        '7',
        '-sha256',
        '-extfile',
        extPath,
      ];
      execFileSync('openssl', signArgs, { stdio: 'pipe' });

      const entry = {
        key: fs.readFileSync(leafKeyPath, 'utf8'),
        cert: fs.readFileSync(leafCertPath, 'utf8'),
        expiresAt: Date.now() + 6 * 24 * 60 * 60 * 1000,
      };

      if (this._leafCache.size >= MAX_CERT_CACHE) {
        const oldestKey = this._leafCache.keys().next().value;
        this._leafCache.delete(oldestKey);
      }
      this._leafCache.set(host, entry);
      return entry;
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }
}
