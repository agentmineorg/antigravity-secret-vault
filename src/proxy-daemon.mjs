/**
 * Deterministic HTTP/HTTPS MITM Proxy + Capability Lease Manager + Control API
 * for Antigravity Secret Vault.
 *
 * Security invariants:
 * 1. Child processes NEVER receive raw secrets — only opaque placeholders ("sv_tok_<hex>").
 * 2. Real secret values are stored in a private Map isolated from serializable metadata.
 * 3. Placeholders are swapped onto the wire ONLY if:
 *    - The lease exists, is not revoked, is not expired, and has not exceeded maxUses.
 *    - The ACTUAL destination hostname (from CONNECT target or URL) matches allowedHosts.
 * 4. If a placeholder is sent to an unauthorized host (exfiltration attempt), the request
 *    is blocked with HTTP 403 (default) or forwarded without swapping, and recorded in audit log.
 * 5. Upstream responses are scrubbed so echoed secrets never leak back to the caller.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import tls from 'node:tls';
import { SECRET_VAULT_ICON_SVG, renderAdminConsoleHtml, renderWebManifest } from './admin-ui.mjs';
import { LocalCertificateAuthority } from './ca.mjs';
import { isHostAllowed, narrowAllowedHosts, normalizeTargetHost } from './host-policy.mjs';
import {
  SecretVaultStore,
  loadSecretsWithPolicy,
  normalizeSecretName,
  validateSecretName,
} from './vault-store.mjs';
import {
  base64UrlEncode,
  generateChallenge,
  verifyPasskeyAuthentication,
  verifyPasskeyRegistration,
} from './webauthn.mjs';

export const PLACEHOLDER_PREFIX = 'sv_tok_';
const PLACEHOLDER_RE = /sv_tok_[a-f0-9]{24}/g;
const MAX_AUDIT_ENTRIES = 500;
const MAX_REQUEST_BODY_BYTES = 25 * 1024 * 1024; // 25 MB safety limit

function readStreamToBuffer(stream, maxBytes = MAX_REQUEST_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    stream.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error(`Request body exceeded max size (${maxBytes} bytes).`));
        stream.destroy();
        return;
      }
      chunks.push(chunk);
    });
    stream.on('end', () => resolve(Buffer.concat(chunks)));
    stream.on('error', reject);
  });
}

function readJsonBody(req) {
  return readStreamToBuffer(req, 1024 * 1024).then((buf) => {
    const text = buf.toString('utf8').trim();
    if (!text) return {};
    return JSON.parse(text);
  });
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store',
  });
  res.end(body);
}

function scrubString(str, secretValues) {
  let out = str;
  for (const val of secretValues) {
    if (val && val.length >= 4 && out.includes(val)) {
      out = out.split(val).join('[REDACTED_SECRET]');
    }
  }
  return out;
}

function scrubBuffer(buf, secretValues) {
  if (!buf || buf.length === 0 || secretValues.length === 0) return buf;
  let found = false;
  for (const val of secretValues) {
    if (val && val.length >= 4 && buf.includes(Buffer.from(val, 'utf8'))) {
      found = true;
      break;
    }
  }
  if (!found) return buf;
  return Buffer.from(scrubString(buf.toString('utf8'), secretValues), 'utf8');
}

function sanitizeForwardHeaders(rawHeaders, hostHeader, bodyLength) {
  const hopByHop = new Set([
    'connection',
    'keep-alive',
    'proxy-authenticate',
    'proxy-authorization',
    'proxy-connection',
    'te',
    'trailers',
    'transfer-encoding',
    'upgrade',
  ]);
  const out = {};
  for (const [k, v] of Object.entries(rawHeaders || {})) {
    const lower = k.toLowerCase();
    if (hopByHop.has(lower)) continue;
    if (lower === 'content-length') continue;
    out[lower] = v;
  }
  if (hostHeader) {
    out.host = hostHeader;
  }
  if (bodyLength !== undefined && bodyLength !== null) {
    out['content-length'] = String(bodyLength);
  }
  return out;
}

export class SecretVaultProxyDaemon {
  constructor(options = {}) {
    this.dataDir = options.dataDir || '';
    this.store = options.store || new SecretVaultStore(this.dataDir);
    this.vaultPath = this.store.vaultPath;
    this.caDir = options.caDir || path.join(path.dirname(this.vaultPath), 'ca');
    this.ca = new LocalCertificateAuthority(this.caDir);

    this.proxyHost = options.proxyHost || '127.0.0.1';
    this.proxyPort = options.proxyPort ?? 0;
    this.controlHost = options.controlHost || '127.0.0.1';
    this.controlPort = options.controlPort ?? null; // null = no control HTTP server (ephemeral mode)
    this.controlSocketPath = options.controlSocketPath || null;
    this.adminToken = options.adminToken || null;
    this.blockExfil = options.blockExfil !== false;
    this.defaultTtlSeconds = Number(options.defaultTtlSeconds || 900);
    this.upstreamCaCert = options.upstreamCaCert || null;
    this.upstreamRejectUnauthorized = options.upstreamRejectUnauthorized !== false;

    // Lease state (raw secret values are isolated in _secretByLeaseId)
    this._leasesById = new Map();
    this._leaseIdByPlaceholder = new Map();
    this._secretByLeaseId = new Map();
    this._auditLog = [];

    // Passkey / WebAuthn session & single-use challenge state
    this._passkeyChallenges = new Map(); // challenge -> { kind, origin, rpId, expiresAt }
    this._enrollTokens = new Map(); // token -> { expiresAt }
    this._adminSessions = new Map(); // sessionToken -> { expiresAt, method, credentialId }

    this._proxyServer = null;
    this._mitmHttpServer = null;
    this._controlServer = null;
  }

  _recordAudit(event) {
    const entry = {
      id: crypto.randomBytes(6).toString('hex'),
      timestamp: new Date().toISOString(),
      ...event,
    };
    this._auditLog.push(entry);
    if (this._auditLog.length > MAX_AUDIT_ENTRIES) {
      this._auditLog.shift();
    }
    return entry;
  }

  getAuditLog(limit = 100) {
    return this._auditLog.slice(-Math.max(1, Math.min(limit, MAX_AUDIT_ENTRIES))).reverse();
  }

  listLeases() {
    const now = Date.now();
    const out = [];
    for (const lease of this._leasesById.values()) {
      const expired = lease.expiresAt <= now;
      out.push({
        leaseId: lease.leaseId,
        secretName: lease.secretName,
        masked: lease.masked,
        allowedHosts: lease.allowedHosts,
        createdAt: lease.createdAt,
        expiresAt: new Date(lease.expiresAt).toISOString(),
        active: !lease.revoked && !expired && (lease.maxUses == null || lease.uses < lease.maxUses),
        revoked: lease.revoked,
        expired,
        uses: lease.uses,
        maxUses: lease.maxUses,
      });
    }
    return out.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  /**
   * Issues revocable capability leases for one or more secrets.
   * Returns opaque placeholder tokens; raw secret values stay inside the daemon.
   */
  issueLeases({ secrets, ttlSeconds, allowedHosts, maxUses = null }) {
    if (!Array.isArray(secrets) || secrets.length === 0) {
      throw new Error('At least one secret name is required to issue a lease.');
    }
    const ttl = Math.max(5, Math.min(Number(ttlSeconds || this.defaultTtlSeconds), 24 * 60 * 60));
    const loaded = loadSecretsWithPolicy(this.vaultPath, secrets);
    const issued = [];

    for (const rawName of secrets) {
      const name = validateSecretName(normalizeSecretName(rawName));
      const item = loaded[name];
      const effectiveHosts = narrowAllowedHosts(item.allowedHosts, allowedHosts);
      if (effectiveHosts.length === 0) {
        throw new Error(
          `Secret ${name} has no allowed_hosts configured. Set allowed hosts in Secret Vault UI before issuing a proxy lease.`
        );
      }

      const leaseId = `lease_${crypto.randomBytes(6).toString('hex')}`;
      const placeholder = `${PLACEHOLDER_PREFIX}${crypto.randomBytes(12).toString('hex')}`;
      const now = Date.now();
      const expiresAt = now + ttl * 1000;

      const lease = {
        leaseId,
        placeholder,
        secretName: name,
        masked: item.masked,
        allowedHosts: effectiveHosts,
        createdAt: new Date(now).toISOString(),
        expiresAt,
        revoked: false,
        uses: 0,
        maxUses: maxUses != null ? Number(maxUses) : null,
      };

      this._leasesById.set(leaseId, lease);
      this._leaseIdByPlaceholder.set(placeholder, leaseId);
      this._secretByLeaseId.set(leaseId, item.value);

      this._recordAudit({
        action: 'LEASE_ISSUED',
        leaseId,
        secretName: name,
        allowedHosts: effectiveHosts,
        ttlSeconds: ttl,
      });

      issued.push({
        leaseId,
        secretName: name,
        masked: item.masked,
        placeholder,
        allowedHosts: effectiveHosts,
        expiresAt: new Date(expiresAt).toISOString(),
      });
    }

    return issued;
  }

  revokeLease(leaseId) {
    const lease = this._leasesById.get(leaseId);
    if (!lease) return { ok: true, revoked: false, leaseId };
    lease.revoked = true;
    this._secretByLeaseId.delete(leaseId);
    this._recordAudit({
      action: 'LEASE_REVOKED',
      leaseId,
      secretName: lease.secretName,
    });
    return { ok: true, revoked: true, leaseId, secretName: lease.secretName };
  }

  revokeAllLeases() {
    let count = 0;
    for (const lease of this._leasesById.values()) {
      if (!lease.revoked) {
        lease.revoked = true;
        this._secretByLeaseId.delete(lease.leaseId);
        count += 1;
      }
    }
    this._recordAudit({ action: 'LEASES_REVOKED_ALL', count });
    return { ok: true, revokedCount: count };
  }

  _collectPlaceholders(urlPath, headers, bodyBuf) {
    const found = new Set();
    const scanText = (text) => {
      if (!text || !text.includes(PLACEHOLDER_PREFIX)) return;
      const matches = text.match(PLACEHOLDER_RE);
      if (matches) {
        for (const m of matches) found.add(m);
      }
    };

    scanText(urlPath);
    for (const val of Object.values(headers || {})) {
      if (Array.isArray(val)) {
        for (const v of val) scanText(String(v));
      } else if (val !== undefined) {
        scanText(String(val));
      }
    }
    if (bodyBuf && bodyBuf.length > 0 && bodyBuf.includes(Buffer.from(PLACEHOLDER_PREFIX, 'ascii'))) {
      scanText(bodyBuf.toString('utf8'));
    }
    return [...found];
  }

  _evaluateAndSwap({ targetHost, method, urlPath, headers, bodyBuf }) {
    const placeholders = this._collectPlaceholders(urlPath, headers, bodyBuf);
    if (placeholders.length === 0) {
      return {
        blocked: false,
        urlPath,
        headers,
        bodyBuf,
        swappedSecrets: [],
      };
    }

    const now = Date.now();
    const swaps = new Map(); // placeholder -> realValue
    const swappedSecrets = [];
    const normalizedHost = normalizeTargetHost(targetHost);

    for (const ph of placeholders) {
      const leaseId = this._leaseIdByPlaceholder.get(ph);
      const lease = leaseId ? this._leasesById.get(leaseId) : null;

      if (!lease) {
        this._recordAudit({
          action: 'UNKNOWN_PLACEHOLDER',
          targetHost: normalizedHost,
          method,
          path: urlPath.split('?')[0],
        });
        return {
          blocked: true,
          statusCode: 403,
          reason: 'Unknown or invalidated Secret Vault placeholder token.',
          targetHost: normalizedHost,
        };
      }

      if (lease.revoked) {
        this._recordAudit({
          action: 'REVOKED_LEASE',
          leaseId: lease.leaseId,
          secretName: lease.secretName,
          targetHost: normalizedHost,
          method,
          path: urlPath.split('?')[0],
        });
        return {
          blocked: true,
          statusCode: 403,
          reason: `Lease for ${lease.secretName} has been revoked.`,
          secretName: lease.secretName,
          targetHost: normalizedHost,
        };
      }

      if (lease.expiresAt <= now) {
        this._secretByLeaseId.delete(lease.leaseId);
        this._recordAudit({
          action: 'EXPIRED_LEASE',
          leaseId: lease.leaseId,
          secretName: lease.secretName,
          targetHost: normalizedHost,
          method,
          path: urlPath.split('?')[0],
        });
        return {
          blocked: true,
          statusCode: 403,
          reason: `Lease for ${lease.secretName} has expired.`,
          secretName: lease.secretName,
          targetHost: normalizedHost,
        };
      }

      if (lease.maxUses != null && lease.uses >= lease.maxUses) {
        this._secretByLeaseId.delete(lease.leaseId);
        this._recordAudit({
          action: 'MAX_USES_EXCEEDED',
          leaseId: lease.leaseId,
          secretName: lease.secretName,
          targetHost: normalizedHost,
          method,
          path: urlPath.split('?')[0],
        });
        return {
          blocked: true,
          statusCode: 403,
          reason: `Lease for ${lease.secretName} exceeded its max use count.`,
          secretName: lease.secretName,
          targetHost: normalizedHost,
        };
      }

      // DETERMINISTIC HOST PINNING CHECK
      if (!isHostAllowed(normalizedHost, lease.allowedHosts)) {
        this._recordAudit({
          action: 'BLOCKED_EXFIL',
          leaseId: lease.leaseId,
          secretName: lease.secretName,
          targetHost: normalizedHost,
          allowedHosts: lease.allowedHosts,
          method,
          path: urlPath.split('?')[0],
        });

        if (this.blockExfil) {
          return {
            blocked: true,
            statusCode: 403,
            reason: `Secret Vault blocked exfiltration of ${lease.secretName} to unauthorized host "${normalizedHost}". Allowed hosts: [${lease.allowedHosts.join(', ')}].`,
            secretName: lease.secretName,
            targetHost: normalizedHost,
            allowedHosts: lease.allowedHosts,
          };
        }
        // Passthrough-dummy mode: do NOT swap, leave dummy placeholder
        continue;
      }

      const realValue = this._secretByLeaseId.get(lease.leaseId);
      if (!realValue) {
        return {
          blocked: true,
          statusCode: 403,
          reason: `Lease credential for ${lease.secretName} is no longer available.`,
          secretName: lease.secretName,
          targetHost: normalizedHost,
        };
      }

      lease.uses += 1;
      swaps.set(ph, realValue);
      swappedSecrets.push(realValue);
      this._recordAudit({
        action: 'ALLOWED_SWAP',
        leaseId: lease.leaseId,
        secretName: lease.secretName,
        targetHost: normalizedHost,
        method,
        path: urlPath.split('?')[0],
      });
    }

    if (swaps.size === 0) {
      return { blocked: false, urlPath, headers, bodyBuf, swappedSecrets: [] };
    }

    const replaceAll = (text) => {
      let out = text;
      for (const [ph, real] of swaps.entries()) {
        if (out.includes(ph)) {
          out = out.split(ph).join(real);
        }
      }
      return out;
    };

    const nextUrlPath = replaceAll(urlPath);
    const nextHeaders = {};
    for (const [k, v] of Object.entries(headers || {})) {
      if (Array.isArray(v)) {
        nextHeaders[k] = v.map((item) => replaceAll(String(item)));
      } else if (v !== undefined) {
        nextHeaders[k] = replaceAll(String(v));
      }
    }

    let nextBody = bodyBuf;
    if (bodyBuf && bodyBuf.length > 0 && bodyBuf.includes(Buffer.from(PLACEHOLDER_PREFIX, 'ascii'))) {
      nextBody = Buffer.from(replaceAll(bodyBuf.toString('utf8')), 'utf8');
    }

    return {
      blocked: false,
      urlPath: nextUrlPath,
      headers: nextHeaders,
      bodyBuf: nextBody,
      swappedSecrets,
    };
  }

  async _forwardRequest({ protocol, targetHost, targetPort, req, res }) {
    let bodyBuf;
    try {
      bodyBuf = await readStreamToBuffer(req);
    } catch (err) {
      sendJson(res, 413, { error: err.message });
      return;
    }

    let urlPath = req.url || '/';
    if (protocol === 'http:' && (urlPath.startsWith('http://') || urlPath.startsWith('https://'))) {
      try {
        const parsed = new URL(urlPath);
        urlPath = `${parsed.pathname}${parsed.search}`;
      } catch {
        sendJson(res, 400, { error: 'Invalid proxy request URL.' });
        return;
      }
    }

    const evaluation = this._evaluateAndSwap({
      targetHost,
      method: req.method || 'GET',
      urlPath,
      headers: req.headers,
      bodyBuf,
    });

    if (evaluation.blocked) {
      sendJson(res, evaluation.statusCode || 403, {
        error: evaluation.reason,
        secretName: evaluation.secretName || null,
        targetHost: evaluation.targetHost || targetHost,
        allowedHosts: evaluation.allowedHosts || null,
      });
      return;
    }

    const defaultPort = protocol === 'https:' ? 443 : 80;
    const hostHeader = targetPort && targetPort !== defaultPort ? `${targetHost}:${targetPort}` : targetHost;
    const forwardHeaders = sanitizeForwardHeaders(
      evaluation.headers,
      hostHeader,
      evaluation.bodyBuf.length > 0 || ['POST', 'PUT', 'PATCH'].includes((req.method || '').toUpperCase())
        ? evaluation.bodyBuf.length
        : undefined
    );

    const transport = protocol === 'https:' ? https : http;
    const reqOpts = {
      hostname: targetHost,
      port: targetPort || defaultPort,
      method: req.method || 'GET',
      path: evaluation.urlPath,
      headers: forwardHeaders,
    };

    if (protocol === 'https:') {
      reqOpts.rejectUnauthorized = this.upstreamRejectUnauthorized;
      if (this.upstreamCaCert) {
        reqOpts.ca = this.upstreamCaCert;
      }
    }

    const upstreamReq = transport.request(reqOpts, (upstreamRes) => {
      const respHeaders = {};
      for (const [k, v] of Object.entries(upstreamRes.headers || {})) {
        if (k.toLowerCase() === 'transfer-encoding' || k.toLowerCase() === 'content-length') continue;
        if (Array.isArray(v)) {
          respHeaders[k] = v.map((item) => scrubString(String(item), evaluation.swappedSecrets));
        } else if (v !== undefined) {
          respHeaders[k] = scrubString(String(v), evaluation.swappedSecrets);
        }
      }

      if (evaluation.swappedSecrets.length === 0) {
        if (upstreamRes.headers['content-length']) {
          respHeaders['content-length'] = upstreamRes.headers['content-length'];
        }
        res.writeHead(upstreamRes.statusCode || 502, respHeaders);
        upstreamRes.pipe(res);
        return;
      }

      // Buffer/scrub upstream response when secrets were swapped to prevent reflected leaks.
      const respChunks = [];
      upstreamRes.on('data', (chunk) => respChunks.push(chunk));
      upstreamRes.on('end', () => {
        const rawResp = Buffer.concat(respChunks);
        const scrubbed = scrubBuffer(rawResp, evaluation.swappedSecrets);
        respHeaders['content-length'] = String(scrubbed.length);
        res.writeHead(upstreamRes.statusCode || 502, respHeaders);
        res.end(scrubbed);
      });
      upstreamRes.on('error', (err) => {
        if (!res.headersSent) {
          sendJson(res, 502, { error: `Upstream response error: ${err.message}` });
        } else {
          res.destroy(err);
        }
      });
    });

    upstreamReq.on('error', (err) => {
      if (!res.headersSent) {
        sendJson(res, 502, { error: `Upstream connection failed: ${err.message}` });
      }
    });

    if (evaluation.bodyBuf.length > 0) {
      upstreamReq.write(evaluation.bodyBuf);
    }
    upstreamReq.end();
  }

  _handleConnect(req, clientSocket, head) {
    const rawAuthority = String(req.url || '');
    let targetHost = '';
    let targetPort = 443;

    if (rawAuthority.startsWith('[')) {
      const endBracket = rawAuthority.indexOf(']');
      targetHost = rawAuthority.slice(1, endBracket);
      const portPart = rawAuthority.slice(endBracket + 2);
      if (portPart) targetPort = Number(portPart) || 443;
    } else {
      const lastColon = rawAuthority.lastIndexOf(':');
      if (lastColon > -1) {
        targetHost = rawAuthority.slice(0, lastColon);
        targetPort = Number(rawAuthority.slice(lastColon + 1)) || 443;
      } else {
        targetHost = rawAuthority;
      }
    }

    targetHost = normalizeTargetHost(targetHost);
    if (!targetHost) {
      clientSocket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
      clientSocket.destroy();
      return;
    }

    let leaf;
    try {
      leaf = this.ca.getLeafCertForHost(targetHost);
    } catch (err) {
      clientSocket.write(`HTTP/1.1 502 Bad Gateway\r\n\r\nCA signing error: ${err.message}`);
      clientSocket.destroy();
      return;
    }

    clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    if (head && head.length > 0) {
      clientSocket.unshift(head);
    }

    const secureContext = tls.createSecureContext({
      key: leaf.key,
      cert: leaf.cert,
    });
    const tlsSocket = new tls.TLSSocket(clientSocket, {
      isServer: true,
      secureContext,
      ALPNProtocols: ['http/1.1'],
    });
    tlsSocket._svTargetHost = targetHost;
    tlsSocket._svTargetPort = targetPort;

    tlsSocket.on('error', () => {
      tlsSocket.destroy();
    });

    tlsSocket.once('secure', () => {
      this._mitmHttpServer.emit('connection', tlsSocket);
    });
  }

  _parseCookie(req, cookieName) {
    const raw = String(req.headers.cookie || '');
    for (const part of raw.split(';')) {
      const eq = part.indexOf('=');
      if (eq === -1) continue;
      if (part.slice(0, eq).trim() === cookieName) {
        return decodeURIComponent(part.slice(eq + 1).trim());
      }
    }
    return '';
  }

  _resolveRequestOrigin(req) {
    const originHeader = String(req.headers.origin || '').trim();
    const hostHeader = String(req.headers['x-forwarded-host'] || req.headers.host || '127.0.0.1').trim();
    const protoHeader = String(req.headers['x-forwarded-proto'] || 'http').trim().split(',')[0].trim();

    const origin = originHeader || `${protoHeader}://${hostHeader}`;
    let parsed;
    try {
      parsed = new URL(origin);
    } catch {
      throw new Error(`Invalid request Origin "${origin}".`);
    }
    const hostOnly = hostHeader.split(',')[0].trim().replace(/^\[|\]$/g, '').split(':')[0].toLowerCase();
    const originHost = parsed.hostname.toLowerCase();
    if (originHeader && hostOnly && originHost !== hostOnly) {
      throw new Error(`Origin hostname "${originHost}" does not match Host header "${hostOnly}".`);
    }
    if (parsed.protocol !== 'https:' && originHost !== 'localhost' && originHost !== '127.0.0.1') {
      throw new Error('Passkeys require HTTPS (e.g. Tailscale Serve) or localhost.');
    }
    return { origin: parsed.origin, rpId: originHost };
  }

  _consumeEnrollToken(token, { consume = false } = {}) {
    if (!token) return false;
    const entry = this._enrollTokens.get(token);
    if (!entry || entry.expiresAt <= Date.now()) {
      this._enrollTokens.delete(token);
      return false;
    }
    if (consume) {
      this._enrollTokens.delete(token);
    }
    return true;
  }

  _createAdminSession({ method, credentialId = null, ttlMs = 15 * 60 * 1000 }) {
    const token = crypto.randomBytes(32).toString('hex');
    const expiresAt = Date.now() + ttlMs;
    this._adminSessions.set(token, { expiresAt, method, credentialId });
    return { token, expiresAt };
  }

  _checkAdminAuth(req) {
    // 1. Check active Passkey session cookie or bearer token
    const cookieToken = this._parseCookie(req, 'sv_admin_session');
    const authHeader = String(req.headers.authorization || '');
    const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';

    for (const candidate of [cookieToken, bearer]) {
      if (!candidate) continue;
      const sess = this._adminSessions.get(candidate);
      if (sess) {
        if (sess.expiresAt > Date.now()) return true;
        this._adminSessions.delete(candidate);
      }
    }

    // 2. Check static adminToken (for sudo secret-vault-admin CLI)
    if (!this.adminToken) {
      // If no static adminToken is configured, require a Passkey session once passkeys exist
      return this.store.listPasskeys().length === 0;
    }
    if (!bearer) return false;
    const a = Buffer.from(bearer, 'utf8');
    const b = Buffer.from(this.adminToken, 'utf8');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }

  async _handleControlRequest(req, res) {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    const method = (req.method || 'GET').toUpperCase();
    const pathname = url.pathname;

    try {
      if (method === 'GET' && (pathname === '/' || pathname === '/admin')) {
        const html = renderAdminConsoleHtml();
        res.writeHead(200, {
          'content-type': 'text/html; charset=utf-8',
          'content-length': Buffer.byteLength(html),
          'cache-control': 'no-store',
        });
        res.end(html);
        return;
      }

      if (method === 'GET' && pathname === '/manifest.webmanifest') {
        const manifest = renderWebManifest();
        res.writeHead(200, {
          'content-type': 'application/manifest+json; charset=utf-8',
          'content-length': Buffer.byteLength(manifest),
          'cache-control': 'no-cache',
        });
        res.end(manifest);
        return;
      }

      if (method === 'GET' && pathname === '/icon.svg') {
        res.writeHead(200, {
          'content-type': 'image/svg+xml; charset=utf-8',
          'content-length': Buffer.byteLength(SECRET_VAULT_ICON_SVG),
          'cache-control': 'public, max-age=86400',
        });
        res.end(SECRET_VAULT_ICON_SVG);
        return;
      }

      if (method === 'GET' && pathname === '/health') {
        const proxyAddr = this._proxyServer?.address();
        sendJson(res, 200, {
          ok: true,
          proxyHost: this.proxyHost,
          proxyPort: typeof proxyAddr === 'object' && proxyAddr ? proxyAddr.port : null,
          caCertPath: this.ca.caCertPath,
          totp: this.store.getTotpStatus(),
          passkeysCount: this.store.listPasskeys().length,
          activeLeaseCount: this.listLeases().filter((l) => l.active).length,
        });
        return;
      }

      if (method === 'GET' && pathname === '/auth/status') {
        sendJson(res, 200, {
          ok: true,
          authenticated: this._checkAdminAuth(req),
          passkeys: this.store.listPasskeys(),
          totp: this.store.getTotpStatus(),
        });
        return;
      }

      if (method === 'POST' && pathname === '/auth/logout') {
        const cookieToken = this._parseCookie(req, 'sv_admin_session');
        if (cookieToken) this._adminSessions.delete(cookieToken);
        res.writeHead(200, {
          'content-type': 'application/json; charset=utf-8',
          'set-cookie': 'sv_admin_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0',
          'cache-control': 'no-store',
        });
        res.end(JSON.stringify({ ok: true }));
        return;
      }

      if (method === 'POST' && pathname === '/auth/passkey/register/options') {
        const body = await readJsonBody(req);
        const authorized = this._checkAdminAuth(req) || this._consumeEnrollToken(body.enrollToken, { consume: false });
        if (!authorized) {
          sendJson(res, 401, { error: 'Unauthorized: valid admin session or single-use enroll token required.' });
          return;
        }
        const { origin, rpId } = this._resolveRequestOrigin(req);
        const challenge = generateChallenge();
        this._passkeyChallenges.set(challenge, {
          kind: 'register',
          origin,
          rpId,
          expiresAt: Date.now() + 120_000,
        });
        sendJson(res, 200, {
          challenge,
          rp: { name: 'Antigravity Secret Vault', id: rpId },
          user: {
            id: base64UrlEncode(Buffer.from('secret-vault-admin', 'utf8')),
            name: 'vault-admin',
            displayName: 'Secret Vault Admin',
          },
        });
        return;
      }

      if (method === 'POST' && pathname === '/auth/passkey/register/verify') {
        const body = await readJsonBody(req);
        const hasEnroll = this._consumeEnrollToken(body.enrollToken, { consume: false });
        const authorized = this._checkAdminAuth(req) || hasEnroll;
        if (!authorized) {
          sendJson(res, 401, { error: 'Unauthorized: valid admin session or single-use enroll token required.' });
          return;
        }
        const clientData = JSON.parse(
          Buffer.from(
            String(body.clientDataJSON || '').replace(/-/g, '+').replace(/_/g, '/'),
            'base64'
          ).toString('utf8')
        );
        const challengeEntry = this._passkeyChallenges.get(clientData.challenge);
        this._passkeyChallenges.delete(clientData.challenge);
        if (!challengeEntry || challengeEntry.kind !== 'register' || challengeEntry.expiresAt <= Date.now()) {
          sendJson(res, 400, { error: 'Passkey registration challenge expired or invalid.' });
          return;
        }

        const verified = verifyPasskeyRegistration({
          credentialId: body.credentialId,
          clientDataJSON: body.clientDataJSON,
          authenticatorData: body.authenticatorData,
          publicKeySpki: body.publicKeySpki,
          publicKeyAlgorithm: body.publicKeyAlgorithm ?? -7,
          expectedChallenge: clientData.challenge,
          expectedOrigin: challengeEntry.origin,
          expectedRpId: challengeEntry.rpId,
        });

        if (hasEnroll) {
          this._consumeEnrollToken(body.enrollToken, { consume: true });
        }

        const saved = this.store.addPasskey({
          ...verified,
          label: body.label || 'Phone Passkey',
        });
        const session = this._createAdminSession({ method: 'passkey', credentialId: verified.credentialId });
        const secureAttr = challengeEntry.origin.startsWith('https:') ? '; Secure' : '';
        const payload = JSON.stringify({ ok: true, passkey: saved, expiresAt: new Date(session.expiresAt).toISOString() });
        res.writeHead(200, {
          'content-type': 'application/json; charset=utf-8',
          'content-length': Buffer.byteLength(payload),
          'set-cookie': `sv_admin_session=${session.token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=900${secureAttr}`,
          'cache-control': 'no-store',
        });
        res.end(payload);
        return;
      }

      if (method === 'POST' && pathname === '/auth/passkey/login/options') {
        const { origin, rpId } = this._resolveRequestOrigin(req);
        const passkeys = this.store.listPasskeys().filter((p) => !p.rpId || p.rpId === rpId);
        if (passkeys.length === 0) {
          sendJson(res, 400, { error: `No Passkeys registered for host "${rpId}".` });
          return;
        }
        const challenge = generateChallenge();
        this._passkeyChallenges.set(challenge, {
          kind: 'login',
          origin,
          rpId,
          expiresAt: Date.now() + 120_000,
        });
        sendJson(res, 200, {
          challenge,
          rpId,
          allowCredentials: passkeys.map((p) => ({ id: p.credentialId, type: 'public-key' })),
        });
        return;
      }

      if (method === 'POST' && pathname === '/auth/passkey/login/verify') {
        const body = await readJsonBody(req);
        const clientData = JSON.parse(
          Buffer.from(
            String(body.clientDataJSON || '').replace(/-/g, '+').replace(/_/g, '/'),
            'base64'
          ).toString('utf8')
        );
        const challengeEntry = this._passkeyChallenges.get(clientData.challenge);
        this._passkeyChallenges.delete(clientData.challenge);
        if (!challengeEntry || challengeEntry.kind !== 'login' || challengeEntry.expiresAt <= Date.now()) {
          sendJson(res, 400, { error: 'Passkey login challenge expired or invalid.' });
          return;
        }
        const stored = this.store.getPasskeyRecord(body.credentialId);
        if (!stored) {
          sendJson(res, 401, { error: 'Unrecognized Passkey credential.' });
          return;
        }
        const check = verifyPasskeyAuthentication({
          credentialId: body.credentialId,
          clientDataJSON: body.clientDataJSON,
          authenticatorData: body.authenticatorData,
          signature: body.signature,
          storedPasskey: stored,
          expectedChallenge: clientData.challenge,
          expectedOrigin: challengeEntry.origin,
          expectedRpId: challengeEntry.rpId,
        });
        this.store.updatePasskeyUsage(check.credentialId, check.nextSignCount);
        const session = this._createAdminSession({ method: 'passkey', credentialId: check.credentialId });
        const secureAttr = challengeEntry.origin.startsWith('https:') ? '; Secure' : '';
        const payload = JSON.stringify({
          ok: true,
          authenticated: true,
          credentialId: check.credentialId,
          expiresAt: new Date(session.expiresAt).toISOString(),
        });
        res.writeHead(200, {
          'content-type': 'application/json; charset=utf-8',
          'content-length': Buffer.byteLength(payload),
          'set-cookie': `sv_admin_session=${session.token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=900${secureAttr}`,
          'cache-control': 'no-store',
        });
        res.end(payload);
        return;
      }

      if (method === 'GET' && pathname === '/ca.crt') {
        const pem = this.ca.getCaCertPem();
        res.writeHead(200, {
          'content-type': 'application/x-pem-file',
          'content-length': Buffer.byteLength(pem),
          'cache-control': 'no-store',
        });
        res.end(pem);
        return;
      }

      if (method === 'GET' && pathname === '/secrets') {
        sendJson(res, 200, {
          secrets: this.store.listMetadata(),
          totp: this.store.getTotpStatus(),
        });
        return;
      }

      if (method === 'GET' && pathname === '/leases') {
        sendJson(res, 200, { leases: this.listLeases() });
        return;
      }

      if (method === 'GET' && pathname === '/audit') {
        const limit = Number(url.searchParams.get('limit') || 100);
        sendJson(res, 200, { audit: this.getAuditLog(limit) });
        return;
      }

      if (method === 'POST' && pathname === '/leases') {
        const body = await readJsonBody(req);
        const leases = this.issueLeases({
          secrets: body.secrets,
          ttlSeconds: body.ttlSeconds,
          allowedHosts: body.allowedHosts,
          maxUses: body.maxUses,
        });
        const proxyAddr = this._proxyServer?.address();
        const proxyPort = typeof proxyAddr === 'object' && proxyAddr ? proxyAddr.port : this.proxyPort;
        sendJson(res, 200, {
          ok: true,
          leases,
          proxyUrl: `http://${this.proxyHost}:${proxyPort}`,
          caCertPath: this.ca.caCertPath,
        });
        return;
      }

      if (method === 'POST' && pathname === '/leases/revoke-all') {
        sendJson(res, 200, this.revokeAllLeases());
        return;
      }

      if (method === 'DELETE' && pathname.startsWith('/leases/')) {
        const leaseId = decodeURIComponent(pathname.slice('/leases/'.length));
        sendJson(res, 200, this.revokeLease(leaseId));
        return;
      }

      // Admin policy endpoints (human-facing; require admin token if configured + TOTP if enabled)
      if (pathname.startsWith('/admin/')) {
        if (!this._checkAdminAuth(req)) {
          sendJson(res, 401, { error: 'Unauthorized: valid admin bearer token required.' });
          return;
        }
        const body = method === 'GET' ? {} : await readJsonBody(req);

        if (method === 'POST' && pathname === '/admin/secrets') {
          const saved = this.store.save(body.name, body.value, body.description || '', {
            allowedHosts: body.allowedHosts,
            totpCode: body.totpCode,
          });
          sendJson(res, 200, { ok: true, saved, secrets: this.store.listMetadata() });
          return;
        }

        if (method === 'PATCH' && pathname.startsWith('/admin/secrets/') && pathname.endsWith('/policy')) {
          const name = decodeURIComponent(
            pathname.slice('/admin/secrets/'.length, pathname.length - '/policy'.length)
          );
          const updated = this.store.updatePolicy(name, {
            allowedHosts: body.allowedHosts,
            description: body.description,
            totpCode: body.totpCode,
          });
          sendJson(res, 200, { ok: true, updated, secrets: this.store.listMetadata() });
          return;
        }

        if (method === 'DELETE' && pathname.startsWith('/admin/secrets/')) {
          const name = decodeURIComponent(pathname.slice('/admin/secrets/'.length));
          const removed = this.store.remove(name, { totpCode: body.totpCode });
          sendJson(res, 200, { ok: true, removed, secrets: this.store.listMetadata() });
          return;
        }

        if (method === 'POST' && pathname === '/admin/totp/setup') {
          const setup = this.store.createTotpSetup(body.account || 'VaultAdmin');
          sendJson(res, 200, { ok: true, ...setup });
          return;
        }

        if (method === 'POST' && pathname === '/admin/totp/enable') {
          const enabled = this.store.enableTotp(body.secretBase32, body.code);
          sendJson(res, 200, enabled);
          return;
        }

        if (method === 'POST' && pathname === '/admin/totp/disable') {
          const disabled = this.store.disableTotp(body.code);
          sendJson(res, 200, disabled);
          return;
        }

        if (method === 'POST' && pathname === '/admin/passkeys/enroll-token') {
          const enrollToken = `enroll_${crypto.randomBytes(18).toString('hex')}`;
          const expiresAt = Date.now() + 5 * 60 * 1000;
          this._enrollTokens.set(enrollToken, { expiresAt });
          sendJson(res, 200, { ok: true, enrollToken, expiresAt: new Date(expiresAt).toISOString() });
          return;
        }

        if (method === 'DELETE' && pathname.startsWith('/admin/passkeys/')) {
          const credId = decodeURIComponent(pathname.slice('/admin/passkeys/'.length));
          const removed = this.store.removePasskey(credId);
          sendJson(res, 200, { ok: true, removed, passkeys: this.store.listPasskeys() });
          return;
        }
      }

      sendJson(res, 404, { error: 'Not found' });
    } catch (err) {
      sendJson(res, 400, { error: err?.message || 'Request failed' });
    }
  }

  async start() {
    this._mitmHttpServer = http.createServer((req, res) => {
      const targetHost = req.socket?._svTargetHost || '';
      const targetPort = req.socket?._svTargetPort || 443;
      this._forwardRequest({
        protocol: 'https:',
        targetHost,
        targetPort,
        req,
        res,
      }).catch((err) => {
        if (!res.headersSent) {
          sendJson(res, 502, { error: err?.message || 'Proxy error' });
        }
      });
    });

    this._proxyServer = http.createServer((req, res) => {
      let targetHost = '';
      let targetPort = 80;
      try {
        const parsed = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
        targetHost = normalizeTargetHost(parsed.hostname);
        targetPort = parsed.port ? Number(parsed.port) : 80;
      } catch {
        sendJson(res, 400, { error: 'Invalid HTTP proxy request.' });
        return;
      }
      this._forwardRequest({
        protocol: 'http:',
        targetHost,
        targetPort,
        req,
        res,
      }).catch((err) => {
        if (!res.headersSent) {
          sendJson(res, 502, { error: err?.message || 'Proxy error' });
        }
      });
    });

    this._proxyServer.on('connect', (req, clientSocket, head) => {
      this._handleConnect(req, clientSocket, head);
    });

    await new Promise((resolve, reject) => {
      this._proxyServer.once('error', reject);
      this._proxyServer.listen(this.proxyPort, this.proxyHost, () => {
        this._proxyServer.off('error', reject);
        resolve();
      });
    });

    const proxyAddr = this._proxyServer.address();
    const resolvedProxyPort = typeof proxyAddr === 'object' && proxyAddr ? proxyAddr.port : this.proxyPort;

    let resolvedControlPort = null;
    if (this.controlPort !== null || this.controlSocketPath) {
      this._controlServer = http.createServer((req, res) => {
        this._handleControlRequest(req, res);
      });
      await new Promise((resolve, reject) => {
        this._controlServer.once('error', reject);
        if (this.controlSocketPath) {
          if (fs.existsSync(this.controlSocketPath)) {
            fs.rmSync(this.controlSocketPath, { force: true });
          }
          this._controlServer.listen(this.controlSocketPath, () => {
            this._controlServer.off('error', reject);
            resolve();
          });
        } else {
          this._controlServer.listen(this.controlPort, this.controlHost, () => {
            this._controlServer.off('error', reject);
            resolve();
          });
        }
      });
      const ctrlAddr = this._controlServer.address();
      if (typeof ctrlAddr === 'object' && ctrlAddr) {
        resolvedControlPort = ctrlAddr.port;
      }
    }

    return {
      proxyHost: this.proxyHost,
      proxyPort: resolvedProxyPort,
      proxyUrl: `http://${this.proxyHost}:${resolvedProxyPort}`,
      controlHost: this.controlHost,
      controlPort: resolvedControlPort,
      controlUrl: resolvedControlPort ? `http://${this.controlHost}:${resolvedControlPort}` : null,
      controlSocketPath: this.controlSocketPath,
      caCertPath: this.ca.caCertPath,
    };
  }

  async stop() {
    this.revokeAllLeases();
    const closeServer = (srv) =>
      new Promise((resolve) => {
        if (!srv) return resolve();
        srv.close(() => resolve());
        if (typeof srv.closeAllConnections === 'function') {
          srv.closeAllConnections();
        }
      });
    await Promise.all([closeServer(this._proxyServer), closeServer(this._controlServer)]);
    this._proxyServer = null;
    this._controlServer = null;
    this._mitmHttpServer = null;
  }
}
