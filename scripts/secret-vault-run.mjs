#!/usr/bin/env node

// src/runner.mjs
import fs4 from "node:fs";
import os3 from "node:os";
import path4 from "node:path";
import { spawn } from "node:child_process";

// src/proxy-daemon.mjs
import crypto5 from "node:crypto";
import { EventEmitter } from "node:events";
import fs3 from "node:fs";
import http from "node:http";
import https from "node:https";
import path3 from "node:path";
import tls from "node:tls";

// src/admin-ui.mjs
var SECRET_VAULT_ICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="128" height="128">
  <defs>
    <linearGradient id="bg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#1E293B"/>
      <stop offset="100%" stop-color="#0F172A"/>
    </linearGradient>
    <linearGradient id="accent" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#38BDF8"/>
      <stop offset="100%" stop-color="#6366F1"/>
    </linearGradient>
  </defs>
  <rect x="12" y="12" width="104" height="104" rx="24" fill="url(#bg)" stroke="url(#accent)" stroke-width="4"/>
  <path d="M46 58V46a18 18 0 0 1 36 0v12" fill="none" stroke="url(#accent)" stroke-width="7" stroke-linecap="round"/>
  <rect x="36" y="56" width="56" height="42" rx="10" fill="url(#accent)"/>
  <circle cx="64" cy="74" r="6" fill="#0F172A"/>
  <rect x="61.5" y="76" width="5" height="12" rx="2.5" fill="#0F172A"/>
</svg>`;
function renderWebManifest() {
  return JSON.stringify(
    {
      name: "Antigravity Secret Vault",
      short_name: "Secret Vault",
      description: "Biometric Passkey admin console for Antigravity Secret Vault deterministic proxy.",
      start_url: "/",
      display: "standalone",
      background_color: "#0f172a",
      theme_color: "#0f172a",
      icons: [
        {
          src: "/icon.svg",
          sizes: "any",
          type: "image/svg+xml",
          purpose: "any maskable"
        }
      ]
    },
    null,
    2
  );
}
function renderAdminConsoleHtml() {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
  <meta name="theme-color" content="#0f172a" />
  <meta name="apple-mobile-web-app-capable" content="yes" />
  <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent" />
  <meta name="apple-mobile-web-app-title" content="Secret Vault" />
  <link rel="manifest" href="/manifest.webmanifest" />
  <link rel="icon" type="image/svg+xml" href="/icon.svg" />
  <title>Secret Vault</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #0f172a;
      --surface: #1e293b;
      --surface-subtle: rgba(15, 23, 42, 0.55);
      --border: rgba(148, 163, 184, 0.22);
      --border-soft: rgba(148, 163, 184, 0.14);
      --text: #f8fafc;
      --muted: #94a3b8;
      --info: #38bdf8;
      --indigo: #6366f1;
      --primary: #2563eb;
      --ok: #34d399;
      --danger: #f87171;
      --warn: #fbbf24;
    }
    * { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      font-size: 13.5px;
      line-height: 1.45;
      padding: max(14px, env(safe-area-inset-top)) 14px max(48px, env(safe-area-inset-bottom));
    }
    .wrap { max-width: 640px; margin: 0 auto; display: flex; flex-direction: column; gap: 12px; }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 15px;
      display: flex;
      flex-direction: column;
      gap: 12px;
    }
    .subcard {
      background: var(--surface-subtle);
      border: 1px solid var(--border-soft);
      border-radius: 10px;
      padding: 12px;
      display: flex;
      flex-direction: column;
      gap: 10px;
    }
    .header { display: flex; align-items: center; justify-content: space-between; gap: 10px; }
    .brand { display: flex; align-items: center; gap: 11px; min-width: 0; }
    .brand img { width: 36px; height: 36px; border-radius: 9px; flex-shrink: 0; }
    .title { font-size: 15.5px; font-weight: 700; margin: 0; letter-spacing: -0.01em; }
    .subtitle { font-size: 12px; color: var(--muted); margin-top: 1px; }
    .row { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }

    .status-dot {
      display: inline-flex; align-items: center; gap: 5px; font-size: 11.5px; font-weight: 600;
      padding: 2px 8px; border-radius: 999px;
    }
    .status-dot.unlocked { background: rgba(16, 185, 129, 0.14); color: var(--ok); border: 1px solid rgba(16, 185, 129, 0.3); }
    .status-dot.locked { background: rgba(56, 189, 248, 0.12); color: var(--info); border: 1px solid rgba(56, 189, 248, 0.28); }

    .hero-unlock {
      background: linear-gradient(135deg, rgba(56, 189, 248, 0.14), rgba(99, 102, 241, 0.14));
      border: 1px solid rgba(56, 189, 248, 0.32);
    }
    .approval-card {
      background: linear-gradient(135deg, rgba(245, 158, 11, 0.16), rgba(37, 99, 235, 0.14));
      border: 1.5px solid rgba(251, 191, 36, 0.55);
      box-shadow: 0 0 0 3px rgba(251, 191, 36, 0.1);
    }
    .approval-card.high-risk {
      background: linear-gradient(135deg, rgba(239, 68, 68, 0.18), rgba(245, 158, 11, 0.14));
      border-color: rgba(248, 113, 113, 0.65);
    }
    .cmd-box {
      background: #020617;
      border: 1px solid var(--border);
      border-radius: 9px;
      padding: 10px 12px;
      font-size: 13px;
      color: #f8fafc;
      word-break: break-all;
      white-space: pre-wrap;
    }
    .btn {
      padding: 10px 14px;
      border-radius: 9px;
      border: 1px solid transparent;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 7px;
      transition: filter 0.15s ease, background 0.15s ease;
    }
    .btn:active { transform: scale(0.99); }
    .btn.full { width: 100%; }
    .btn.primary { background: linear-gradient(135deg, #2563eb, #4f46e5); color: #fff; }
    .btn.primary:hover:not(:disabled) { filter: brightness(1.08); }
    .btn.secondary { background: transparent; border-color: var(--border); color: var(--text); }
    .btn.secondary:hover:not(:disabled) { background: rgba(148, 163, 184, 0.1); }
    .btn.danger { background: rgba(239, 68, 68, 0.13); border-color: rgba(248, 113, 113, 0.38); color: var(--danger); }
    .btn.small { padding: 6px 10px; font-size: 12px; border-radius: 7px; }
    .btn:disabled { opacity: 0.5; cursor: not-allowed; }

    .input {
      width: 100%;
      padding: 9px 11px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--bg);
      color: var(--text);
      font-size: 13.5px;
      outline: none;
    }
    .input:focus { border-color: var(--info); box-shadow: 0 0 0 2px rgba(56, 189, 248, 0.2); }
    label { font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); display: block; margin-bottom: 4px; }
    .field { display: flex; flex-direction: column; gap: 3px; }
    .hint { font-size: 11.5px; color: var(--muted); }

    .banner { padding: 9px 11px; border-radius: 9px; font-size: 12.5px; }
    .banner.ok { background: rgba(16, 185, 129, 0.14); border: 1px solid rgba(16, 185, 129, 0.35); color: var(--ok); }
    .banner.err { background: rgba(239, 68, 68, 0.14); border: 1px solid rgba(248, 113, 113, 0.35); color: var(--danger); }
    .banner.info { background: rgba(56, 189, 248, 0.12); border: 1px solid rgba(56, 189, 248, 0.3); color: var(--info); }

    .tabs {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 4px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 11px;
      padding: 4px;
    }
    .tab {
      background: transparent;
      border: none;
      color: var(--muted);
      padding: 8px 6px;
      border-radius: 8px;
      font-size: 12.5px;
      font-weight: 600;
      cursor: pointer;
    }
    .tab.active {
      background: rgba(56, 189, 248, 0.16);
      color: var(--text);
    }

    .item {
      background: var(--bg);
      border: 1px solid var(--border-soft);
      border-radius: 10px;
      padding: 10px 12px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }
    .badge {
      display: inline-block;
      padding: 1px 6px;
      border-radius: 5px;
      font-size: 11px;
      background: rgba(148, 163, 184, 0.16);
      color: #e2e8f0;
      margin-right: 4px;
      margin-top: 3px;
    }
    .badge.host { background: rgba(56, 189, 248, 0.14); color: var(--info); border: 1px solid rgba(56, 189, 248, 0.25); }
    .badge.ok { background: rgba(16, 185, 129, 0.16); color: var(--ok); }
    .badge.danger { background: rgba(239, 68, 68, 0.18); color: var(--danger); }
    .badge.warn { background: rgba(245, 158, 11, 0.14); color: var(--warn); border: 1px solid rgba(245, 158, 11, 0.25); }
    .chips { display: flex; gap: 6px; flex-wrap: wrap; margin-top: 4px; }
    .chip {
      font-size: 11px; padding: 3px 8px; border-radius: 999px; cursor: pointer;
      background: rgba(56, 189, 248, 0.12); color: var(--info); border: 1px solid rgba(56, 189, 248, 0.28);
    }
    .section-title { font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }
    .hidden { display: none !important; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <div class="header">
        <div class="brand">
          <img src="/icon.svg" alt="Secret Vault" />
          <div>
            <h1 class="title">Secret Vault</h1>
            <div class="subtitle" id="status-line">Connecting to secret-vaultd\u2026</div>
          </div>
        </div>
        <div class="row">
          <button class="btn small secondary hidden" id="btn-notify">Alerts</button>
          <span class="status-dot locked" id="lock-pill">Locked</span>
          <button class="btn small danger hidden" id="btn-lock">Lock</button>
        </div>
      </div>
      <div id="msg"></div>
    </div>

    <div id="approvals-container" style="display:flex;flex-direction:column;gap:10px"></div>

    <div class="card hero-unlock hidden" id="enroll-card">
      <div class="title" style="font-size:15px">Register Your Device Fingerprint (Passkey)</div>
      <div class="subtitle">One-time enrollment link active. Your private key stays inside this device's hardware security chip.</div>
      <div class="field">
        <label for="enroll-label">Device Name</label>
        <input id="enroll-label" class="input" value="My Phone (Fingerprint)" />
      </div>
      <button class="btn primary full" id="btn-enroll-passkey">Register Passkey with Fingerprint</button>
    </div>

    <div class="card hero-unlock hidden" id="unlock-card">
      <div class="title" style="font-size:15px">Biometric Vault Unlock</div>
      <div class="subtitle">Verify with your fingerprint or laptop Passkey to save secrets, pin allowed proxy hosts, or manage devices.</div>
      <button class="btn primary full hidden" id="btn-passkey-login">Unlock with Fingerprint / Passkey</button>
      <details>
        <summary class="subtitle" style="cursor:pointer">Advanced: unlock with static Admin Token</summary>
        <div style="margin-top:10px;display:flex;flex-direction:column;gap:8px">
          <input id="admin-token-input" class="input mono" type="password" placeholder="Paste SECRET_VAULT_ADMIN_TOKEN\u2026" />
          <button class="btn secondary" id="btn-token-login">Unlock with Token</button>
        </div>
      </details>
    </div>

    <div class="tabs">
      <button class="tab active" data-tab="secrets" id="tab-btn-secrets">Secrets</button>
      <button class="tab" data-tab="leases" id="tab-btn-leases">Leases & Audit</button>
      <button class="tab" data-tab="passkeys" id="tab-btn-passkeys">Passkeys</button>
    </div>

    <div class="card" id="tab-secrets">
      <div class="row">
        <div class="section-title">Encrypted Secrets</div>
        <div class="row">
          <button class="btn small secondary" id="btn-refresh">Refresh</button>
          <button class="btn small primary hidden" id="btn-toggle-add">+ Add Secret</button>
        </div>
      </div>

      <div class="subcard hidden" id="add-form">
        <div class="field">
          <label for="s-name">Secret Name</label>
          <input id="s-name" class="input mono" placeholder="OPENAI_API_KEY" autocomplete="off" spellcheck="false" />
        </div>
        <div class="field">
          <label for="s-value">Secret Value</label>
          <input id="s-value" class="input mono" type="password" placeholder="Paste API key\u2026" autocomplete="off" spellcheck="false" />
        </div>
        <div class="field">
          <label for="s-hosts">Allowed Proxy Hosts (Host-Pinning Whitelist)</label>
          <input id="s-hosts" class="input mono" placeholder="api.openai.com, *.googleapis.com" autocomplete="off" spellcheck="false" />
          <div class="chips" id="host-suggestions"></div>
          <div class="hint">The proxy swaps the real key ONLY on requests to these hosts. Unauthorized hosts are blocked with HTTP 403.</div>
        </div>
        <div class="field">
          <label for="s-desc">Description (optional)</label>
          <input id="s-desc" class="input" placeholder="Paid Tier API key" />
        </div>
        <div class="field hidden" id="s-totp-wrap">
          <label for="s-totp">2FA Code (6 digits)</label>
          <input id="s-totp" class="input mono" inputmode="numeric" maxlength="6" placeholder="123456" />
        </div>
        <div class="row" style="justify-content:flex-end">
          <button class="btn secondary" id="btn-cancel-add">Cancel</button>
          <button class="btn primary" id="btn-save-secret">Save Secret</button>
        </div>
      </div>

      <div id="secrets-list" style="display:flex;flex-direction:column;gap:8px"></div>
    </div>

    <div class="card hidden" id="tab-leases">
      <div class="row">
        <div class="section-title">Active Capability Leases</div>
        <button class="btn small danger" id="btn-revoke-all">Revoke All</button>
      </div>
      <div id="leases-list" style="display:flex;flex-direction:column;gap:8px"></div>
      <div class="section-title" style="margin-top:6px">Live Security Audit</div>
      <div id="audit-list" style="display:flex;flex-direction:column;gap:6px"></div>
    </div>

    <div class="card hidden" id="tab-passkeys">
      <div class="row">
        <div class="section-title">Registered Passkeys</div>
        <button class="btn small primary hidden" id="btn-add-passkey">+ Add Device</button>
      </div>
      <div class="subtitle">Hardware-backed ES256 Passkeys (Android Fingerprint, FaceID, TouchID, Windows Hello, YubiKey). Tip: use your browser menu \u2192 <strong>Install app / Add to Home Screen</strong> to use Secret Vault like a native phone app.</div>
      <div id="passkeys-list" style="display:flex;flex-direction:column;gap:8px"></div>
    </div>
  </div>

  <script>
    const params = new URLSearchParams(location.search);
    const state = {
      unlocked: false,
      adminToken: sessionStorage.getItem('sv_admin_token') || '',
      enrollToken: params.get('enroll') || '',
      prefillName: (params.get('add') || '').toUpperCase(),
      prefillHosts: params.get('hosts') || '',
      health: null,
      secrets: [],
      leases: [],
      audit: [],
      passkeys: [],
      approvals: [],
      tab: params.get('tab') || 'secrets',
    };

    const KNOWN_HOSTS = {
      OPENAI_API_KEY: ['api.openai.com'],
      GEMINI_API_KEY: ['generativelanguage.googleapis.com'],
      ANTHROPIC_API_KEY: ['api.anthropic.com'],
      CLOUDFLARE_API_TOKEN: ['api.cloudflare.com'],
      GITHUB_TOKEN: ['api.github.com', 'uploads.github.com'],
      STRIPE_API_KEY: ['api.stripe.com'],
      BROWSER_BRIDGE_AGENT_TOKEN: ['bridge.agentmine.org'],
    };

    const $ = (id) => document.getElementById(id);
    function esc(s) {
      return String(s ?? '').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;');
    }
    function b64uToBuf(str) {
      const clean = str.replace(/-/g, '+').replace(/_/g, '/');
      const pad = clean.length % 4 === 0 ? '' : '='.repeat(4 - (clean.length % 4));
      const bin = atob(clean + pad);
      return Uint8Array.from(bin, (c) => c.charCodeAt(0));
    }
    function bufToB64u(buf) {
      const bytes = new Uint8Array(buf);
      let bin = '';
      for (const b of bytes) bin += String.fromCharCode(b);
      return btoa(bin).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/g, '');
    }
    function notify(text, kind = 'ok') {
      $('msg').innerHTML = text ? '<div class="banner ' + kind + '">' + esc(text) + '</div>' : '';
    }
    function authHeaders() {
      const h = { 'content-type': 'application/json' };
      if (state.adminToken) h['authorization'] = 'Bearer ' + state.adminToken;
      return h;
    }
    async function api(path, opts = {}) {
      const res = await fetch(path, {
        ...opts,
        credentials: 'same-origin',
        headers: { ...authHeaders(), ...(opts.headers || {}) },
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || 'HTTP ' + res.status);
      return data;
    }

    function updateHostSuggestions() {
      const name = ($('s-name')?.value || '').trim().toUpperCase();
      const suggested = KNOWN_HOSTS[name] || [];
      $('host-suggestions').innerHTML = suggested
        .map((h) => '<button type="button" class="chip mono" data-suggest="' + esc(h) + '">+ ' + esc(h) + '</button>')
        .join('');
      document.querySelectorAll('[data-suggest]').forEach((b) => {
        b.onclick = () => {
          const cur = $('s-hosts').value.trim();
          const h = b.dataset.suggest;
          if (!cur.includes(h)) $('s-hosts').value = cur ? cur + ', ' + h : h;
        };
      });
    }

    async function refresh() {
      try {
        const [health, sec, ls, aud, auth, aprs] = await Promise.all([
          api('/health', { method: 'GET' }),
          api('/secrets', { method: 'GET' }),
          api('/leases', { method: 'GET' }),
          api('/audit?limit=30', { method: 'GET' }),
          api('/auth/status', { method: 'GET' }),
          api('/approvals', { method: 'GET' }),
        ]);
        state.health = health;
        state.secrets = sec.secrets || [];
        state.leases = ls.leases || [];
        state.audit = aud.audit || [];
        state.passkeys = auth.passkeys || [];
        state.approvals = aprs.approvals || [];
        state.unlocked = Boolean(auth.authenticated);
        render();
        if (state.unlocked && state.prefillName) {
          $('add-form').classList.remove('hidden');
          $('s-name').value = state.prefillName;
          if (state.prefillHosts) $('s-hosts').value = state.prefillHosts;
          updateHostSuggestions();
          state.prefillName = '';
        }
      } catch (err) {
        notify(err.message, 'err');
      }
    }

    async function enrollPasskey(label) {
      if (!window.PublicKeyCredential) {
        throw new Error('Passkeys require HTTPS (Tailscale Serve) or localhost.');
      }
      const opts = await api('/auth/passkey/register/options', {
        method: 'POST',
        body: JSON.stringify({ enrollToken: state.enrollToken || undefined }),
      });
      const cred = await navigator.credentials.create({
        publicKey: {
          challenge: b64uToBuf(opts.challenge),
          rp: opts.rp,
          user: {
            id: b64uToBuf(opts.user.id),
            name: opts.user.name,
            displayName: opts.user.displayName,
          },
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
          authenticatorSelection: {
            userVerification: 'required',
            residentKey: 'preferred',
          },
          timeout: 60000,
        },
      });
      const pubKey = cred.response.getPublicKey();
      const authData = cred.response.getAuthenticatorData();
      if (!pubKey || !authData) {
        throw new Error('Browser did not return WebAuthn L2 publicKey/authenticatorData.');
      }
      await api('/auth/passkey/register/verify', {
        method: 'POST',
        body: JSON.stringify({
          label: label || 'Phone Passkey',
          enrollToken: state.enrollToken || undefined,
          credentialId: cred.id,
          clientDataJSON: bufToB64u(cred.response.clientDataJSON),
          authenticatorData: bufToB64u(authData),
          publicKeySpki: bufToB64u(pubKey),
          publicKeyAlgorithm: cred.response.getPublicKeyAlgorithm ? cred.response.getPublicKeyAlgorithm() : -7,
        }),
      });
      state.enrollToken = '';
      if (location.search.includes('enroll=')) history.replaceState({}, '', location.pathname);
      notify('Passkey registered! Unlocked with your fingerprint.', 'ok');
      await refresh();
    }

    async function passkeyLogin() {
      if (!window.PublicKeyCredential) {
        throw new Error('Passkeys require HTTPS (Tailscale Serve) or localhost.');
      }
      const opts = await api('/auth/passkey/login/options', { method: 'POST', body: '{}' });
      const assertion = await navigator.credentials.get({
        publicKey: {
          challenge: b64uToBuf(opts.challenge),
          rpId: opts.rpId,
          allowCredentials: (opts.allowCredentials || []).map((c) => ({
            type: 'public-key',
            id: b64uToBuf(c.id),
          })),
          userVerification: 'required',
          timeout: 60000,
        },
      });
      await api('/auth/passkey/login/verify', {
        method: 'POST',
        body: JSON.stringify({
          credentialId: assertion.id,
          clientDataJSON: bufToB64u(assertion.response.clientDataJSON),
          authenticatorData: bufToB64u(assertion.response.authenticatorData),
          signature: bufToB64u(assertion.response.signature),
        }),
      });
      notify('Unlocked with Fingerprint (15 min session).', 'ok');
      await refresh();
    }

    async function approveSudoWithPasskey(approvalId) {
      if (!window.PublicKeyCredential) {
        throw new Error('Passkeys require HTTPS (Tailscale Serve) or localhost.');
      }
      const opts = await api('/auth/passkey/approve/options', {
        method: 'POST',
        body: JSON.stringify({ approvalId }),
      });
      const assertion = await navigator.credentials.get({
        publicKey: {
          challenge: b64uToBuf(opts.challenge),
          rpId: opts.rpId,
          allowCredentials: (opts.allowCredentials || []).map((c) => ({
            type: 'public-key',
            id: b64uToBuf(c.id),
          })),
          userVerification: 'required',
          timeout: 60000,
        },
      });
      await api('/auth/passkey/approve/verify', {
        method: 'POST',
        body: JSON.stringify({
          approvalId,
          credentialId: assertion.id,
          clientDataJSON: bufToB64u(assertion.response.clientDataJSON),
          authenticatorData: bufToB64u(assertion.response.authenticatorData),
          signature: bufToB64u(assertion.response.signature),
        }),
      });
      notify('Sudo command approved with Fingerprint!', 'ok');
      await refresh();
    }

    async function rejectSudoApproval(approvalId) {
      await api('/approvals/' + encodeURIComponent(approvalId) + '/reject', {
        method: 'POST',
        body: '{}',
      });
      notify('Sudo command rejected.', 'info');
      await refresh();
    }

    function alertUserNewApproval(apr) {
      try {
        if (navigator.vibrate) navigator.vibrate([180, 80, 180]);
      } catch {}
      try {
        if ('Notification' in window && Notification.permission === 'granted') {
          new Notification('Sudo Approval: ' + apr.hostname, {
            body: apr.user + ' \u2192 ' + apr.targetUser + ': ' + apr.command,
            icon: '/icon.svg',
            tag: apr.id,
            requireInteraction: true,
          });
        }
      } catch {}
    }

    function renderApprovals() {
      const now = Date.now();
      const pending = (state.approvals || []).filter((a) => a.status === 'pending' && new Date(a.expiresAt).getTime() > now);
      const container = $('approvals-container');
      if (pending.length === 0) {
        container.innerHTML = '';
        return;
      }
      container.innerHTML = pending.map((a) => {
        const secs = Math.max(0, Math.ceil((new Date(a.expiresAt).getTime() - now) / 1000));
        return '<div class="card approval-card ' + (a.highRisk ? 'high-risk' : '') + '">' +
          '<div class="row">' +
            '<div>' +
              '<div class="title" style="font-size:15px">' + (a.highRisk ? '\u26A0\uFE0F High-Risk Sudo Request' : 'Sudo Approval Requested') + '</div>' +
              '<div class="subtitle mono">' + esc(a.user) + ' \u2192 ' + esc(a.targetUser) + ' @ ' + esc(a.hostname) + '</div>' +
            '</div>' +
            '<span class="badge warn mono">' + secs + 's</span>' +
          '</div>' +
          '<div class="cmd-box mono">' + esc(a.command) + '</div>' +
          '<div class="row">' +
            '<button class="btn primary" style="flex:1" data-approve-id="' + esc(a.id) + '">Approve with Fingerprint</button>' +
            '<button class="btn danger" data-reject-id="' + esc(a.id) + '">Reject</button>' +
          '</div>' +
        '</div>';
      }).join('');

      document.querySelectorAll('[data-approve-id]').forEach((b) => {
        b.onclick = () => approveSudoWithPasskey(b.dataset.approveId).catch((e) => notify(e.message, 'err'));
      });
      document.querySelectorAll('[data-reject-id]').forEach((b) => {
        b.onclick = () => rejectSudoApproval(b.dataset.rejectId).catch((e) => notify(e.message, 'err'));
      });
    }

    function connectApprovalStream() {
      try {
        const es = new EventSource('/approvals/stream');
        es.addEventListener('snapshot', (ev) => {
          const data = JSON.parse(ev.data || '{}');
          if (Array.isArray(data.approvals)) {
            state.approvals = data.approvals;
            renderApprovals();
          }
        });
        es.addEventListener('approval_created', (ev) => {
          const apr = JSON.parse(ev.data || '{}');
          state.approvals = [apr, ...(state.approvals || []).filter((x) => x.id !== apr.id)];
          renderApprovals();
          alertUserNewApproval(apr);
        });
        es.addEventListener('approval_updated', (ev) => {
          const apr = JSON.parse(ev.data || '{}');
          state.approvals = (state.approvals || []).map((x) => (x.id === apr.id ? apr : x));
          renderApprovals();
        });
      } catch {}
    }

    function render() {
      renderApprovals();
      const h = state.health;
      if ('Notification' in window && Notification.permission !== 'granted') {
        $('btn-notify').classList.remove('hidden');
      } else {
        $('btn-notify').classList.add('hidden');
      }
      const activeLeases = state.leases.filter((l) => l.active);
      $('status-line').textContent = h
        ? 'Proxy ' + h.proxyHost + ':' + h.proxyPort + ' \xB7 OS-isolated secret-vaultd'
        : 'Connecting\u2026';

      const pill = $('lock-pill');
      pill.textContent = state.unlocked ? 'Unlocked' : 'Locked';
      pill.className = 'status-dot ' + (state.unlocked ? 'unlocked' : 'locked');

      $('tab-btn-secrets').textContent = 'Secrets (' + state.secrets.length + ')';
      $('tab-btn-leases').textContent = 'Leases (' + activeLeases.length + ')';
      $('tab-btn-passkeys').textContent = 'Passkeys (' + state.passkeys.length + ')';

      $('btn-lock').classList.toggle('hidden', !state.unlocked);
      $('enroll-card').classList.toggle('hidden', !state.enrollToken);
      $('unlock-card').classList.toggle('hidden', state.unlocked || Boolean(state.enrollToken));
      $('btn-passkey-login').classList.toggle('hidden', state.passkeys.length === 0);
      $('btn-toggle-add').classList.toggle('hidden', !state.unlocked);
      $('btn-add-passkey').classList.toggle('hidden', !state.unlocked);
      $('s-totp-wrap').classList.toggle('hidden', !h?.totp?.enabled);

      for (const name of ['secrets', 'leases', 'passkeys']) {
        $('tab-' + name).classList.toggle('hidden', state.tab !== name);
      }
      document.querySelectorAll('.tab').forEach((el) => el.classList.toggle('active', el.dataset.tab === state.tab));

      $('secrets-list').innerHTML = state.secrets.length === 0
        ? '<div class="subtitle">No secrets stored yet.</div>'
        : state.secrets.map((s) =>
            '<div class="item"><div style="min-width:0"><div class="mono" style="font-weight:700">' + esc(s.name) + ' <span class="badge">' + esc(s.masked) + '</span></div><div>' +
            (s.allowedHosts?.length
              ? s.allowedHosts.map((x) => '<span class="badge host mono">' + esc(x) + '</span>').join('')
              : '<span class="badge warn">No proxy hosts pinned</span>') +
            '</div>' + (s.description ? '<div class="hint" style="margin-top:3px">' + esc(s.description) + '</div>' : '') + '</div>' +
            (state.unlocked
              ? '<div class="row"><button class="btn small secondary" data-edit-hosts="' + esc(s.name) + '">Hosts</button><button class="btn small secondary" data-rotate="' + esc(s.name) + '">Rotate</button><button class="btn small danger" data-del-secret="' + esc(s.name) + '">Delete</button></div>'
              : '') +
            '</div>'
          ).join('');

      $('leases-list').innerHTML = activeLeases.length === 0
        ? '<div class="subtitle">No active proxy leases right now.</div>'
        : activeLeases.map((l) =>
            '<div class="item"><div><div class="mono" style="font-weight:700">' + esc(l.secretName) + ' <span class="badge">' + esc(l.leaseId) + '</span></div><div class="hint">Hosts: ' + esc((l.allowedHosts || []).join(', ')) + ' \xB7 uses: ' + esc(l.uses) + '</div></div>' +
            '<button class="btn small danger" data-revoke="' + esc(l.leaseId) + '">Revoke</button></div>'
          ).join('');

      $('audit-list').innerHTML = state.audit.length === 0
        ? '<div class="subtitle">No proxy events recorded yet.</div>'
        : state.audit.slice(0, 25).map((e) =>
            '<div class="item"><div><span class="badge ' + (e.action === 'BLOCKED_EXFIL' ? 'danger' : e.action === 'ALLOWED_SWAP' ? 'ok' : '') + '">' + esc(e.action) + '</span> <span class="mono">' + esc(e.secretName || '') + (e.targetHost ? ' \u2192 ' + esc(e.targetHost) : '') + '</span></div><div class="hint">' + esc(new Date(e.timestamp).toLocaleTimeString()) + '</div></div>'
          ).join('');

      $('passkeys-list').innerHTML = state.passkeys.length === 0
        ? '<div class="subtitle">No Passkeys registered yet. Run <code>sudo secret-vault-admin enroll-passkey</code> to register your fingerprint.</div>'
        : state.passkeys.map((p) =>
            '<div class="item"><div><div style="font-weight:700">' + esc(p.label) + '</div><div class="hint mono">rpId: ' + esc(p.rpId) + '</div></div>' +
            (state.unlocked ? '<button class="btn small danger" data-del-pk="' + esc(p.credentialId) + '">Remove</button>' : '') +
            '</div>'
          ).join('');

      document.querySelectorAll('[data-revoke]').forEach((b) => b.onclick = async () => {
        try { await api('/leases/' + encodeURIComponent(b.dataset.revoke), { method: 'DELETE' }); notify('Lease revoked.'); refresh(); } catch (e) { notify(e.message, 'err'); }
      });
      document.querySelectorAll('[data-rotate]').forEach((b) => b.onclick = () => {
        const cur = state.secrets.find((s) => s.name === b.dataset.rotate);
        $('add-form').classList.remove('hidden');
        $('s-name').value = b.dataset.rotate;
        $('s-hosts').value = (cur?.allowedHosts || []).join(', ');
        $('s-desc').value = cur?.description || '';
        $('s-value').focus();
        updateHostSuggestions();
      });
      document.querySelectorAll('[data-del-secret]').forEach((b) => b.onclick = async () => {
        if (!confirm('Delete ' + b.dataset.delSecret + '?')) return;
        try {
          const totpCode = state.health?.totp?.enabled ? (prompt('Enter 6-digit 2FA code:') || '') : undefined;
          await api('/admin/secrets/' + encodeURIComponent(b.dataset.delSecret), { method: 'DELETE', body: JSON.stringify({ totpCode }) });
          notify('Deleted ' + b.dataset.delSecret);
          refresh();
        } catch (e) { notify(e.message, 'err'); }
      });
      document.querySelectorAll('[data-edit-hosts]').forEach((b) => b.onclick = async () => {
        const cur = state.secrets.find((s) => s.name === b.dataset.editHosts);
        const suggested = (cur?.allowedHosts?.length ? cur.allowedHosts : (KNOWN_HOSTS[b.dataset.editHosts] || [])).join(', ');
        const next = prompt('Allowed proxy hosts for ' + b.dataset.editHosts + ' (comma-separated):', suggested);
        if (next === null) return;
        try {
          const totpCode = state.health?.totp?.enabled ? (prompt('Enter 6-digit 2FA code:') || '') : undefined;
          await api('/admin/secrets/' + encodeURIComponent(b.dataset.editHosts) + '/policy', {
            method: 'PATCH',
            body: JSON.stringify({ allowedHosts: next, totpCode }),
          });
          notify('Updated hosts for ' + b.dataset.editHosts + '.');
          refresh();
        } catch (e) { notify(e.message, 'err'); }
      });
      document.querySelectorAll('[data-del-pk]').forEach((b) => b.onclick = async () => {
        if (!confirm('Remove this Passkey?')) return;
        try { await api('/admin/passkeys/' + encodeURIComponent(b.dataset.delPk), { method: 'DELETE' }); notify('Passkey removed.'); refresh(); } catch (e) { notify(e.message, 'err'); }
      });
    }

    document.querySelectorAll('.tab').forEach((el) => el.onclick = () => { state.tab = el.dataset.tab; render(); });
    $('s-name').addEventListener('input', updateHostSuggestions);
    $('btn-refresh').onclick = () => refresh();
    $('btn-lock').onclick = async () => {
      state.adminToken = '';
      sessionStorage.removeItem('sv_admin_token');
      await api('/auth/logout', { method: 'POST', body: '{}' }).catch(() => {});
      notify('Vault locked.', 'info');
      refresh();
    };
    $('btn-enroll-passkey').onclick = () => enrollPasskey($('enroll-label').value).catch((e) => notify(e.message, 'err'));
    $('btn-add-passkey').onclick = () => {
      const label = prompt('Name for this device Passkey:', 'Phone Fingerprint');
      if (label) enrollPasskey(label).catch((e) => notify(e.message, 'err'));
    };
    $('btn-passkey-login').onclick = () => passkeyLogin().catch((e) => notify(e.message, 'err'));
    $('btn-token-login').onclick = async () => {
      state.adminToken = $('admin-token-input').value.trim();
      $('admin-token-input').value = '';
      sessionStorage.setItem('sv_admin_token', state.adminToken);
      await refresh();
      if (!state.unlocked) notify('Invalid admin token.', 'err');
      else notify('Unlocked with admin token.', 'ok');
    };
    $('btn-toggle-add').onclick = () => { $('add-form').classList.toggle('hidden'); updateHostSuggestions(); };
    $('btn-cancel-add').onclick = () => $('add-form').classList.add('hidden');
    $('btn-save-secret').onclick = async () => {
      try {
        await api('/admin/secrets', {
          method: 'POST',
          body: JSON.stringify({
            name: $('s-name').value.trim(),
            value: $('s-value').value,
            allowedHosts: $('s-hosts').value.trim(),
            description: $('s-desc').value.trim(),
            totpCode: $('s-totp').value.trim() || undefined,
          }),
        });
        $('s-name').value = ''; $('s-value').value = ''; $('s-hosts').value = ''; $('s-desc').value = ''; $('s-totp').value = '';
        $('add-form').classList.add('hidden');
        notify('Secret encrypted & saved.', 'ok');
        refresh();
      } catch (e) { notify(e.message, 'err'); }
    };
    $('btn-revoke-all').onclick = async () => {
      try { await api('/leases/revoke-all', { method: 'POST', body: '{}' }); notify('All active leases revoked.', 'info'); refresh(); } catch (e) { notify(e.message, 'err'); }
    };

    $('btn-notify').onclick = async () => {
      if ('Notification' in window) {
        const perm = await Notification.requestPermission();
        notify(perm === 'granted' ? 'Local alerts enabled (no external service).' : 'Alerts permission: ' + perm, 'info');
        render();
      }
    };
    setInterval(() => {
      if ((state.approvals || []).some((a) => a.status === 'pending')) renderApprovals();
    }, 1000);
    connectApprovalStream();
    refresh();
  </script>
</body>
</html>`;
}

// src/ca.mjs
import crypto3 from "node:crypto";
import { execFileSync } from "node:child_process";
import fs2 from "node:fs";
import net from "node:net";
import os2 from "node:os";
import path2 from "node:path";

// src/vault-store.mjs
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto2 from "node:crypto";

// src/host-policy.mjs
var EXACT_HOST_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;
var IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
var KNOWN_PROVIDER_HOSTS = Object.freeze({
  OPENAI_API_KEY: ["api.openai.com"],
  OPENAI_KEY: ["api.openai.com"],
  GEMINI_API_KEY: ["generativelanguage.googleapis.com"],
  GOOGLE_API_KEY: ["generativelanguage.googleapis.com"],
  ANTHROPIC_API_KEY: ["api.anthropic.com"],
  CLAUDE_API_KEY: ["api.anthropic.com"],
  CLOUDFLARE_API_TOKEN: ["api.cloudflare.com"],
  CLOUDFLARE_API_KEY: ["api.cloudflare.com"],
  CLOUDFLARE_FOCALIS_API_KEY: ["api.cloudflare.com"],
  CF_API_TOKEN: ["api.cloudflare.com"],
  GITHUB_TOKEN: ["api.github.com", "uploads.github.com"],
  GH_TOKEN: ["api.github.com", "uploads.github.com"],
  STRIPE_API_KEY: ["api.stripe.com"],
  STRIPE_SECRET_KEY: ["api.stripe.com"],
  ELEVENLABS_API_KEY: ["api.elevenlabs.io"],
  FAL_KEY: ["fal.run", "queue.fal.run", "*.fal.run"],
  FAL_API_KEY: ["fal.run", "queue.fal.run", "*.fal.run"],
  REPLICATE_API_TOKEN: ["api.replicate.com"],
  GROQ_API_KEY: ["api.groq.com"],
  OPENROUTER_API_KEY: ["openrouter.ai"],
  RESEND_API_KEY: ["api.resend.com"],
  XAI_API_KEY: ["api.x.ai"],
  PERPLEXITY_API_KEY: ["api.perplexity.ai"],
  SLACK_BOT_TOKEN: ["slack.com", "*.slack.com"],
  SLACK_TOKEN: ["slack.com", "*.slack.com"],
  NOTION_API_KEY: ["api.notion.com"],
  NOTION_TOKEN: ["api.notion.com"],
  VERCEL_TOKEN: ["api.vercel.com"],
  NETLIFY_AUTH_TOKEN: ["api.netlify.com"],
  TELEGRAM_BOT_TOKEN: ["api.telegram.org"],
  DISCORD_BOT_TOKEN: ["discord.com"],
  HF_TOKEN: ["huggingface.co", "*.huggingface.co"],
  HUGGINGFACE_TOKEN: ["huggingface.co", "*.huggingface.co"],
  SUPABASE_SERVICE_ROLE_KEY: ["*.supabase.co"],
  SUPABASE_ANON_KEY: ["*.supabase.co"]
});
function suggestAllowedHosts(secretName) {
  const key = String(secretName ?? "").trim().toUpperCase();
  if (!key) return [];
  if (KNOWN_PROVIDER_HOSTS[key]) {
    return [...KNOWN_PROVIDER_HOSTS[key]];
  }
  if (key.includes("OPENAI")) return ["api.openai.com"];
  if (key.includes("ANTHROPIC") || key.includes("CLAUDE")) return ["api.anthropic.com"];
  if (key.includes("GEMINI")) return ["generativelanguage.googleapis.com"];
  if (key.includes("CLOUDFLARE")) return ["api.cloudflare.com"];
  if (key.includes("GITHUB")) return ["api.github.com"];
  if (key.includes("STRIPE")) return ["api.stripe.com"];
  if (key.includes("SUPABASE")) return ["*.supabase.co"];
  if (key.includes("ELEVENLABS")) return ["api.elevenlabs.io"];
  if (key.includes("OPENROUTER")) return ["openrouter.ai"];
  if (key.includes("RESEND")) return ["api.resend.com"];
  if (key.includes("VERCEL")) return ["api.vercel.com"];
  if (key.includes("NETLIFY")) return ["api.netlify.com"];
  return [];
}
function normalizeHostPattern(raw) {
  let s = String(raw ?? "").trim().toLowerCase();
  if (!s) return null;
  if (/\s|@/.test(s)) {
    throw new Error(`Invalid allowed host pattern "${raw}".`);
  }
  if (s.startsWith("https://") || s.startsWith("http://")) {
    try {
      const u = new URL(s);
      s = u.hostname.toLowerCase();
    } catch {
      throw new Error(`Invalid allowed host URL "${raw}".`);
    }
  } else {
    s = s.split("/")[0];
    if (s.startsWith("[") && s.includes("]")) {
      s = s.slice(1, s.indexOf("]"));
    } else if (s.includes(":")) {
      s = s.split(":")[0];
    }
  }
  s = s.replace(/\.$/, "");
  if (!s) return null;
  if (s.startsWith("*.")) {
    const suffix = s.slice(2);
    if (!suffix.includes(".") || !EXACT_HOST_RE.test(suffix) || IPV4_RE.test(suffix)) {
      throw new Error(
        `Wildcard host "${raw}" is too broad or invalid. Use at least two labels like "*.openai.com".`
      );
    }
    return `*.${suffix}`;
  }
  if (s.includes("*")) {
    throw new Error(`Invalid wildcard syntax in "${raw}". Only leading "*." is supported.`);
  }
  if (s === "::1") return "::1";
  if (IPV4_RE.test(s)) {
    const octets = s.split(".").map(Number);
    if (octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
      throw new Error(`Invalid IPv4 host "${raw}".`);
    }
    return s;
  }
  if (!EXACT_HOST_RE.test(s)) {
    throw new Error(`Invalid host pattern "${raw}".`);
  }
  return s;
}
function normalizeHostList(input) {
  if (input === void 0 || input === null) return [];
  const rawItems = Array.isArray(input) ? input : String(input).split(/[\n,;]+/).map((x) => x.trim());
  const seen = /* @__PURE__ */ new Set();
  const result = [];
  for (const item of rawItems) {
    if (!item || !String(item).trim()) continue;
    const norm = normalizeHostPattern(item);
    if (norm && !seen.has(norm)) {
      seen.add(norm);
      result.push(norm);
    }
  }
  return result;
}
function normalizeTargetHost(raw) {
  let s = String(raw ?? "").trim().toLowerCase();
  if (!s) return "";
  if (s.startsWith("[")) {
    const end = s.indexOf("]");
    if (end > 0) return s.slice(1, end);
  }
  const colonIdx = s.indexOf(":");
  if (colonIdx > -1) {
    s = s.slice(0, colonIdx);
  }
  return s.replace(/\.$/, "");
}
function isHostAllowed(targetHost, allowedHosts) {
  const host = normalizeTargetHost(targetHost);
  if (!host || !Array.isArray(allowedHosts) || allowedHosts.length === 0) {
    return false;
  }
  for (const rawPattern of allowedHosts) {
    const pattern = String(rawPattern ?? "").trim().toLowerCase().replace(/\.$/, "");
    if (!pattern) continue;
    if (pattern === host) return true;
    if (pattern.startsWith("*.")) {
      const suffix = pattern.slice(2);
      if (suffix && host.endsWith(`.${suffix}`) && host.length > suffix.length + 1) {
        return true;
      }
    }
  }
  return false;
}
function narrowAllowedHosts(vaultAllowedHosts, requestedHosts) {
  const base = normalizeHostList(vaultAllowedHosts);
  const req = normalizeHostList(requestedHosts);
  if (req.length === 0) return base;
  if (base.length === 0) {
    throw new Error(
      "This secret has no allowed_hosts configured in Secret Vault. Configure allowed hosts in the Vault UI before using proxy mode."
    );
  }
  const narrowed = [];
  for (const h of req) {
    if (h.startsWith("*.")) {
      const suffix = h.slice(2);
      const covered = base.some((b) => {
        if (b === h) return true;
        if (b.startsWith("*.")) {
          const bSuffix = b.slice(2);
          return suffix.endsWith(`.${bSuffix}`);
        }
        return false;
      });
      if (!covered) {
        throw new Error(`Requested host pattern "${h}" is not permitted by vault policy [${base.join(", ")}].`);
      }
      narrowed.push(h);
    } else if (isHostAllowed(h, base)) {
      narrowed.push(h);
    } else {
      throw new Error(`Requested host "${h}" is not permitted by vault policy [${base.join(", ")}].`);
    }
  }
  return narrowed;
}

// src/totp.mjs
import crypto from "node:crypto";
var BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function base32Encode(buf) {
  const bytes = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  let bits = 0;
  let value = 0;
  let output = "";
  for (const byte of bytes) {
    value = value << 8 | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[value >>> bits - 5 & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[value << 5 - bits & 31];
  }
  return output;
}
function base32Decode(str) {
  const clean = String(str ?? "").toUpperCase().replace(/[\s=-]+/g, "");
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new Error(`Invalid Base32 character: "${ch}"`);
    }
    value = value << 5 | idx;
    bits += 5;
    if (bits >= 8) {
      out.push(value >>> bits - 8 & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}
function generateTotpSecret(byteLength = 20) {
  return base32Encode(crypto.randomBytes(byteLength));
}
function buildOtpAuthUri({
  secret,
  account = "VaultAdmin",
  issuer = "Antigravity Secret Vault",
  digits = 6,
  period = 30
}) {
  const cleanSecret = String(secret ?? "").toUpperCase().replace(/\s+/g, "");
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`;
  const params = new URLSearchParams({
    secret: cleanSecret,
    issuer,
    algorithm: "SHA1",
    digits: String(digits),
    period: String(period)
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}
function generateHotpCode(secretBase32, counter, digits = 6) {
  const key = base32Decode(secretBase32);
  const counterBuf = Buffer.alloc(8);
  const big = BigInt(counter);
  counterBuf.writeBigUInt64BE(big, 0);
  const hmac = crypto.createHmac("sha1", key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 15;
  const binary = (hmac[offset] & 127) << 24 | (hmac[offset + 1] & 255) << 16 | (hmac[offset + 2] & 255) << 8 | hmac[offset + 3] & 255;
  const otp = binary % 10 ** digits;
  return String(otp).padStart(digits, "0");
}
function getTimeStep(timestampMs = Date.now(), stepSeconds = 30) {
  return Math.floor(timestampMs / 1e3 / stepSeconds);
}
function verifyTotpCode(secretBase32, rawCode, { timestampMs = Date.now(), stepSeconds = 30, digits = 6, window = 1, lastUsedStep = -1 } = {}) {
  const code = String(rawCode ?? "").replace(/[\s-]+/g, "");
  if (!new RegExp(`^\\d{${digits}}$`).test(code)) {
    return { valid: false, matchedStep: -1, reason: "invalid_format" };
  }
  const currentStep = getTimeStep(timestampMs, stepSeconds);
  const codeBuf = Buffer.from(code, "utf8");
  for (let delta = -window; delta <= window; delta++) {
    const candidateStep = currentStep + delta;
    if (candidateStep < 0) continue;
    const expected = generateHotpCode(secretBase32, candidateStep, digits);
    const expectedBuf = Buffer.from(expected, "utf8");
    if (expectedBuf.length === codeBuf.length && crypto.timingSafeEqual(expectedBuf, codeBuf)) {
      if (candidateStep <= lastUsedStep) {
        return { valid: false, matchedStep: candidateStep, reason: "replayed" };
      }
      return { valid: true, matchedStep: candidateStep, reason: "ok" };
    }
  }
  return { valid: false, matchedStep: -1, reason: "mismatch" };
}

// src/vault-store.mjs
var SECRET_NAME_RE = /^[A-Z][A-Z0-9_]{0,127}$/;
var VAULT_VERSION = 2;
var VAULT_CIPHER = "aes-256-gcm";
var ENCRYPTED_PREFIX = "v2:aes-256-gcm:";
var AAD_PREFIX = "antigravity-secret-vault:v2:";
var TOTP_AAD_LABEL = "__TOTP_SECRET__";
var POINTER_DIR = path.join(os.homedir(), ".config", "antigravity-secret-vault");
var POINTER_FILE = path.join(POINTER_DIR, "active-vault-path");
var DEFAULT_DATA_DIR = path.join(POINTER_DIR, "data");
var PLUGIN_DATA_DIR = path.join(os.homedir(), ".gemini", "antigravity", "plugin_data", "secret-vault");
var DEFAULT_MASTER_KEY_FILE = path.join(POINTER_DIR, ".master.key");
function normalizeSecretName(raw) {
  return String(raw ?? "").trim().toUpperCase();
}
function validateSecretName(name) {
  if (!SECRET_NAME_RE.test(name)) {
    throw new Error(
      `Invalid secret name "${name}". Use uppercase letters, digits, and underscores starting with a letter (e.g. GEMINI_API_KEY).`
    );
  }
  return name;
}
function maskSecret(value) {
  const str = String(value ?? "");
  if (!str) return "";
  if (str.length <= 8) return "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022";
  return `${str.slice(0, 4)}\u2022\u2022\u2022\u2022${str.slice(-4)}`;
}
function ensurePrivateDir(dirPath) {
  fs.mkdirSync(dirPath, { recursive: true, mode: 448 });
  try {
    fs.chmodSync(dirPath, 448);
  } catch {
  }
}
function isInsideDir(targetPath, parentDir) {
  const rel = path.relative(path.resolve(parentDir), path.resolve(targetPath));
  return rel === "" || !rel.startsWith("..") && !path.isAbsolute(rel);
}
function deriveKeyFromRawInput(raw) {
  const trimmed = String(raw ?? "").trim();
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return Buffer.from(trimmed, "hex");
  }
  return Buffer.from(
    crypto2.hkdfSync(
      "sha256",
      Buffer.from(trimmed, "utf8"),
      Buffer.from("antigravity-secret-vault:salt:v2", "utf8"),
      Buffer.from("antigravity-secret-vault:master-key:v2", "utf8"),
      32
    )
  );
}
function computeKeyId(keyBuf) {
  return crypto2.createHash("sha256").update(keyBuf).digest("hex").slice(0, 8);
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
  return path.join(path.dirname(absVault), ".vault.key");
}
function loadOrCreateMasterKey(vaultPath, { createIfMissing = true } = {}) {
  if (process.env.SECRET_VAULT_KEY && process.env.SECRET_VAULT_KEY.trim()) {
    return deriveKeyFromRawInput(process.env.SECRET_VAULT_KEY);
  }
  const keyPath = resolveKeyFilePath(vaultPath);
  if (fs.existsSync(keyPath)) {
    const raw = fs.readFileSync(keyPath, "utf8").trim();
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
  const keyBuf = crypto2.randomBytes(32);
  const tmpKeyPath = path.join(keyDir, `.key.${crypto2.randomBytes(6).toString("hex")}.tmp`);
  fs.writeFileSync(tmpKeyPath, `${keyBuf.toString("hex")}
`, { mode: 384 });
  try {
    fs.chmodSync(tmpKeyPath, 384);
  } catch {
  }
  fs.renameSync(tmpKeyPath, keyPath);
  try {
    fs.chmodSync(keyPath, 384);
  } catch {
  }
  return keyBuf;
}
function encryptPayloadWithAad(plaintext, aadLabel, keyBuf) {
  const iv = crypto2.randomBytes(12);
  const cipher = crypto2.createCipheriv(VAULT_CIPHER, keyBuf, iv);
  cipher.setAAD(Buffer.from(`${AAD_PREFIX}${aadLabel}`, "utf8"));
  const ct = Buffer.concat([cipher.update(String(plaintext), "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${ENCRYPTED_PREFIX}${iv.toString("hex")}:${tag.toString("hex")}:${ct.toString("hex")}`;
}
function decryptPayloadWithAad(encryptedPayload, aadLabel, keyBuf) {
  const str = String(encryptedPayload ?? "");
  if (!str.startsWith(ENCRYPTED_PREFIX)) {
    throw new Error(`Unsupported encrypted payload format for ${aadLabel}.`);
  }
  const rest = str.slice(ENCRYPTED_PREFIX.length);
  const parts = rest.split(":");
  if (parts.length !== 3) {
    throw new Error(`Malformed encrypted payload for ${aadLabel}.`);
  }
  const [ivHex, tagHex, ctHex] = parts;
  const iv = Buffer.from(ivHex, "hex");
  const tag = Buffer.from(tagHex, "hex");
  const ct = Buffer.from(ctHex, "hex");
  if (iv.length !== 12 || tag.length !== 16) {
    throw new Error(`Invalid AES-256-GCM parameters for ${aadLabel}.`);
  }
  const decipher = crypto2.createDecipheriv(VAULT_CIPHER, keyBuf, iv);
  decipher.setAAD(Buffer.from(`${AAD_PREFIX}${aadLabel}`, "utf8"));
  decipher.setAuthTag(tag);
  const pt = Buffer.concat([decipher.update(ct), decipher.final()]);
  return pt.toString("utf8");
}
function encryptSecretValue(plaintext, name, keyBuf) {
  const cleanName = validateSecretName(normalizeSecretName(name));
  return encryptPayloadWithAad(plaintext, cleanName, keyBuf);
}
function decryptSecretValue(encryptedPayload, name, keyBuf) {
  const cleanName = validateSecretName(normalizeSecretName(name));
  return decryptPayloadWithAad(encryptedPayload, cleanName, keyBuf);
}
function resolveVaultFile(dataDirArg) {
  const dir = dataDirArg && String(dataDirArg).trim() ? String(dataDirArg).trim() : DEFAULT_DATA_DIR;
  ensurePrivateDir(dir);
  const vaultPath = path.join(dir, "vault.json");
  try {
    ensurePrivateDir(POINTER_DIR);
    fs.writeFileSync(POINTER_FILE, `${vaultPath}
`, { mode: 384 });
    fs.chmodSync(POINTER_FILE, 384);
  } catch {
  }
  return vaultPath;
}
function discoverVaultFile(explicitDataDir) {
  if (explicitDataDir && String(explicitDataDir).trim()) {
    return path.join(String(explicitDataDir).trim(), "vault.json");
  }
  try {
    const pointed = fs.readFileSync(POINTER_FILE, "utf8").trim();
    if (pointed && fs.existsSync(pointed)) return pointed;
  } catch {
  }
  return path.join(DEFAULT_DATA_DIR, "vault.json");
}
function readRawVault(vaultPath) {
  if (!fs.existsSync(vaultPath)) {
    return { version: VAULT_VERSION, cipher: VAULT_CIPHER, keyId: null, security: {}, secrets: {} };
  }
  const text = fs.readFileSync(vaultPath, "utf8");
  if (!text.trim()) {
    return { version: VAULT_VERSION, cipher: VAULT_CIPHER, keyId: null, security: {}, secrets: {} };
  }
  const parsed = JSON.parse(text);
  if (!parsed || typeof parsed !== "object" || typeof parsed.secrets !== "object") {
    return { version: VAULT_VERSION, cipher: VAULT_CIPHER, keyId: null, security: {}, secrets: {} };
  }
  return {
    version: parsed.version || 1,
    cipher: parsed.cipher || null,
    keyId: parsed.keyId || null,
    security: parsed.security && typeof parsed.security === "object" ? parsed.security : {},
    secrets: parsed.secrets
  };
}
function writeRawVault(vaultPath, data) {
  const dir = path.dirname(vaultPath);
  ensurePrivateDir(dir);
  const payload = {
    version: data.version || VAULT_VERSION,
    cipher: data.cipher || VAULT_CIPHER,
    keyId: data.keyId || null,
    ...data.security && Object.keys(data.security).length > 0 ? { security: data.security } : {},
    secrets: data.secrets || {}
  };
  const tmpPath = path.join(dir, `.vault.${crypto2.randomBytes(6).toString("hex")}.tmp`);
  fs.writeFileSync(tmpPath, JSON.stringify(payload, null, 2) + "\n", { mode: 384 });
  try {
    fs.chmodSync(tmpPath, 384);
  } catch {
  }
  fs.renameSync(tmpPath, vaultPath);
  try {
    fs.chmodSync(vaultPath, 384);
  } catch {
  }
}
function buildEncryptedEntry(name, cleanValue, description, updatedAt, keyBuf, allowedHosts = []) {
  const normalizedHosts = normalizeHostList(allowedHosts);
  return {
    encrypted: encryptSecretValue(cleanValue, name, keyBuf),
    masked: maskSecret(cleanValue),
    length: cleanValue.length,
    description: String(description ?? "").trim(),
    allowedHosts: normalizedHosts,
    updatedAt
  };
}
function migrateVaultToEncrypted(vaultPath) {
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
    if (!entry || typeof entry !== "object") continue;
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
          entry.description || "",
          entry.updatedAt || (/* @__PURE__ */ new Date()).toISOString(),
          keyBuf,
          entry.allowedHosts || []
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
      security: data.security || {},
      secrets: nextSecrets
    });
  }
  return {
    migratedCount,
    totalCount: Object.keys(nextSecrets).length,
    alreadyEncrypted: migratedCount === 0 && !needsWrite,
    keyId: data.keyId || keyId
  };
}
function extractEntryMetadata(name, entry) {
  const hasEncrypted = Boolean(entry && typeof entry.encrypted === "string" && entry.encrypted.startsWith(ENCRYPTED_PREFIX));
  const hasPlain = Boolean(entry && typeof entry.value === "string" && entry.value.length > 0);
  if (!hasEncrypted && !hasPlain) return null;
  const allowedHosts = Array.isArray(entry.allowedHosts) ? entry.allowedHosts : [];
  return {
    name,
    description: entry.description || "",
    masked: hasEncrypted ? entry.masked || "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022" : maskSecret(entry.value),
    length: hasEncrypted ? Number(entry.length || 0) : String(entry.value ?? "").length,
    allowedHosts,
    suggestedHosts: suggestAllowedHosts(name),
    updatedAt: entry.updatedAt || null,
    encrypted: hasEncrypted
  };
}
var SecretVaultStore = class {
  constructor(dataDir) {
    this.vaultPath = resolveVaultFile(dataDir);
    if (fs.existsSync(this.vaultPath)) {
      try {
        migrateVaultToEncrypted(this.vaultPath);
      } catch {
      }
    }
  }
  listMetadata() {
    const data = readRawVault(this.vaultPath);
    return Object.entries(data.secrets).map(([name, entry]) => extractEntryMetadata(name, entry)).filter(Boolean).sort((a, b) => a.name.localeCompare(b.name));
  }
  has(rawName) {
    const name = validateSecretName(normalizeSecretName(rawName));
    const data = readRawVault(this.vaultPath);
    const meta = extractEntryMetadata(name, data.secrets[name]);
    if (!meta) {
      return {
        exists: false,
        name,
        masked: null,
        description: "",
        allowedHosts: [],
        suggestedHosts: suggestAllowedHosts(name),
        updatedAt: null,
        encrypted: false
      };
    }
    return {
      exists: true,
      name,
      masked: meta.masked,
      description: meta.description,
      allowedHosts: meta.allowedHosts,
      suggestedHosts: meta.suggestedHosts,
      updatedAt: meta.updatedAt,
      encrypted: meta.encrypted
    };
  }
  getTotpStatus() {
    const data = readRawVault(this.vaultPath);
    const totp = data.security?.totp;
    return {
      enabled: Boolean(totp?.enabled && totp?.encryptedSecret),
      updatedAt: totp?.updatedAt || null
    };
  }
  listPasskeys() {
    const data = readRawVault(this.vaultPath);
    const list = Array.isArray(data.security?.passkeys) ? data.security.passkeys : [];
    return list.map((p) => ({
      credentialId: p.credentialId,
      label: p.label || "Passkey",
      rpId: p.rpId || "",
      signCount: Number(p.signCount || 0),
      createdAt: p.createdAt || null,
      lastUsedAt: p.lastUsedAt || null
    }));
  }
  getPasskeyRecord(credentialId) {
    const data = readRawVault(this.vaultPath);
    const list = Array.isArray(data.security?.passkeys) ? data.security.passkeys : [];
    return list.find((p) => p.credentialId === credentialId) || null;
  }
  addPasskey({ credentialId, label = "Phone Passkey", publicKeyPem, rpId, signCount = 0 }) {
    const data = readRawVault(this.vaultPath);
    const keyBuf = loadOrCreateMasterKey(this.vaultPath, { createIfMissing: true });
    const keyId = data.keyId || computeKeyId(keyBuf);
    const existing = Array.isArray(data.security?.passkeys) ? data.security.passkeys : [];
    const filtered = existing.filter((p) => p.credentialId !== credentialId);
    const now = (/* @__PURE__ */ new Date()).toISOString();
    filtered.push({
      credentialId,
      label: String(label || "Phone Passkey").trim().slice(0, 64),
      publicKeyPem,
      rpId,
      signCount: Number(signCount || 0),
      createdAt: now,
      lastUsedAt: null
    });
    writeRawVault(this.vaultPath, {
      version: VAULT_VERSION,
      cipher: VAULT_CIPHER,
      keyId,
      security: {
        ...data.security || {},
        passkeys: filtered
      },
      secrets: data.secrets
    });
    return { ok: true, credentialId, label, rpId, createdAt: now };
  }
  updatePasskeyUsage(credentialId, nextSignCount) {
    const data = readRawVault(this.vaultPath);
    const list = Array.isArray(data.security?.passkeys) ? data.security.passkeys : [];
    let changed = false;
    const now = (/* @__PURE__ */ new Date()).toISOString();
    const updated = list.map((p) => {
      if (p.credentialId !== credentialId) return p;
      changed = true;
      return { ...p, signCount: Number(nextSignCount || 0), lastUsedAt: now };
    });
    if (changed) {
      writeRawVault(this.vaultPath, {
        version: data.version || VAULT_VERSION,
        cipher: data.cipher || VAULT_CIPHER,
        keyId: data.keyId || null,
        security: {
          ...data.security || {},
          passkeys: updated
        },
        secrets: data.secrets
      });
    }
  }
  removePasskey(credentialId) {
    const data = readRawVault(this.vaultPath);
    const list = Array.isArray(data.security?.passkeys) ? data.security.passkeys : [];
    const next = list.filter((p) => p.credentialId !== credentialId);
    const deleted = next.length !== list.length;
    if (deleted) {
      writeRawVault(this.vaultPath, {
        version: data.version || VAULT_VERSION,
        cipher: data.cipher || VAULT_CIPHER,
        keyId: data.keyId || null,
        security: {
          ...data.security || {},
          passkeys: next
        },
        secrets: data.secrets
      });
    }
    return { ok: true, credentialId, deleted };
  }
  createTotpSetup(account = "VaultAdmin") {
    const secretBase32 = generateTotpSecret();
    const otpauthUri = buildOtpAuthUri({ secret: secretBase32, account });
    return { secretBase32, otpauthUri };
  }
  enableTotp(secretBase32, verificationCode, { timestampMs = Date.now() } = {}) {
    const cleanSecret = String(secretBase32 ?? "").trim().toUpperCase().replace(/\s+/g, "");
    if (!cleanSecret) {
      throw new Error("TOTP setup secret is required.");
    }
    const check = verifyTotpCode(cleanSecret, verificationCode, { timestampMs, lastUsedStep: -1 });
    if (!check.valid) {
      throw new Error("Invalid 6-digit 2FA verification code. Check your authenticator clock and try again.");
    }
    const keyBuf = loadOrCreateMasterKey(this.vaultPath, { createIfMissing: true });
    const keyId = computeKeyId(keyBuf);
    const data = readRawVault(this.vaultPath);
    if (data.keyId && data.keyId !== keyId) {
      throw new Error(`Secret Vault master key mismatch (expected keyId ${data.keyId}, got ${keyId}).`);
    }
    const updatedAt = (/* @__PURE__ */ new Date()).toISOString();
    const nextSecurity = {
      ...data.security || {},
      totp: {
        enabled: true,
        encryptedSecret: encryptPayloadWithAad(cleanSecret, TOTP_AAD_LABEL, keyBuf),
        lastUsedStep: check.matchedStep,
        updatedAt
      }
    };
    writeRawVault(this.vaultPath, {
      version: VAULT_VERSION,
      cipher: VAULT_CIPHER,
      keyId: data.keyId || keyId,
      security: nextSecurity,
      secrets: data.secrets
    });
    return { ok: true, enabled: true, updatedAt };
  }
  verifyTotp(code, { timestampMs = Date.now() } = {}) {
    const data = readRawVault(this.vaultPath);
    const totp = data.security?.totp;
    if (!totp?.enabled || !totp?.encryptedSecret) {
      return { valid: true, enabled: false, reason: "totp_not_enabled" };
    }
    const keyBuf = loadOrCreateMasterKey(this.vaultPath, { createIfMissing: false });
    if (data.keyId && data.keyId !== computeKeyId(keyBuf)) {
      throw new Error(
        `Secret Vault master key mismatch (expected keyId ${data.keyId}, got ${computeKeyId(keyBuf)}).`
      );
    }
    const secretBase32 = decryptPayloadWithAad(totp.encryptedSecret, TOTP_AAD_LABEL, keyBuf);
    const check = verifyTotpCode(secretBase32, code, {
      timestampMs,
      lastUsedStep: Number.isInteger(totp.lastUsedStep) ? totp.lastUsedStep : -1
    });
    if (!check.valid) {
      return { valid: false, enabled: true, reason: check.reason };
    }
    const nextSecurity = {
      ...data.security || {},
      totp: {
        ...totp,
        lastUsedStep: check.matchedStep
      }
    };
    writeRawVault(this.vaultPath, {
      version: data.version || VAULT_VERSION,
      cipher: data.cipher || VAULT_CIPHER,
      keyId: data.keyId || null,
      security: nextSecurity,
      secrets: data.secrets
    });
    return { valid: true, enabled: true, matchedStep: check.matchedStep, reason: "ok" };
  }
  requireTotpIfEnabled(code, { timestampMs = Date.now() } = {}) {
    const status = this.getTotpStatus();
    if (!status.enabled) return { verified: true, enabled: false };
    if (!code || !String(code).trim()) {
      throw new Error("2FA verification code required. Enter your 6-digit authenticator code.");
    }
    const res = this.verifyTotp(code, { timestampMs });
    if (!res.valid) {
      if (res.reason === "replayed") {
        throw new Error("That 2FA code was already used. Wait for the next 6-digit code.");
      }
      throw new Error("Invalid 6-digit 2FA code.");
    }
    return { verified: true, enabled: true };
  }
  disableTotp(code, { timestampMs = Date.now() } = {}) {
    const status = this.getTotpStatus();
    if (!status.enabled) return { ok: true, enabled: false };
    this.requireTotpIfEnabled(code, { timestampMs });
    const data = readRawVault(this.vaultPath);
    const nextSecurity = { ...data.security || {} };
    delete nextSecurity.totp;
    writeRawVault(this.vaultPath, {
      version: data.version || VAULT_VERSION,
      cipher: data.cipher || VAULT_CIPHER,
      keyId: data.keyId || null,
      security: nextSecurity,
      secrets: data.secrets
    });
    return { ok: true, enabled: false };
  }
  save(rawName, value, description = "", options = {}) {
    const name = validateSecretName(normalizeSecretName(rawName));
    const cleanValue = String(value ?? "").trim();
    if (!cleanValue) {
      throw new Error("Secret value cannot be empty.");
    }
    if (options.requireTotp !== false) {
      this.requireTotpIfEnabled(options.totpCode);
    }
    const keyBuf = loadOrCreateMasterKey(this.vaultPath, { createIfMissing: true });
    const keyId = computeKeyId(keyBuf);
    const data = readRawVault(this.vaultPath);
    if (data.keyId && data.keyId !== keyId) {
      throw new Error(
        `Secret Vault master key mismatch (expected keyId ${data.keyId}, got ${keyId}).`
      );
    }
    const nextSecrets = {};
    for (const [k, existing] of Object.entries(data.secrets)) {
      if (!existing || typeof existing !== "object") continue;
      if (existing.encrypted && !existing.value) {
        nextSecrets[k] = existing;
      } else if (existing.value) {
        const cleanK = validateSecretName(normalizeSecretName(k));
        nextSecrets[cleanK] = buildEncryptedEntry(
          cleanK,
          String(existing.value).trim(),
          existing.description || "",
          existing.updatedAt || (/* @__PURE__ */ new Date()).toISOString(),
          keyBuf,
          existing.allowedHosts || []
        );
      }
    }
    const prevEntry = nextSecrets[name];
    const allowedHosts = options.allowedHosts !== void 0 ? normalizeHostList(options.allowedHosts) : Array.isArray(prevEntry?.allowedHosts) ? prevEntry.allowedHosts : [];
    const updatedAt = (/* @__PURE__ */ new Date()).toISOString();
    nextSecrets[name] = buildEncryptedEntry(name, cleanValue, description, updatedAt, keyBuf, allowedHosts);
    writeRawVault(this.vaultPath, {
      version: VAULT_VERSION,
      cipher: VAULT_CIPHER,
      keyId,
      security: data.security || {},
      secrets: nextSecrets
    });
    return {
      ok: true,
      name,
      masked: nextSecrets[name].masked,
      description: nextSecrets[name].description,
      allowedHosts: nextSecrets[name].allowedHosts,
      updatedAt,
      encrypted: true
    };
  }
  updatePolicy(rawName, { allowedHosts, description, totpCode, requireTotp = true } = {}) {
    const name = validateSecretName(normalizeSecretName(rawName));
    if (requireTotp) {
      this.requireTotpIfEnabled(totpCode);
    }
    const data = readRawVault(this.vaultPath);
    const existing = data.secrets[name];
    if (!existing) {
      throw new Error(`Secret ${name} not found in Secret Vault.`);
    }
    const nextHosts = allowedHosts !== void 0 ? normalizeHostList(allowedHosts) : existing.allowedHosts || [];
    const nextDesc = description !== void 0 ? String(description ?? "").trim() : existing.description || "";
    const updatedAt = (/* @__PURE__ */ new Date()).toISOString();
    data.secrets[name] = {
      ...existing,
      allowedHosts: nextHosts,
      description: nextDesc,
      updatedAt
    };
    writeRawVault(this.vaultPath, {
      version: data.version || VAULT_VERSION,
      cipher: data.cipher || VAULT_CIPHER,
      keyId: data.keyId || null,
      security: data.security || {},
      secrets: data.secrets
    });
    return {
      ok: true,
      name,
      masked: existing.masked || "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022",
      description: nextDesc,
      allowedHosts: nextHosts,
      updatedAt
    };
  }
  remove(rawName, { totpCode, requireTotp = true } = {}) {
    const name = validateSecretName(normalizeSecretName(rawName));
    if (requireTotp) {
      this.requireTotpIfEnabled(totpCode);
    }
    const data = readRawVault(this.vaultPath);
    const existed = Object.prototype.hasOwnProperty.call(data.secrets, name);
    if (existed) {
      delete data.secrets[name];
      writeRawVault(this.vaultPath, {
        version: data.version || VAULT_VERSION,
        cipher: data.cipher || VAULT_CIPHER,
        keyId: data.keyId || null,
        security: data.security || {},
        secrets: data.secrets
      });
    }
    return { ok: true, name, deleted: existed };
  }
};
function loadSecretsWithPolicy(vaultPath, names) {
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
    let value = null;
    if (entry.encrypted) {
      if (!keyBuf) {
        keyBuf = loadOrCreateMasterKey(vaultPath, { createIfMissing: false });
        if (data.keyId && data.keyId !== computeKeyId(keyBuf)) {
          throw new Error(
            `Secret Vault master key mismatch (expected keyId ${data.keyId}, got ${computeKeyId(keyBuf)}).`
          );
        }
      }
      value = decryptSecretValue(entry.encrypted, name, keyBuf);
    } else if (entry.value) {
      value = entry.value;
    } else {
      missing.push(name);
      continue;
    }
    result[name] = {
      name,
      value,
      masked: entry.masked || maskSecret(value),
      description: entry.description || "",
      allowedHosts: Array.isArray(entry.allowedHosts) ? entry.allowedHosts : []
    };
  }
  if (missing.length > 0) {
    throw new Error(`Missing secret(s) in Secret Vault: ${missing.join(", ")}`);
  }
  return result;
}
function loadSecretsForExec(vaultPath, names) {
  const loaded = loadSecretsWithPolicy(vaultPath, names);
  const result = {};
  for (const [k, v] of Object.entries(loaded)) {
    result[k] = v.value;
  }
  return result;
}

// src/ca.mjs
var MAX_CERT_CACHE = 256;
function chmodSafe(filePath, mode) {
  try {
    fs2.chmodSync(filePath, mode);
  } catch {
  }
}
var LocalCertificateAuthority = class {
  constructor(caDir) {
    this.caDir = caDir;
    this.caKeyPath = path2.join(caDir, "ca.key");
    this.caCertPath = path2.join(caDir, "ca.crt");
    this.caSerialPath = path2.join(caDir, "ca.srl");
    this._leafCache = /* @__PURE__ */ new Map();
    this._ensureCa();
  }
  _ensureCa() {
    ensurePrivateDir(this.caDir);
    if (fs2.existsSync(this.caKeyPath) && fs2.existsSync(this.caCertPath)) {
      chmodSafe(this.caKeyPath, 384);
      chmodSafe(this.caCertPath, 420);
      return;
    }
    const tmpKey = path2.join(this.caDir, `.ca.${crypto3.randomBytes(6).toString("hex")}.key`);
    const tmpCert = path2.join(this.caDir, `.ca.${crypto3.randomBytes(6).toString("hex")}.crt`);
    try {
      execFileSync(
        "openssl",
        [
          "req",
          "-x509",
          "-newkey",
          "rsa:2048",
          "-nodes",
          "-sha256",
          "-days",
          "3650",
          "-subj",
          "/CN=Antigravity Secret Vault Local Proxy CA/O=Antigravity Secret Vault",
          "-addext",
          "basicConstraints=critical,CA:TRUE,pathlen:0",
          "-addext",
          "keyUsage=critical,keyCertSign,cRLSign",
          "-keyout",
          tmpKey,
          "-out",
          tmpCert
        ],
        { stdio: "pipe" }
      );
      chmodSafe(tmpKey, 384);
      chmodSafe(tmpCert, 420);
      fs2.renameSync(tmpKey, this.caKeyPath);
      fs2.renameSync(tmpCert, this.caCertPath);
    } finally {
      if (fs2.existsSync(tmpKey)) fs2.rmSync(tmpKey, { force: true });
      if (fs2.existsSync(tmpCert)) fs2.rmSync(tmpCert, { force: true });
    }
  }
  getCaCertPem() {
    return fs2.readFileSync(this.caCertPath, "utf8");
  }
  getLeafCertForHost(rawHost) {
    const host = String(rawHost ?? "").trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
    if (!host) {
      throw new Error("Cannot issue leaf certificate for empty host.");
    }
    const cached = this._leafCache.get(host);
    if (cached && cached.expiresAt > Date.now() + 6e4) {
      return cached;
    }
    const tmpDir = fs2.mkdtempSync(path2.join(os2.tmpdir(), "sv-leaf-"));
    try {
      const leafKeyPath = path2.join(tmpDir, "leaf.key");
      const leafCsrPath = path2.join(tmpDir, "leaf.csr");
      const leafCertPath = path2.join(tmpDir, "leaf.crt");
      const extPath = path2.join(tmpDir, "ext.cnf");
      const ipVersion = net.isIP(host);
      const sanLine = ipVersion > 0 ? `IP:${host}` : `DNS:${host}`;
      const cn = host.length <= 64 ? host : host.slice(0, 64);
      fs2.writeFileSync(
        extPath,
        [
          "basicConstraints=CA:FALSE",
          "keyUsage=critical,digitalSignature,keyEncipherment",
          "extendedKeyUsage=serverAuth",
          `subjectAltName=${sanLine}`,
          ""
        ].join("\n"),
        { mode: 384 }
      );
      execFileSync(
        "openssl",
        [
          "req",
          "-new",
          "-newkey",
          "rsa:2048",
          "-nodes",
          "-keyout",
          leafKeyPath,
          "-out",
          leafCsrPath,
          "-subj",
          `/CN=${cn}`
        ],
        { stdio: "pipe" }
      );
      const signArgs = [
        "x509",
        "-req",
        "-in",
        leafCsrPath,
        "-CA",
        this.caCertPath,
        "-CAkey",
        this.caKeyPath,
        "-CAserial",
        this.caSerialPath,
        "-CAcreateserial",
        "-out",
        leafCertPath,
        "-days",
        "7",
        "-sha256",
        "-extfile",
        extPath
      ];
      execFileSync("openssl", signArgs, { stdio: "pipe" });
      const entry = {
        key: fs2.readFileSync(leafKeyPath, "utf8"),
        cert: fs2.readFileSync(leafCertPath, "utf8"),
        expiresAt: Date.now() + 6 * 24 * 60 * 60 * 1e3
      };
      if (this._leafCache.size >= MAX_CERT_CACHE) {
        const oldestKey = this._leafCache.keys().next().value;
        this._leafCache.delete(oldestKey);
      }
      this._leafCache.set(host, entry);
      return entry;
    } finally {
      fs2.rmSync(tmpDir, { recursive: true, force: true });
    }
  }
};

// src/sudo-policy.mjs
var HARD_DENY_PATTERNS = [
  /\/var\/lib\/secret-vault/i,
  /\.master\.key/i,
  /daemon\.env/i,
  /\/etc\/sudoers/i,
  /\bvisudo\b/i,
  /\/etc\/pam\.d/i,
  /\/etc\/shadow/i,
  /vuos-nopasswd/i,
  /pam-passkey-sudo/i
];
var HIGH_RISK_PATTERNS = [
  /\b(bash|sh|zsh|fish|dash|su|login)\b/i,
  /\b(rm\s+-rf|dd\s+|mkfs|fdisk|parted|chmod\s+777|chown\s+root)\b/i,
  /\b(useradd|usermod|passwd|chpasswd)\b/i,
  /\/usr\/local\/lib\/antigravity-secret-vault/i,
  /\bsystemctl\s+(stop|disable|mask)\s+secret-vaultd\b/i
];
function evaluateSudoCommandPolicy(command) {
  const cmd = String(command ?? "").trim();
  if (!cmd) {
    return { allowed: false, hardBlocked: true, highRisk: true, reason: "Empty command is not permitted." };
  }
  for (const re of HARD_DENY_PATTERNS) {
    if (re.test(cmd)) {
      return {
        allowed: false,
        hardBlocked: true,
        highRisk: true,
        reason: `Hard-blocked by Secret Vault anti-tamper policy (matched ${re.source}). Use manual terminal password instead.`
      };
    }
  }
  let highRisk = false;
  for (const re of HIGH_RISK_PATTERNS) {
    if (re.test(cmd)) {
      highRisk = true;
      break;
    }
  }
  return {
    allowed: true,
    hardBlocked: false,
    highRisk,
    reason: null
  };
}

// src/webauthn.mjs
import crypto4 from "node:crypto";
function base64UrlEncode(buf) {
  return Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function base64UrlDecode(str) {
  const clean = String(str ?? "").replace(/-/g, "+").replace(/_/g, "/");
  const pad = clean.length % 4 === 0 ? "" : "=".repeat(4 - clean.length % 4);
  return Buffer.from(clean + pad, "base64");
}
function generateChallenge(byteLength = 32) {
  return base64UrlEncode(crypto4.randomBytes(byteLength));
}
function sha256(buf) {
  return crypto4.createHash("sha256").update(buf).digest();
}
function parseAuthenticatorData(authDataBuf) {
  if (!Buffer.isBuffer(authDataBuf) || authDataBuf.length < 37) {
    throw new Error("Invalid WebAuthn authenticatorData (too short).");
  }
  const rpIdHash = authDataBuf.subarray(0, 32);
  const flags = authDataBuf[32];
  const signCount = authDataBuf.readUInt32BE(33);
  return {
    rpIdHash,
    flags,
    userPresent: Boolean(flags & 1),
    userVerified: Boolean(flags & 4),
    attestedCredentialData: Boolean(flags & 64),
    signCount
  };
}
function verifyPasskeyRegistration({
  credentialId,
  clientDataJSON,
  authenticatorData,
  publicKeySpki,
  publicKeyAlgorithm = -7,
  expectedChallenge,
  expectedOrigin,
  expectedRpId,
  requireUserVerification = true
}) {
  if (!credentialId || !clientDataJSON || !authenticatorData || !publicKeySpki) {
    throw new Error("Incomplete WebAuthn registration payload.");
  }
  if (Number(publicKeyAlgorithm) !== -7) {
    throw new Error(`Unsupported Passkey algorithm (${publicKeyAlgorithm}). Only ES256 (-7) is supported.`);
  }
  const clientDataRaw = base64UrlDecode(clientDataJSON);
  let clientData;
  try {
    clientData = JSON.parse(clientDataRaw.toString("utf8"));
  } catch {
    throw new Error("Malformed WebAuthn clientDataJSON.");
  }
  if (clientData.type !== "webauthn.create") {
    throw new Error(`Unexpected WebAuthn type "${clientData.type}".`);
  }
  if (clientData.challenge !== expectedChallenge) {
    throw new Error("WebAuthn registration challenge mismatch.");
  }
  if (clientData.origin !== expectedOrigin) {
    throw new Error(`WebAuthn origin mismatch (expected ${expectedOrigin}, got ${clientData.origin}).`);
  }
  const authDataBuf = base64UrlDecode(authenticatorData);
  const parsed = parseAuthenticatorData(authDataBuf);
  const expectedRpHash = sha256(Buffer.from(expectedRpId, "utf8"));
  if (!crypto4.timingSafeEqual(parsed.rpIdHash, expectedRpHash)) {
    throw new Error(`WebAuthn rpIdHash mismatch for rpId "${expectedRpId}".`);
  }
  if (!parsed.userPresent) {
    throw new Error("WebAuthn user presence (UP) flag was not set.");
  }
  if (requireUserVerification && !parsed.userVerified) {
    throw new Error("WebAuthn user verification (biometric/PIN UV flag) is required.");
  }
  const spkiBuf = base64UrlDecode(publicKeySpki);
  const keyObj = crypto4.createPublicKey({ key: spkiBuf, format: "der", type: "spki" });
  if (keyObj.asymmetricKeyType !== "ec") {
    throw new Error(`Expected EC public key for ES256, got ${keyObj.asymmetricKeyType}.`);
  }
  const publicKeyPem = keyObj.export({ format: "pem", type: "spki" }).toString();
  return {
    credentialId: String(credentialId),
    publicKeyPem,
    rpId: expectedRpId,
    signCount: parsed.signCount
  };
}
function verifyPasskeyAuthentication({
  credentialId,
  clientDataJSON,
  authenticatorData,
  signature,
  storedPasskey,
  expectedChallenge,
  expectedOrigin,
  expectedRpId,
  requireUserVerification = true
}) {
  if (!credentialId || !clientDataJSON || !authenticatorData || !signature) {
    throw new Error("Incomplete WebAuthn authentication payload.");
  }
  if (!storedPasskey || storedPasskey.credentialId !== credentialId) {
    throw new Error("Unknown Passkey credential ID.");
  }
  const clientDataRaw = base64UrlDecode(clientDataJSON);
  let clientData;
  try {
    clientData = JSON.parse(clientDataRaw.toString("utf8"));
  } catch {
    throw new Error("Malformed WebAuthn clientDataJSON.");
  }
  if (clientData.type !== "webauthn.get") {
    throw new Error(`Unexpected WebAuthn type "${clientData.type}".`);
  }
  if (clientData.challenge !== expectedChallenge) {
    throw new Error("WebAuthn authentication challenge mismatch.");
  }
  if (clientData.origin !== expectedOrigin) {
    throw new Error(`WebAuthn origin mismatch (expected ${expectedOrigin}, got ${clientData.origin}).`);
  }
  const authDataBuf = base64UrlDecode(authenticatorData);
  const parsed = parseAuthenticatorData(authDataBuf);
  const expectedRpHash = sha256(Buffer.from(expectedRpId, "utf8"));
  if (!crypto4.timingSafeEqual(parsed.rpIdHash, expectedRpHash)) {
    throw new Error(`WebAuthn rpIdHash mismatch for rpId "${expectedRpId}".`);
  }
  if (!parsed.userPresent) {
    throw new Error("WebAuthn user presence (UP) flag was not set.");
  }
  if (requireUserVerification && !parsed.userVerified) {
    throw new Error("WebAuthn biometric/PIN verification (UV flag) is required.");
  }
  const prevCount = Number(storedPasskey.signCount || 0);
  if ((prevCount > 0 || parsed.signCount > 0) && parsed.signCount <= prevCount) {
    throw new Error("WebAuthn signature counter regression detected (possible cloned authenticator).");
  }
  const clientDataHash = sha256(clientDataRaw);
  const signedData = Buffer.concat([authDataBuf, clientDataHash]);
  const sigBuf = base64UrlDecode(signature);
  const ok = crypto4.verify("sha256", signedData, storedPasskey.publicKeyPem, sigBuf);
  if (!ok) {
    throw new Error("WebAuthn Passkey cryptographic signature verification failed.");
  }
  return {
    verified: true,
    credentialId,
    nextSignCount: parsed.signCount
  };
}

// src/proxy-daemon.mjs
var PLACEHOLDER_PREFIX = "sv_tok_";
var PLACEHOLDER_RE = /sv_tok_[a-f0-9]{24}/g;
var MAX_AUDIT_ENTRIES = 500;
var MAX_REQUEST_BODY_BYTES = 25 * 1024 * 1024;
function readStreamToBuffer(stream, maxBytes = MAX_REQUEST_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    stream.on("data", (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error(`Request body exceeded max size (${maxBytes} bytes).`));
        stream.destroy();
        return;
      }
      chunks.push(chunk);
    });
    stream.on("end", () => resolve(Buffer.concat(chunks)));
    stream.on("error", reject);
  });
}
function readJsonBody(req) {
  return readStreamToBuffer(req, 1024 * 1024).then((buf) => {
    const text = buf.toString("utf8").trim();
    if (!text) return {};
    return JSON.parse(text);
  });
}
function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(body),
    "cache-control": "no-store"
  });
  res.end(body);
}
function scrubString(str, secretValues) {
  let out = str;
  for (const val of secretValues) {
    if (val && val.length >= 4 && out.includes(val)) {
      out = out.split(val).join("[REDACTED_SECRET]");
    }
  }
  return out;
}
function scrubBuffer(buf, secretValues) {
  if (!buf || buf.length === 0 || secretValues.length === 0) return buf;
  let found = false;
  for (const val of secretValues) {
    if (val && val.length >= 4 && buf.includes(Buffer.from(val, "utf8"))) {
      found = true;
      break;
    }
  }
  if (!found) return buf;
  return Buffer.from(scrubString(buf.toString("utf8"), secretValues), "utf8");
}
function sanitizeForwardHeaders(rawHeaders, hostHeader, bodyLength) {
  const hopByHop = /* @__PURE__ */ new Set([
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade"
  ]);
  const out = {};
  for (const [k, v] of Object.entries(rawHeaders || {})) {
    const lower = k.toLowerCase();
    if (hopByHop.has(lower)) continue;
    if (lower === "content-length") continue;
    out[lower] = v;
  }
  if (hostHeader) {
    out.host = hostHeader;
  }
  if (bodyLength !== void 0 && bodyLength !== null) {
    out["content-length"] = String(bodyLength);
  }
  return out;
}
var SecretVaultProxyDaemon = class {
  constructor(options = {}) {
    this.dataDir = options.dataDir || "";
    this.store = options.store || new SecretVaultStore(this.dataDir);
    this.vaultPath = this.store.vaultPath;
    this.caDir = options.caDir || path3.join(path3.dirname(this.vaultPath), "ca");
    this.ca = new LocalCertificateAuthority(this.caDir);
    this.proxyHost = options.proxyHost || "127.0.0.1";
    this.proxyPort = options.proxyPort ?? 0;
    this.controlHost = options.controlHost || "127.0.0.1";
    this.controlPort = options.controlPort ?? null;
    this.controlSocketPath = options.controlSocketPath || null;
    this.adminToken = options.adminToken || null;
    this.blockExfil = options.blockExfil !== false;
    this.defaultTtlSeconds = Number(options.defaultTtlSeconds || 900);
    this.upstreamCaCert = options.upstreamCaCert || null;
    this.upstreamRejectUnauthorized = options.upstreamRejectUnauthorized !== false;
    this._leasesById = /* @__PURE__ */ new Map();
    this._leaseIdByPlaceholder = /* @__PURE__ */ new Map();
    this._secretByLeaseId = /* @__PURE__ */ new Map();
    this._auditLog = [];
    this._passkeyChallenges = /* @__PURE__ */ new Map();
    this._enrollTokens = /* @__PURE__ */ new Map();
    this._adminSessions = /* @__PURE__ */ new Map();
    this._approvals = /* @__PURE__ */ new Map();
    this._approvalEvents = new EventEmitter();
    this._approvalEvents.setMaxListeners(100);
    this._sseClients = /* @__PURE__ */ new Set();
    this._proxyServer = null;
    this._mitmHttpServer = null;
    this._controlServer = null;
  }
  _recordAudit(event) {
    const entry = {
      id: crypto5.randomBytes(6).toString("hex"),
      timestamp: (/* @__PURE__ */ new Date()).toISOString(),
      ...event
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
        maxUses: lease.maxUses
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
      throw new Error("At least one secret name is required to issue a lease.");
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
      const leaseId = `lease_${crypto5.randomBytes(6).toString("hex")}`;
      const placeholder = `${PLACEHOLDER_PREFIX}${crypto5.randomBytes(12).toString("hex")}`;
      const now = Date.now();
      const expiresAt = now + ttl * 1e3;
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
        maxUses: maxUses != null ? Number(maxUses) : null
      };
      this._leasesById.set(leaseId, lease);
      this._leaseIdByPlaceholder.set(placeholder, leaseId);
      this._secretByLeaseId.set(leaseId, item.value);
      this._recordAudit({
        action: "LEASE_ISSUED",
        leaseId,
        secretName: name,
        allowedHosts: effectiveHosts,
        ttlSeconds: ttl
      });
      issued.push({
        leaseId,
        secretName: name,
        masked: item.masked,
        placeholder,
        allowedHosts: effectiveHosts,
        expiresAt: new Date(expiresAt).toISOString()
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
      action: "LEASE_REVOKED",
      leaseId,
      secretName: lease.secretName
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
    this._recordAudit({ action: "LEASES_REVOKED_ALL", count });
    return { ok: true, revokedCount: count };
  }
  _collectPlaceholders(urlPath, headers, bodyBuf) {
    const found = /* @__PURE__ */ new Set();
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
      } else if (val !== void 0) {
        scanText(String(val));
      }
    }
    if (bodyBuf && bodyBuf.length > 0 && bodyBuf.includes(Buffer.from(PLACEHOLDER_PREFIX, "ascii"))) {
      scanText(bodyBuf.toString("utf8"));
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
        swappedSecrets: []
      };
    }
    const now = Date.now();
    const swaps = /* @__PURE__ */ new Map();
    const swappedSecrets = [];
    const normalizedHost = normalizeTargetHost(targetHost);
    for (const ph of placeholders) {
      const leaseId = this._leaseIdByPlaceholder.get(ph);
      const lease = leaseId ? this._leasesById.get(leaseId) : null;
      if (!lease) {
        this._recordAudit({
          action: "UNKNOWN_PLACEHOLDER",
          targetHost: normalizedHost,
          method,
          path: urlPath.split("?")[0]
        });
        return {
          blocked: true,
          statusCode: 403,
          reason: "Unknown or invalidated Secret Vault placeholder token.",
          targetHost: normalizedHost
        };
      }
      if (lease.revoked) {
        this._recordAudit({
          action: "REVOKED_LEASE",
          leaseId: lease.leaseId,
          secretName: lease.secretName,
          targetHost: normalizedHost,
          method,
          path: urlPath.split("?")[0]
        });
        return {
          blocked: true,
          statusCode: 403,
          reason: `Lease for ${lease.secretName} has been revoked.`,
          secretName: lease.secretName,
          targetHost: normalizedHost
        };
      }
      if (lease.expiresAt <= now) {
        this._secretByLeaseId.delete(lease.leaseId);
        this._recordAudit({
          action: "EXPIRED_LEASE",
          leaseId: lease.leaseId,
          secretName: lease.secretName,
          targetHost: normalizedHost,
          method,
          path: urlPath.split("?")[0]
        });
        return {
          blocked: true,
          statusCode: 403,
          reason: `Lease for ${lease.secretName} has expired.`,
          secretName: lease.secretName,
          targetHost: normalizedHost
        };
      }
      if (lease.maxUses != null && lease.uses >= lease.maxUses) {
        this._secretByLeaseId.delete(lease.leaseId);
        this._recordAudit({
          action: "MAX_USES_EXCEEDED",
          leaseId: lease.leaseId,
          secretName: lease.secretName,
          targetHost: normalizedHost,
          method,
          path: urlPath.split("?")[0]
        });
        return {
          blocked: true,
          statusCode: 403,
          reason: `Lease for ${lease.secretName} exceeded its max use count.`,
          secretName: lease.secretName,
          targetHost: normalizedHost
        };
      }
      if (!isHostAllowed(normalizedHost, lease.allowedHosts)) {
        this._recordAudit({
          action: "BLOCKED_EXFIL",
          leaseId: lease.leaseId,
          secretName: lease.secretName,
          targetHost: normalizedHost,
          allowedHosts: lease.allowedHosts,
          method,
          path: urlPath.split("?")[0]
        });
        if (this.blockExfil) {
          return {
            blocked: true,
            statusCode: 403,
            reason: `Secret Vault blocked exfiltration of ${lease.secretName} to unauthorized host "${normalizedHost}". Allowed hosts: [${lease.allowedHosts.join(", ")}].`,
            secretName: lease.secretName,
            targetHost: normalizedHost,
            allowedHosts: lease.allowedHosts
          };
        }
        continue;
      }
      const realValue = this._secretByLeaseId.get(lease.leaseId);
      if (!realValue) {
        return {
          blocked: true,
          statusCode: 403,
          reason: `Lease credential for ${lease.secretName} is no longer available.`,
          secretName: lease.secretName,
          targetHost: normalizedHost
        };
      }
      lease.uses += 1;
      swaps.set(ph, realValue);
      swappedSecrets.push(realValue);
      this._recordAudit({
        action: "ALLOWED_SWAP",
        leaseId: lease.leaseId,
        secretName: lease.secretName,
        targetHost: normalizedHost,
        method,
        path: urlPath.split("?")[0]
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
      } else if (v !== void 0) {
        nextHeaders[k] = replaceAll(String(v));
      }
    }
    let nextBody = bodyBuf;
    if (bodyBuf && bodyBuf.length > 0 && bodyBuf.includes(Buffer.from(PLACEHOLDER_PREFIX, "ascii"))) {
      nextBody = Buffer.from(replaceAll(bodyBuf.toString("utf8")), "utf8");
    }
    return {
      blocked: false,
      urlPath: nextUrlPath,
      headers: nextHeaders,
      bodyBuf: nextBody,
      swappedSecrets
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
    let urlPath = req.url || "/";
    if (protocol === "http:" && (urlPath.startsWith("http://") || urlPath.startsWith("https://"))) {
      try {
        const parsed = new URL(urlPath);
        urlPath = `${parsed.pathname}${parsed.search}`;
      } catch {
        sendJson(res, 400, { error: "Invalid proxy request URL." });
        return;
      }
    }
    const evaluation = this._evaluateAndSwap({
      targetHost,
      method: req.method || "GET",
      urlPath,
      headers: req.headers,
      bodyBuf
    });
    if (evaluation.blocked) {
      sendJson(res, evaluation.statusCode || 403, {
        error: evaluation.reason,
        secretName: evaluation.secretName || null,
        targetHost: evaluation.targetHost || targetHost,
        allowedHosts: evaluation.allowedHosts || null
      });
      return;
    }
    const defaultPort = protocol === "https:" ? 443 : 80;
    const hostHeader = targetPort && targetPort !== defaultPort ? `${targetHost}:${targetPort}` : targetHost;
    const forwardHeaders = sanitizeForwardHeaders(
      evaluation.headers,
      hostHeader,
      evaluation.bodyBuf.length > 0 || ["POST", "PUT", "PATCH"].includes((req.method || "").toUpperCase()) ? evaluation.bodyBuf.length : void 0
    );
    const transport = protocol === "https:" ? https : http;
    const reqOpts = {
      hostname: targetHost,
      port: targetPort || defaultPort,
      method: req.method || "GET",
      path: evaluation.urlPath,
      headers: forwardHeaders
    };
    if (protocol === "https:") {
      reqOpts.rejectUnauthorized = this.upstreamRejectUnauthorized;
      if (this.upstreamCaCert) {
        reqOpts.ca = this.upstreamCaCert;
      }
    }
    const upstreamReq = transport.request(reqOpts, (upstreamRes) => {
      const respHeaders = {};
      for (const [k, v] of Object.entries(upstreamRes.headers || {})) {
        if (k.toLowerCase() === "transfer-encoding" || k.toLowerCase() === "content-length") continue;
        if (Array.isArray(v)) {
          respHeaders[k] = v.map((item) => scrubString(String(item), evaluation.swappedSecrets));
        } else if (v !== void 0) {
          respHeaders[k] = scrubString(String(v), evaluation.swappedSecrets);
        }
      }
      if (evaluation.swappedSecrets.length === 0) {
        if (upstreamRes.headers["content-length"]) {
          respHeaders["content-length"] = upstreamRes.headers["content-length"];
        }
        res.writeHead(upstreamRes.statusCode || 502, respHeaders);
        upstreamRes.pipe(res);
        return;
      }
      const respChunks = [];
      upstreamRes.on("data", (chunk) => respChunks.push(chunk));
      upstreamRes.on("end", () => {
        const rawResp = Buffer.concat(respChunks);
        const scrubbed = scrubBuffer(rawResp, evaluation.swappedSecrets);
        respHeaders["content-length"] = String(scrubbed.length);
        res.writeHead(upstreamRes.statusCode || 502, respHeaders);
        res.end(scrubbed);
      });
      upstreamRes.on("error", (err) => {
        if (!res.headersSent) {
          sendJson(res, 502, { error: `Upstream response error: ${err.message}` });
        } else {
          res.destroy(err);
        }
      });
    });
    upstreamReq.on("error", (err) => {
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
    const rawAuthority = String(req.url || "");
    let targetHost = "";
    let targetPort = 443;
    if (rawAuthority.startsWith("[")) {
      const endBracket = rawAuthority.indexOf("]");
      targetHost = rawAuthority.slice(1, endBracket);
      const portPart = rawAuthority.slice(endBracket + 2);
      if (portPart) targetPort = Number(portPart) || 443;
    } else {
      const lastColon = rawAuthority.lastIndexOf(":");
      if (lastColon > -1) {
        targetHost = rawAuthority.slice(0, lastColon);
        targetPort = Number(rawAuthority.slice(lastColon + 1)) || 443;
      } else {
        targetHost = rawAuthority;
      }
    }
    targetHost = normalizeTargetHost(targetHost);
    if (!targetHost) {
      clientSocket.write("HTTP/1.1 400 Bad Request\r\n\r\n");
      clientSocket.destroy();
      return;
    }
    let leaf;
    try {
      leaf = this.ca.getLeafCertForHost(targetHost);
    } catch (err) {
      clientSocket.write(`HTTP/1.1 502 Bad Gateway\r
\r
CA signing error: ${err.message}`);
      clientSocket.destroy();
      return;
    }
    clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    if (head && head.length > 0) {
      clientSocket.unshift(head);
    }
    const secureContext = tls.createSecureContext({
      key: leaf.key,
      cert: leaf.cert
    });
    const tlsSocket = new tls.TLSSocket(clientSocket, {
      isServer: true,
      secureContext,
      ALPNProtocols: ["http/1.1"]
    });
    tlsSocket._svTargetHost = targetHost;
    tlsSocket._svTargetPort = targetPort;
    tlsSocket.on("error", () => {
      tlsSocket.destroy();
    });
    tlsSocket.once("secure", () => {
      this._mitmHttpServer.emit("connection", tlsSocket);
    });
  }
  _parseCookie(req, cookieName) {
    const raw = String(req.headers.cookie || "");
    for (const part of raw.split(";")) {
      const eq = part.indexOf("=");
      if (eq === -1) continue;
      if (part.slice(0, eq).trim() === cookieName) {
        return decodeURIComponent(part.slice(eq + 1).trim());
      }
    }
    return "";
  }
  _resolveRequestOrigin(req) {
    const originHeader = String(req.headers.origin || "").trim();
    const hostHeader = String(req.headers["x-forwarded-host"] || req.headers.host || "127.0.0.1").trim();
    const protoHeader = String(req.headers["x-forwarded-proto"] || "http").trim().split(",")[0].trim();
    const origin = originHeader || `${protoHeader}://${hostHeader}`;
    let parsed;
    try {
      parsed = new URL(origin);
    } catch {
      throw new Error(`Invalid request Origin "${origin}".`);
    }
    const hostOnly = hostHeader.split(",")[0].trim().replace(/^\[|\]$/g, "").split(":")[0].toLowerCase();
    const originHost = parsed.hostname.toLowerCase();
    if (originHeader && hostOnly && originHost !== hostOnly) {
      throw new Error(`Origin hostname "${originHost}" does not match Host header "${hostOnly}".`);
    }
    if (parsed.protocol !== "https:" && originHost !== "localhost" && originHost !== "127.0.0.1") {
      throw new Error("Passkeys require HTTPS (e.g. Tailscale Serve) or localhost.");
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
  _createAdminSession({ method, credentialId = null, ttlMs = 15 * 60 * 1e3 }) {
    const token = crypto5.randomBytes(32).toString("hex");
    const expiresAt = Date.now() + ttlMs;
    this._adminSessions.set(token, { expiresAt, method, credentialId });
    return { token, expiresAt };
  }
  _broadcastSse(eventName, payload) {
    const frame = `event: ${eventName}
data: ${JSON.stringify(payload)}

`;
    for (const clientRes of this._sseClients) {
      try {
        clientRes.write(frame);
      } catch {
        this._sseClients.delete(clientRes);
      }
    }
  }
  _sweepExpiredApprovals() {
    const now = Date.now();
    for (const apr of this._approvals.values()) {
      if (apr.status === "pending" && apr.expiresAt <= now) {
        apr.status = "expired";
        apr.resolvedAt = new Date(now).toISOString();
        this._recordAudit({
          action: "SUDO_EXPIRED",
          approvalId: apr.id,
          targetHost: apr.hostname,
          secretName: `sudo:${apr.user}`
        });
        this._approvalEvents.emit(`resolved:${apr.id}`, apr);
        this._broadcastSse("approval_updated", this._serializeApproval(apr));
      }
    }
  }
  _serializeApproval(apr) {
    return {
      id: apr.id,
      kind: apr.kind,
      user: apr.user,
      targetUser: apr.targetUser,
      hostname: apr.hostname,
      command: apr.command,
      tty: apr.tty,
      highRisk: Boolean(apr.highRisk),
      status: apr.status,
      createdAt: apr.createdAt,
      expiresAt: new Date(apr.expiresAt).toISOString(),
      resolvedAt: apr.resolvedAt || null,
      approvedByCredentialId: apr.approvedByCredentialId || null
    };
  }
  listApprovals() {
    this._sweepExpiredApprovals();
    return [...this._approvals.values()].sort((a, b) => b.createdAt.localeCompare(a.createdAt)).slice(0, 30).map((a) => this._serializeApproval(a));
  }
  createSudoApproval({ user = "unknown", targetUser = "root", hostname = "localhost", command = "", tty = "", timeoutSeconds = 90 }) {
    const policy = evaluateSudoCommandPolicy(command);
    if (!policy.allowed) {
      this._recordAudit({
        action: "SUDO_HARD_BLOCKED",
        secretName: `sudo:${user}`,
        targetHost: hostname,
        path: String(command).slice(0, 120)
      });
      const err = new Error(policy.reason);
      err.statusCode = 403;
      throw err;
    }
    const ttlSec = Math.max(10, Math.min(Number(timeoutSeconds || 90), 300));
    const now = Date.now();
    const id = `apr_${crypto5.randomBytes(8).toString("hex")}`;
    const approval = {
      id,
      kind: "sudo",
      user: String(user),
      targetUser: String(targetUser),
      hostname: String(hostname),
      command: String(command).trim(),
      tty: String(tty || ""),
      highRisk: policy.highRisk,
      status: "pending",
      createdAt: new Date(now).toISOString(),
      expiresAt: now + ttlSec * 1e3,
      resolvedAt: null,
      approvedByCredentialId: null
    };
    this._approvals.set(id, approval);
    if (this._approvals.size > 100) {
      const oldest = this._approvals.keys().next().value;
      this._approvals.delete(oldest);
    }
    const timer = setTimeout(() => {
      this._sweepExpiredApprovals();
    }, ttlSec * 1e3 + 50);
    timer.unref?.();
    const serialized = this._serializeApproval(approval);
    this._recordAudit({
      action: "SUDO_REQUESTED",
      approvalId: id,
      secretName: `sudo:${user}`,
      targetHost: hostname,
      path: approval.command.slice(0, 120)
    });
    this._broadcastSse("approval_created", serialized);
    return serialized;
  }
  resolveApproval(id, status, { credentialId = null } = {}) {
    this._sweepExpiredApprovals();
    const apr = this._approvals.get(id);
    if (!apr) {
      const err = new Error(`Approval request "${id}" not found.`);
      err.statusCode = 404;
      throw err;
    }
    if (apr.status !== "pending") {
      const err = new Error(`Approval request "${id}" is already ${apr.status}.`);
      err.statusCode = 409;
      throw err;
    }
    apr.status = status;
    apr.resolvedAt = (/* @__PURE__ */ new Date()).toISOString();
    if (credentialId) apr.approvedByCredentialId = credentialId;
    this._recordAudit({
      action: status === "approved" ? "SUDO_APPROVED" : "SUDO_REJECTED",
      approvalId: id,
      secretName: `sudo:${apr.user}`,
      targetHost: apr.hostname,
      path: apr.command.slice(0, 120)
    });
    const serialized = this._serializeApproval(apr);
    this._approvalEvents.emit(`resolved:${id}`, apr);
    this._broadcastSse("approval_updated", serialized);
    return serialized;
  }
  waitForApproval(id) {
    this._sweepExpiredApprovals();
    const apr = this._approvals.get(id);
    if (!apr) return Promise.resolve(null);
    if (apr.status !== "pending") return Promise.resolve(this._serializeApproval(apr));
    return new Promise((resolve) => {
      const remainingMs = Math.max(50, apr.expiresAt - Date.now() + 100);
      const onResolved = (updated) => {
        clearTimeout(timer);
        resolve(this._serializeApproval(updated));
      };
      const timer = setTimeout(() => {
        this._approvalEvents.off(`resolved:${id}`, onResolved);
        this._sweepExpiredApprovals();
        resolve(this._serializeApproval(this._approvals.get(id) || apr));
      }, remainingMs);
      timer.unref?.();
      this._approvalEvents.once(`resolved:${id}`, onResolved);
    });
  }
  _checkAdminAuth(req) {
    const cookieToken = this._parseCookie(req, "sv_admin_session");
    const authHeader = String(req.headers.authorization || "");
    const bearer = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
    for (const candidate of [cookieToken, bearer]) {
      if (!candidate) continue;
      const sess = this._adminSessions.get(candidate);
      if (sess) {
        if (sess.expiresAt > Date.now()) return true;
        this._adminSessions.delete(candidate);
      }
    }
    if (!this.adminToken) {
      return this.store.listPasskeys().length === 0;
    }
    if (!bearer) return false;
    const a = Buffer.from(bearer, "utf8");
    const b = Buffer.from(this.adminToken, "utf8");
    return a.length === b.length && crypto5.timingSafeEqual(a, b);
  }
  async _handleControlRequest(req, res) {
    const url = new URL(req.url || "/", "http://127.0.0.1");
    const method = (req.method || "GET").toUpperCase();
    const pathname = url.pathname;
    try {
      if (method === "GET" && (pathname === "/" || pathname === "/admin")) {
        const html = renderAdminConsoleHtml();
        res.writeHead(200, {
          "content-type": "text/html; charset=utf-8",
          "content-length": Buffer.byteLength(html),
          "cache-control": "no-store"
        });
        res.end(html);
        return;
      }
      if (method === "GET" && pathname === "/manifest.webmanifest") {
        const manifest = renderWebManifest();
        res.writeHead(200, {
          "content-type": "application/manifest+json; charset=utf-8",
          "content-length": Buffer.byteLength(manifest),
          "cache-control": "no-cache"
        });
        res.end(manifest);
        return;
      }
      if (method === "GET" && pathname === "/icon.svg") {
        res.writeHead(200, {
          "content-type": "image/svg+xml; charset=utf-8",
          "content-length": Buffer.byteLength(SECRET_VAULT_ICON_SVG),
          "cache-control": "public, max-age=86400"
        });
        res.end(SECRET_VAULT_ICON_SVG);
        return;
      }
      if (method === "GET" && pathname === "/health") {
        const proxyAddr = this._proxyServer?.address();
        sendJson(res, 200, {
          ok: true,
          proxyHost: this.proxyHost,
          proxyPort: typeof proxyAddr === "object" && proxyAddr ? proxyAddr.port : null,
          caCertPath: this.ca.caCertPath,
          totp: this.store.getTotpStatus(),
          passkeysCount: this.store.listPasskeys().length,
          activeLeaseCount: this.listLeases().filter((l) => l.active).length
        });
        return;
      }
      if (method === "GET" && pathname === "/auth/status") {
        sendJson(res, 200, {
          ok: true,
          authenticated: this._checkAdminAuth(req),
          passkeys: this.store.listPasskeys(),
          totp: this.store.getTotpStatus()
        });
        return;
      }
      if (method === "POST" && pathname === "/auth/logout") {
        const cookieToken = this._parseCookie(req, "sv_admin_session");
        if (cookieToken) this._adminSessions.delete(cookieToken);
        res.writeHead(200, {
          "content-type": "application/json; charset=utf-8",
          "set-cookie": "sv_admin_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0",
          "cache-control": "no-store"
        });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      if (method === "POST" && pathname === "/auth/passkey/register/options") {
        const body = await readJsonBody(req);
        const authorized = this._checkAdminAuth(req) || this._consumeEnrollToken(body.enrollToken, { consume: false });
        if (!authorized) {
          sendJson(res, 401, { error: "Unauthorized: valid admin session or single-use enroll token required." });
          return;
        }
        const { origin, rpId } = this._resolveRequestOrigin(req);
        const challenge = generateChallenge();
        this._passkeyChallenges.set(challenge, {
          kind: "register",
          origin,
          rpId,
          expiresAt: Date.now() + 12e4
        });
        sendJson(res, 200, {
          challenge,
          rp: { name: "Antigravity Secret Vault", id: rpId },
          user: {
            id: base64UrlEncode(Buffer.from("secret-vault-admin", "utf8")),
            name: "vault-admin",
            displayName: "Secret Vault Admin"
          }
        });
        return;
      }
      if (method === "POST" && pathname === "/auth/passkey/register/verify") {
        const body = await readJsonBody(req);
        const hasEnroll = this._consumeEnrollToken(body.enrollToken, { consume: false });
        const authorized = this._checkAdminAuth(req) || hasEnroll;
        if (!authorized) {
          sendJson(res, 401, { error: "Unauthorized: valid admin session or single-use enroll token required." });
          return;
        }
        const clientData = JSON.parse(
          Buffer.from(
            String(body.clientDataJSON || "").replace(/-/g, "+").replace(/_/g, "/"),
            "base64"
          ).toString("utf8")
        );
        const challengeEntry = this._passkeyChallenges.get(clientData.challenge);
        this._passkeyChallenges.delete(clientData.challenge);
        if (!challengeEntry || challengeEntry.kind !== "register" || challengeEntry.expiresAt <= Date.now()) {
          sendJson(res, 400, { error: "Passkey registration challenge expired or invalid." });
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
          expectedRpId: challengeEntry.rpId
        });
        if (hasEnroll) {
          this._consumeEnrollToken(body.enrollToken, { consume: true });
        }
        const saved = this.store.addPasskey({
          ...verified,
          label: body.label || "Phone Passkey"
        });
        const session = this._createAdminSession({ method: "passkey", credentialId: verified.credentialId });
        const secureAttr = challengeEntry.origin.startsWith("https:") ? "; Secure" : "";
        const payload = JSON.stringify({ ok: true, passkey: saved, expiresAt: new Date(session.expiresAt).toISOString() });
        res.writeHead(200, {
          "content-type": "application/json; charset=utf-8",
          "content-length": Buffer.byteLength(payload),
          "set-cookie": `sv_admin_session=${session.token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=900${secureAttr}`,
          "cache-control": "no-store"
        });
        res.end(payload);
        return;
      }
      if (method === "POST" && pathname === "/auth/passkey/login/options") {
        const { origin, rpId } = this._resolveRequestOrigin(req);
        const passkeys = this.store.listPasskeys().filter((p) => !p.rpId || p.rpId === rpId);
        if (passkeys.length === 0) {
          sendJson(res, 400, { error: `No Passkeys registered for host "${rpId}".` });
          return;
        }
        const challenge = generateChallenge();
        this._passkeyChallenges.set(challenge, {
          kind: "login",
          origin,
          rpId,
          expiresAt: Date.now() + 12e4
        });
        sendJson(res, 200, {
          challenge,
          rpId,
          allowCredentials: passkeys.map((p) => ({ id: p.credentialId, type: "public-key" }))
        });
        return;
      }
      if (method === "POST" && pathname === "/auth/passkey/login/verify") {
        const body = await readJsonBody(req);
        const clientData = JSON.parse(
          Buffer.from(
            String(body.clientDataJSON || "").replace(/-/g, "+").replace(/_/g, "/"),
            "base64"
          ).toString("utf8")
        );
        const challengeEntry = this._passkeyChallenges.get(clientData.challenge);
        this._passkeyChallenges.delete(clientData.challenge);
        if (!challengeEntry || challengeEntry.kind !== "login" || challengeEntry.expiresAt <= Date.now()) {
          sendJson(res, 400, { error: "Passkey login challenge expired or invalid." });
          return;
        }
        const stored = this.store.getPasskeyRecord(body.credentialId);
        if (!stored) {
          sendJson(res, 401, { error: "Unrecognized Passkey credential." });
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
          expectedRpId: challengeEntry.rpId
        });
        this.store.updatePasskeyUsage(check.credentialId, check.nextSignCount);
        const session = this._createAdminSession({ method: "passkey", credentialId: check.credentialId });
        const secureAttr = challengeEntry.origin.startsWith("https:") ? "; Secure" : "";
        const payload = JSON.stringify({
          ok: true,
          authenticated: true,
          credentialId: check.credentialId,
          expiresAt: new Date(session.expiresAt).toISOString()
        });
        res.writeHead(200, {
          "content-type": "application/json; charset=utf-8",
          "content-length": Buffer.byteLength(payload),
          "set-cookie": `sv_admin_session=${session.token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=900${secureAttr}`,
          "cache-control": "no-store"
        });
        res.end(payload);
        return;
      }
      if (method === "GET" && pathname === "/ca.crt") {
        const pem = this.ca.getCaCertPem();
        res.writeHead(200, {
          "content-type": "application/x-pem-file",
          "content-length": Buffer.byteLength(pem),
          "cache-control": "no-store"
        });
        res.end(pem);
        return;
      }
      if (method === "GET" && pathname === "/secrets") {
        sendJson(res, 200, {
          secrets: this.store.listMetadata(),
          totp: this.store.getTotpStatus()
        });
        return;
      }
      if (method === "GET" && pathname === "/leases") {
        sendJson(res, 200, { leases: this.listLeases() });
        return;
      }
      if (method === "GET" && pathname === "/audit") {
        const limit = Number(url.searchParams.get("limit") || 100);
        sendJson(res, 200, { audit: this.getAuditLog(limit) });
        return;
      }
      if (method === "POST" && pathname === "/leases") {
        const body = await readJsonBody(req);
        const leases = this.issueLeases({
          secrets: body.secrets,
          ttlSeconds: body.ttlSeconds,
          allowedHosts: body.allowedHosts,
          maxUses: body.maxUses
        });
        const proxyAddr = this._proxyServer?.address();
        const proxyPort = typeof proxyAddr === "object" && proxyAddr ? proxyAddr.port : this.proxyPort;
        sendJson(res, 200, {
          ok: true,
          leases,
          proxyUrl: `http://${this.proxyHost}:${proxyPort}`,
          caCertPath: this.ca.caCertPath
        });
        return;
      }
      if (method === "POST" && pathname === "/leases/revoke-all") {
        sendJson(res, 200, this.revokeAllLeases());
        return;
      }
      if (method === "DELETE" && pathname.startsWith("/leases/")) {
        const leaseId = decodeURIComponent(pathname.slice("/leases/".length));
        sendJson(res, 200, this.revokeLease(leaseId));
        return;
      }
      if (method === "GET" && pathname === "/approvals") {
        sendJson(res, 200, { ok: true, approvals: this.listApprovals() });
        return;
      }
      if (method === "GET" && pathname === "/approvals/stream") {
        res.writeHead(200, {
          "content-type": "text/event-stream; charset=utf-8",
          "cache-control": "no-cache, no-transform",
          connection: "keep-alive"
        });
        res.write(`event: snapshot
data: ${JSON.stringify({ approvals: this.listApprovals() })}

`);
        this._sseClients.add(res);
        const heartbeat = setInterval(() => {
          try {
            res.write(": ping\n\n");
          } catch {
            clearInterval(heartbeat);
            this._sseClients.delete(res);
          }
        }, 2e4);
        heartbeat.unref?.();
        req.on("close", () => {
          clearInterval(heartbeat);
          this._sseClients.delete(res);
        });
        return;
      }
      if (method === "POST" && pathname.startsWith("/approvals/") && pathname.endsWith("/reject")) {
        const id = decodeURIComponent(
          pathname.slice("/approvals/".length, pathname.length - "/reject".length)
        );
        const updated = this.resolveApproval(id, "rejected");
        sendJson(res, 200, { ok: true, approval: updated });
        return;
      }
      if (method === "POST" && pathname === "/auth/passkey/approve/options") {
        const body = await readJsonBody(req);
        this._sweepExpiredApprovals();
        const apr = this._approvals.get(body.approvalId);
        if (!apr || apr.status !== "pending") {
          sendJson(res, 404, { error: "Approval request is missing, already resolved, or expired." });
          return;
        }
        const { origin, rpId } = this._resolveRequestOrigin(req);
        const passkeys = this.store.listPasskeys().filter((p) => !p.rpId || p.rpId === rpId);
        if (passkeys.length === 0) {
          sendJson(res, 400, { error: `No Passkeys registered for host "${rpId}".` });
          return;
        }
        const challenge = generateChallenge();
        this._passkeyChallenges.set(challenge, {
          kind: "approve",
          approvalId: apr.id,
          origin,
          rpId,
          expiresAt: Math.min(Date.now() + 9e4, apr.expiresAt + 5e3)
        });
        sendJson(res, 200, {
          challenge,
          rpId,
          approvalId: apr.id,
          allowCredentials: passkeys.map((p) => ({ id: p.credentialId, type: "public-key" }))
        });
        return;
      }
      if (method === "POST" && pathname === "/auth/passkey/approve/verify") {
        const body = await readJsonBody(req);
        const clientData = JSON.parse(
          Buffer.from(
            String(body.clientDataJSON || "").replace(/-/g, "+").replace(/_/g, "/"),
            "base64"
          ).toString("utf8")
        );
        const challengeEntry = this._passkeyChallenges.get(clientData.challenge);
        this._passkeyChallenges.delete(clientData.challenge);
        if (!challengeEntry || challengeEntry.kind !== "approve" || challengeEntry.approvalId !== body.approvalId || challengeEntry.expiresAt <= Date.now()) {
          sendJson(res, 400, { error: "Biometric approval challenge expired or mismatched." });
          return;
        }
        const stored = this.store.getPasskeyRecord(body.credentialId);
        if (!stored) {
          sendJson(res, 401, { error: "Unrecognized Passkey credential." });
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
          expectedRpId: challengeEntry.rpId
        });
        this.store.updatePasskeyUsage(check.credentialId, check.nextSignCount);
        const updated = this.resolveApproval(body.approvalId, "approved", {
          credentialId: check.credentialId
        });
        sendJson(res, 200, { ok: true, approval: updated });
        return;
      }
      if (pathname.startsWith("/admin/")) {
        if (!this._checkAdminAuth(req)) {
          sendJson(res, 401, { error: "Unauthorized: valid admin bearer token required." });
          return;
        }
        const body = method === "GET" ? {} : await readJsonBody(req);
        if (method === "POST" && pathname === "/admin/secrets") {
          const saved = this.store.save(body.name, body.value, body.description || "", {
            allowedHosts: body.allowedHosts,
            totpCode: body.totpCode
          });
          sendJson(res, 200, { ok: true, saved, secrets: this.store.listMetadata() });
          return;
        }
        if (method === "PATCH" && pathname.startsWith("/admin/secrets/") && pathname.endsWith("/policy")) {
          const name = decodeURIComponent(
            pathname.slice("/admin/secrets/".length, pathname.length - "/policy".length)
          );
          const updated = this.store.updatePolicy(name, {
            allowedHosts: body.allowedHosts,
            description: body.description,
            totpCode: body.totpCode
          });
          sendJson(res, 200, { ok: true, updated, secrets: this.store.listMetadata() });
          return;
        }
        if (method === "DELETE" && pathname.startsWith("/admin/secrets/")) {
          const name = decodeURIComponent(pathname.slice("/admin/secrets/".length));
          const removed = this.store.remove(name, { totpCode: body.totpCode });
          sendJson(res, 200, { ok: true, removed, secrets: this.store.listMetadata() });
          return;
        }
        if (method === "POST" && pathname === "/admin/totp/setup") {
          const setup = this.store.createTotpSetup(body.account || "VaultAdmin");
          sendJson(res, 200, { ok: true, ...setup });
          return;
        }
        if (method === "POST" && pathname === "/admin/totp/enable") {
          const enabled = this.store.enableTotp(body.secretBase32, body.code);
          sendJson(res, 200, enabled);
          return;
        }
        if (method === "POST" && pathname === "/admin/totp/disable") {
          const disabled = this.store.disableTotp(body.code);
          sendJson(res, 200, disabled);
          return;
        }
        if (method === "POST" && pathname === "/admin/passkeys/enroll-token") {
          const enrollToken = `enroll_${crypto5.randomBytes(18).toString("hex")}`;
          const expiresAt = Date.now() + 5 * 60 * 1e3;
          this._enrollTokens.set(enrollToken, { expiresAt });
          sendJson(res, 200, { ok: true, enrollToken, expiresAt: new Date(expiresAt).toISOString() });
          return;
        }
        if (method === "POST" && pathname === "/admin/approvals") {
          const approval = this.createSudoApproval({
            user: body.user,
            targetUser: body.targetUser,
            hostname: body.hostname,
            command: body.command,
            tty: body.tty,
            timeoutSeconds: body.timeoutSeconds
          });
          sendJson(res, 200, { ok: true, approval });
          return;
        }
        if (method === "GET" && pathname.startsWith("/admin/approvals/") && pathname.endsWith("/wait")) {
          const id = decodeURIComponent(
            pathname.slice("/admin/approvals/".length, pathname.length - "/wait".length)
          );
          const result = await this.waitForApproval(id);
          if (!result) {
            sendJson(res, 404, { error: `Approval "${id}" not found.` });
            return;
          }
          sendJson(res, 200, { ok: true, approval: result });
          return;
        }
        if (method === "DELETE" && pathname.startsWith("/admin/passkeys/")) {
          const credId = decodeURIComponent(pathname.slice("/admin/passkeys/".length));
          const removed = this.store.removePasskey(credId);
          sendJson(res, 200, { ok: true, removed, passkeys: this.store.listPasskeys() });
          return;
        }
      }
      sendJson(res, 404, { error: "Not found" });
    } catch (err) {
      sendJson(res, err?.statusCode || 400, { error: err?.message || "Request failed" });
    }
  }
  async start() {
    this._mitmHttpServer = http.createServer((req, res) => {
      const targetHost = req.socket?._svTargetHost || "";
      const targetPort = req.socket?._svTargetPort || 443;
      this._forwardRequest({
        protocol: "https:",
        targetHost,
        targetPort,
        req,
        res
      }).catch((err) => {
        if (!res.headersSent) {
          sendJson(res, 502, { error: err?.message || "Proxy error" });
        }
      });
    });
    this._proxyServer = http.createServer((req, res) => {
      let targetHost = "";
      let targetPort = 80;
      try {
        const parsed = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
        targetHost = normalizeTargetHost(parsed.hostname);
        targetPort = parsed.port ? Number(parsed.port) : 80;
      } catch {
        sendJson(res, 400, { error: "Invalid HTTP proxy request." });
        return;
      }
      this._forwardRequest({
        protocol: "http:",
        targetHost,
        targetPort,
        req,
        res
      }).catch((err) => {
        if (!res.headersSent) {
          sendJson(res, 502, { error: err?.message || "Proxy error" });
        }
      });
    });
    this._proxyServer.on("connect", (req, clientSocket, head) => {
      this._handleConnect(req, clientSocket, head);
    });
    await new Promise((resolve, reject) => {
      this._proxyServer.once("error", reject);
      this._proxyServer.listen(this.proxyPort, this.proxyHost, () => {
        this._proxyServer.off("error", reject);
        resolve();
      });
    });
    const proxyAddr = this._proxyServer.address();
    const resolvedProxyPort = typeof proxyAddr === "object" && proxyAddr ? proxyAddr.port : this.proxyPort;
    let resolvedControlPort = null;
    if (this.controlPort !== null || this.controlSocketPath) {
      this._controlServer = http.createServer((req, res) => {
        this._handleControlRequest(req, res);
      });
      await new Promise((resolve, reject) => {
        this._controlServer.once("error", reject);
        if (this.controlSocketPath) {
          if (fs3.existsSync(this.controlSocketPath)) {
            fs3.rmSync(this.controlSocketPath, { force: true });
          }
          this._controlServer.listen(this.controlSocketPath, () => {
            this._controlServer.off("error", reject);
            resolve();
          });
        } else {
          this._controlServer.listen(this.controlPort, this.controlHost, () => {
            this._controlServer.off("error", reject);
            resolve();
          });
        }
      });
      const ctrlAddr = this._controlServer.address();
      if (typeof ctrlAddr === "object" && ctrlAddr) {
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
      caCertPath: this.ca.caCertPath
    };
  }
  async stop() {
    this.revokeAllLeases();
    for (const clientRes of this._sseClients) {
      try {
        clientRes.end();
      } catch {
      }
    }
    this._sseClients.clear();
    const closeServer = (srv) => new Promise((resolve) => {
      if (!srv) return resolve();
      srv.close(() => resolve());
      if (typeof srv.closeAllConnections === "function") {
        srv.closeAllConnections();
      }
    });
    await Promise.all([closeServer(this._proxyServer), closeServer(this._controlServer)]);
    this._proxyServer = null;
    this._controlServer = null;
    this._mitmHttpServer = null;
  }
};

// src/runner.mjs
var SYSTEM_CA_CANDIDATES = [
  "/etc/ssl/certs/ca-certificates.crt",
  // Debian / Ubuntu / Alpine
  "/etc/pki/tls/certs/ca-bundle.crt",
  // RHEL / Fedora / CentOS
  "/etc/ssl/ca-bundle.pem",
  // openSUSE
  "/etc/ssl/cert.pem"
  // macOS / BSD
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
    if (arg === "--") {
      cmdIndex = i + 1;
      break;
    } else if (arg === "--secret" || arg === "-s") {
      secrets.push(argv[++i]);
    } else if (arg.startsWith("--secret=")) {
      secrets.push(arg.slice("--secret=".length));
    } else if (arg === "--map" || arg === "-m") {
      mappings.push(argv[++i]);
    } else if (arg.startsWith("--map=")) {
      mappings.push(arg.slice("--map=".length));
    } else if (arg === "--unset" || arg === "-u") {
      unsets.push(argv[++i]);
    } else if (arg.startsWith("--unset=")) {
      unsets.push(arg.slice("--unset=".length));
    } else if (arg === "--host" || arg === "-H") {
      hosts.push(argv[++i]);
    } else if (arg.startsWith("--host=")) {
      hosts.push(arg.slice("--host=".length));
    } else if (arg === "--data-dir") {
      dataDir = argv[++i];
    } else if (arg.startsWith("--data-dir=")) {
      dataDir = arg.slice("--data-dir=".length);
    } else if (arg === "--daemon-url") {
      daemonUrl = argv[++i];
    } else if (arg.startsWith("--daemon-url=")) {
      daemonUrl = arg.slice("--daemon-url=".length);
    } else if (arg === "--ttl") {
      ttlSeconds = Number(argv[++i]);
    } else if (arg.startsWith("--ttl=")) {
      ttlSeconds = Number(arg.slice("--ttl=".length));
    } else if (arg === "--proxy" || arg === "-p") {
      proxy = true;
    } else if (arg === "--passthrough-dummy") {
      blockExfil = false;
    } else if (arg === "--all") {
      all = true;
    } else if (arg === "--migrate") {
      migrate = true;
    } else if (arg === "--help" || arg === "-h") {
      console.error(
        "Usage:\n  secret-vault-run [--proxy] [--ttl 900] [--host HOST] [--daemon-url URL] --secret NAME [--map SRC=DEST] [--unset VAR] [--all] -- <command> [args...]\n  secret-vault-run --migrate [--data-dir DIR]"
      );
      process.exit(0);
    } else {
      console.error(`Unknown flag: ${arg}. Separate command with --`);
      process.exit(2);
    }
  }
  if (!migrate && (cmdIndex === -1 || cmdIndex >= argv.length)) {
    console.error("Error: missing command after --");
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
    cmdArgs: cmdIndex >= 0 ? argv.slice(cmdIndex + 1) : []
  };
}
function redact(chunk, secretValues) {
  let text = chunk.toString("utf8");
  for (const val of secretValues) {
    if (val && val.length >= 4 && text.includes(val)) {
      text = text.split(val).join("[REDACTED_SECRET]");
    }
  }
  return text;
}
function buildCombinedCaBundle(localCaPem) {
  const tmpDir = fs4.mkdtempSync(path4.join(os3.tmpdir(), "sv-ca-bundle-"));
  const bundlePath = path4.join(tmpDir, "ca-bundle.pem");
  const localOnlyPath = path4.join(tmpDir, "local-ca.pem");
  fs4.writeFileSync(localOnlyPath, localCaPem, { mode: 420 });
  let systemPem = "";
  for (const candidate of SYSTEM_CA_CANDIDATES) {
    if (fs4.existsSync(candidate)) {
      try {
        systemPem = fs4.readFileSync(candidate, "utf8");
        break;
      } catch {
      }
    }
  }
  const combined = systemPem ? `${systemPem.trimEnd()}

${localCaPem.trimEnd()}
` : `${localCaPem.trimEnd()}
`;
  fs4.writeFileSync(bundlePath, combined, { mode: 420 });
  return {
    tmpDir,
    bundlePath,
    localOnlyPath,
    cleanup: () => fs4.rmSync(tmpDir, { recursive: true, force: true })
  };
}
function discoverRunningDaemonUrl() {
  const candidates = [
    "/run/secret-vaultd/daemon.json",
    path4.join(os3.homedir(), ".config", "antigravity-secret-vault", "daemon.json")
  ];
  for (const file of candidates) {
    if (!fs4.existsSync(file)) continue;
    try {
      const info = JSON.parse(fs4.readFileSync(file, "utf8"));
      if (info?.controlUrl) return info.controlUrl;
    } catch {
    }
  }
  return null;
}
async function isDaemonHealthy(controlUrl) {
  if (!controlUrl) return false;
  try {
    const res = await fetch(`${controlUrl.replace(/\/$/, "")}/health`, {
      signal: AbortSignal.timeout(1200)
    });
    return res.ok;
  } catch {
    return false;
  }
}
async function runProxyMode(opts2) {
  const env = { ...process.env };
  for (const u of opts2.unsets) {
    delete env[u];
  }
  const mappingPairs = [];
  for (const mapping of opts2.mappings) {
    const [srcRaw, dstRaw] = String(mapping || "").split("=");
    const src = (srcRaw || "").trim().toUpperCase();
    const dst = (dstRaw || "").trim();
    if (!src || !dst) {
      console.error(`Invalid --map format "${mapping}". Expected SECRET_NAME=TARGET_ENV_VAR`);
      process.exit(2);
    }
    mappingPairs.push({ src, dst });
  }
  let controlUrl = opts2.daemonUrl;
  if (!controlUrl && !opts2.dataDir) {
    const discovered = discoverRunningDaemonUrl();
    if (discovered && await isDaemonHealthy(discovered)) {
      controlUrl = discovered;
    }
  }
  let ephemeralDaemon = null;
  let caBundle = null;
  let issuedLeases = [];
  let proxyUrl = "";
  const cleanup = async () => {
    if (controlUrl && issuedLeases.length > 0) {
      await Promise.allSettled(
        issuedLeases.map(
          (l) => fetch(`${controlUrl.replace(/\/$/, "")}/leases/${encodeURIComponent(l.leaseId)}`, {
            method: "DELETE",
            signal: AbortSignal.timeout(1500)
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
    const requestedNames = new Set(opts2.secrets.map((s) => validateSecretName(normalizeSecretName(s))));
    for (const pair of mappingPairs) {
      requestedNames.add(validateSecretName(normalizeSecretName(pair.src)));
    }
    if (controlUrl) {
      const base = controlUrl.replace(/\/$/, "");
      if (opts2.all) {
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
        throw new Error("No secrets specified. Use --secret NAME or --map SRC=DEST.");
      }
      const leaseRes = await fetch(`${base}/leases`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          secrets: secretList,
          ttlSeconds: opts2.ttlSeconds,
          allowedHosts: opts2.hosts.length > 0 ? opts2.hosts : void 0
        })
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
      const vaultPath = discoverVaultFile(opts2.dataDir);
      if (!fs4.existsSync(vaultPath)) {
        throw new Error(`Secret Vault not found at ${vaultPath}. Store secrets via the Secret Vault UI first.`);
      }
      const upstreamCaCertPath = process.env.SECRET_VAULT_UPSTREAM_CA_CERT;
      const upstreamCaCert = upstreamCaCertPath && fs4.existsSync(upstreamCaCertPath) ? fs4.readFileSync(upstreamCaCertPath, "utf8") : null;
      ephemeralDaemon = new SecretVaultProxyDaemon({
        dataDir: opts2.dataDir || path4.dirname(vaultPath),
        proxyPort: 0,
        controlPort: null,
        blockExfil: opts2.blockExfil,
        defaultTtlSeconds: opts2.ttlSeconds,
        upstreamCaCert
      });
      if (opts2.all) {
        for (const s of ephemeralDaemon.store.listMetadata()) {
          if (Array.isArray(s.allowedHosts) && s.allowedHosts.length > 0) {
            requestedNames.add(s.name);
          }
        }
      }
      const secretList = [...requestedNames];
      if (secretList.length === 0) {
        throw new Error("No secrets specified. Use --secret NAME or --map SRC=DEST.");
      }
      const info = await ephemeralDaemon.start();
      proxyUrl = info.proxyUrl;
      issuedLeases = ephemeralDaemon.issueLeases({
        secrets: secretList,
        ttlSeconds: opts2.ttlSeconds,
        allowedHosts: opts2.hosts.length > 0 ? opts2.hosts : void 0
      });
      caBundle = buildCombinedCaBundle(ephemeralDaemon.ca.getCaCertPem());
    }
    const placeholderBySecret = new Map(issuedLeases.map((l) => [l.secretName, l.placeholder]));
    for (const raw of opts2.secrets) {
      const name = validateSecretName(normalizeSecretName(raw));
      env[name] = placeholderBySecret.get(name);
    }
    for (const { src, dst } of mappingPairs) {
      env[dst] = placeholderBySecret.get(src);
    }
    if (opts2.all) {
      for (const [name, ph] of placeholderBySecret.entries()) {
        env[name] = ph;
      }
    }
    env.HTTP_PROXY = proxyUrl;
    env.HTTPS_PROXY = proxyUrl;
    env.http_proxy = proxyUrl;
    env.https_proxy = proxyUrl;
    env.NODE_EXTRA_CA_CERTS = caBundle.localOnlyPath;
    env.SSL_CERT_FILE = caBundle.bundlePath;
    env.REQUESTS_CA_BUNDLE = caBundle.bundlePath;
    env.CURL_CA_BUNDLE = caBundle.bundlePath;
    env.SECRET_VAULT_PROXY_MODE = "1";
    const exitCode = await new Promise((resolve, reject) => {
      const child = spawn(opts2.cmd, opts2.cmdArgs, {
        env,
        stdio: "inherit"
      });
      child.on("error", reject);
      child.on("close", (code, signal) => {
        if (signal) {
          resolve({ code: null, signal });
        } else {
          resolve({ code: code ?? 1, signal: null });
        }
      });
    });
    if (ephemeralDaemon) {
      const blocked = ephemeralDaemon.getAuditLog(50).filter((e) => e.action === "BLOCKED_EXFIL");
      if (blocked.length > 0) {
        console.error(
          `[Secret Vault] Blocked ${blocked.length} exfiltration attempt(s): ${blocked.map((b) => `${b.secretName} -> ${b.targetHost}`).join(", ")}`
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
function runDirectMode(opts2) {
  const vaultPath = discoverVaultFile(opts2.dataDir);
  if (!fs4.existsSync(vaultPath)) {
    console.error(`Error: Secret Vault not found at ${vaultPath}. Store secrets via the Secret Vault UI first.`);
    process.exit(1);
  }
  if (opts2.migrate) {
    const res = migrateVaultToEncrypted(vaultPath);
    console.log(
      JSON.stringify({
        ok: true,
        vaultPath,
        cipher: "aes-256-gcm",
        keyId: res.keyId,
        migratedCount: res.migratedCount,
        totalCount: res.totalCount
      })
    );
    process.exit(0);
  }
  const env = { ...process.env };
  for (const u of opts2.unsets) {
    delete env[u];
  }
  const mappingPairs = [];
  for (const mapping of opts2.mappings) {
    const [srcRaw, dstRaw] = String(mapping || "").split("=");
    const src = (srcRaw || "").trim().toUpperCase();
    const dst = (dstRaw || "").trim();
    if (!src || !dst) {
      console.error(`Invalid --map format "${mapping}". Expected SECRET_NAME=TARGET_ENV_VAR`);
      process.exit(2);
    }
    mappingPairs.push({ src, dst });
  }
  const rawVault = JSON.parse(fs4.readFileSync(vaultPath, "utf8"));
  const namesToLoad = new Set(
    opts2.all ? Object.keys(rawVault?.secrets || {}) : opts2.secrets.map((s) => normalizeSecretName(s))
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
  for (const name of opts2.all ? Object.keys(loaded) : opts2.secrets.map((s) => normalizeSecretName(s))) {
    env[name] = loaded[name];
    injectedValues.push(loaded[name]);
  }
  for (const { src, dst } of mappingPairs) {
    env[dst] = loaded[src];
    injectedValues.push(loaded[src]);
  }
  const child = spawn(opts2.cmd, opts2.cmdArgs, {
    env,
    stdio: ["inherit", "pipe", "pipe"]
  });
  child.stdout.on("data", (chunk) => {
    process.stdout.write(redact(chunk, injectedValues));
  });
  child.stderr.on("data", (chunk) => {
    process.stderr.write(redact(chunk, injectedValues));
  });
  child.on("error", (err) => {
    console.error(`Failed to spawn "${opts2.cmd}": ${err.message}`);
    process.exit(1);
  });
  child.on("close", (code, signal) => {
    if (signal) {
      process.kill(process.pid, signal);
    } else {
      process.exit(code ?? 1);
    }
  });
}
var opts = parseArgs(process.argv.slice(2));
if (opts.proxy && !opts.migrate) {
  await runProxyMode(opts);
} else {
  runDirectMode(opts);
}
