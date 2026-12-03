/**
 * Unified, mobile-first PWA Human Admin Console served directly by secret-vault-daemon.
 * Visual design matches the Antigravity Secret Vault MCP App while providing:
 *   - Hardware Passkey (Android Fingerprint / iOS FaceID / TouchID / Windows Hello / YubiKey)
 *   - Installable PWA ("Add to Home Screen" standalone app on phone)
 *   - Deep-link prefill from Antigravity MCP App (?add=NAME&hosts=api.example.com)
 *   - Live capability leases + 1-tap Revoke / Revoke All kill switch + Security Audit feed
 */

export const SECRET_VAULT_ICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="128" height="128">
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

export function renderWebManifest() {
  return JSON.stringify(
    {
      name: 'Antigravity Secret Vault',
      short_name: 'Secret Vault',
      description: 'Biometric Passkey admin console for Antigravity Secret Vault deterministic proxy.',
      start_url: '/',
      display: 'standalone',
      background_color: '#0f172a',
      theme_color: '#0f172a',
      icons: [
        {
          src: '/icon.svg',
          sizes: 'any',
          type: 'image/svg+xml',
          purpose: 'any maskable',
        },
      ],
    },
    null,
    2
  );
}

export function renderAdminConsoleHtml() {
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
            <div class="subtitle" id="status-line">Connecting to secret-vaultd…</div>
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
          <input id="admin-token-input" class="input mono" type="password" placeholder="Paste SECRET_VAULT_ADMIN_TOKEN…" />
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
          <input id="s-value" class="input mono" type="password" placeholder="Paste API key…" autocomplete="off" spellcheck="false" />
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
      <div class="subtitle">Hardware-backed ES256 Passkeys (Android Fingerprint, FaceID, TouchID, Windows Hello, YubiKey). Tip: use your browser menu → <strong>Install app / Add to Home Screen</strong> to use Secret Vault like a native phone app.</div>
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
            body: apr.user + ' → ' + apr.targetUser + ': ' + apr.command,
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
              '<div class="title" style="font-size:15px">' + (a.highRisk ? '⚠️ High-Risk Sudo Request' : 'Sudo Approval Requested') + '</div>' +
              '<div class="subtitle mono">' + esc(a.user) + ' → ' + esc(a.targetUser) + ' @ ' + esc(a.hostname) + '</div>' +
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
        ? 'Proxy ' + h.proxyHost + ':' + h.proxyPort + ' · OS-isolated secret-vaultd'
        : 'Connecting…';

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
            '<div class="item"><div><div class="mono" style="font-weight:700">' + esc(l.secretName) + ' <span class="badge">' + esc(l.leaseId) + '</span></div><div class="hint">Hosts: ' + esc((l.allowedHosts || []).join(', ')) + ' · uses: ' + esc(l.uses) + '</div></div>' +
            '<button class="btn small danger" data-revoke="' + esc(l.leaseId) + '">Revoke</button></div>'
          ).join('');

      $('audit-list').innerHTML = state.audit.length === 0
        ? '<div class="subtitle">No proxy events recorded yet.</div>'
        : state.audit.slice(0, 25).map((e) =>
            '<div class="item"><div><span class="badge ' + (e.action === 'BLOCKED_EXFIL' ? 'danger' : e.action === 'ALLOWED_SWAP' ? 'ok' : '') + '">' + esc(e.action) + '</span> <span class="mono">' + esc(e.secretName || '') + (e.targetHost ? ' → ' + esc(e.targetHost) : '') + '</span></div><div class="hint">' + esc(new Date(e.timestamp).toLocaleTimeString()) + '</div></div>'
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
