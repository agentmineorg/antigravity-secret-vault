/**
 * Mobile-first Human Admin Console served directly by secret-vault-daemon.
 * Supports:
 *   - Fingerprint / Passkey unlock & enrollment (Android, iOS, macOS TouchID, Windows Hello, YubiKey)
 *   - Adding/rotating secrets & editing allowed_hosts without touching agent chat/terminal
 *   - Live capability leases & 1-click Revoke / Revoke All kill switch
 *   - Real-time security audit feed (ALLOWED_SWAP / BLOCKED_EXFIL)
 */

export function renderAdminConsoleHtml() {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
  <title>Secret Vault Admin</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #0b1120;
      --card: #131c31;
      --card2: #0f172a;
      --border: rgba(148, 163, 184, 0.22);
      --text: #f1f5f9;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --primary: #2563eb;
      --ok: #34d399;
      --danger: #f87171;
      --warn: #fbbf24;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      font-size: 14px;
      line-height: 1.45;
      padding: 16px;
      padding-bottom: 48px;
    }
    .wrap { max-width: 680px; margin: 0 auto; display: flex; flex-direction: column; gap: 14px; }
    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 16px;
      display: flex;
      flex-direction: column;
      gap: 12px;
    }
    .row { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
    .title { font-size: 18px; font-weight: 700; margin: 0; }
    .subtitle { font-size: 12.5px; color: var(--muted); }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
    .btn {
      padding: 10px 14px;
      border-radius: 10px;
      border: 1px solid transparent;
      font-size: 13.5px;
      font-weight: 600;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
    }
    .btn.full { width: 100%; }
    .btn.primary { background: var(--primary); color: #fff; }
    .btn.secondary { background: transparent; border-color: var(--border); color: var(--text); }
    .btn.danger { background: rgba(239, 68, 68, 0.16); border-color: rgba(248, 113, 113, 0.4); color: var(--danger); }
    .btn.small { padding: 6px 10px; font-size: 12px; border-radius: 8px; }
    .btn:disabled { opacity: 0.55; cursor: not-allowed; }
    .input {
      width: 100%;
      padding: 10px 12px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: var(--card2);
      color: var(--text);
      font-size: 14px;
      outline: none;
    }
    .input:focus { border-color: var(--accent); }
    label { font-size: 11.5px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); display: block; margin-bottom: 4px; }
    .field { display: flex; flex-direction: column; gap: 4px; }
    .banner { padding: 10px 12px; border-radius: 10px; font-size: 13px; }
    .banner.ok { background: rgba(16, 185, 129, 0.14); border: 1px solid rgba(16, 185, 129, 0.35); color: var(--ok); }
    .banner.err { background: rgba(239, 68, 68, 0.14); border: 1px solid rgba(239, 68, 68, 0.35); color: var(--danger); }
    .banner.info { background: rgba(56, 189, 248, 0.12); border: 1px solid rgba(56, 189, 248, 0.3); color: var(--accent); }
    .item {
      background: var(--card2);
      border: 1px solid var(--border);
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
      padding: 2px 7px;
      border-radius: 6px;
      font-size: 11.5px;
      background: rgba(56, 189, 248, 0.14);
      color: var(--accent);
      margin-right: 4px;
      margin-top: 3px;
    }
    .badge.ok { background: rgba(16, 185, 129, 0.16); color: var(--ok); }
    .badge.danger { background: rgba(239, 68, 68, 0.18); color: var(--danger); }
    .badge.warn { background: rgba(245, 158, 11, 0.16); color: var(--warn); }
    .tabs { display: flex; gap: 6px; overflow-x: auto; }
    .tab {
      background: transparent;
      border: 1px solid var(--border);
      color: var(--muted);
      padding: 7px 12px;
      border-radius: 9px;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
    }
    .tab.active { background: rgba(56, 189, 248, 0.14); border-color: rgba(56, 189, 248, 0.4); color: var(--text); }
    .hidden { display: none !important; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <div class="row">
        <div>
          <h1 class="title">Secret Vault Admin</h1>
          <div class="subtitle" id="status-line">Connecting to secret-vaultd…</div>
        </div>
        <div class="row">
          <button class="btn small secondary" id="btn-refresh">Refresh</button>
          <button class="btn small danger hidden" id="btn-lock">Lock</button>
        </div>
      </div>
      <div id="msg"></div>
    </div>

    <div class="card hidden" id="enroll-card">
      <div class="title" style="font-size:15px">Enroll This Device's Fingerprint (Passkey)</div>
      <div class="subtitle">One-time link detected. Tap below to register your phone's fingerprint or laptop biometric key.</div>
      <div class="field">
        <label for="enroll-label">Device Name</label>
        <input id="enroll-label" class="input" value="My Phone (Fingerprint)" />
      </div>
      <button class="btn primary full" id="btn-enroll-passkey">Register Passkey with Fingerprint</button>
    </div>

    <div class="card hidden" id="unlock-card">
      <div class="title" style="font-size:15px">Unlock Vault Admin</div>
      <div class="subtitle">Authenticate with your phone's fingerprint (Passkey) or admin token to add secrets and edit allowed hosts.</div>
      <button class="btn primary full hidden" id="btn-passkey-login">Unlock with Fingerprint / Passkey</button>
      <details>
        <summary class="subtitle" style="cursor:pointer">Or unlock with Admin Token</summary>
        <div style="margin-top:10px;display:flex;flex-direction:column;gap:8px">
          <input id="admin-token-input" class="input mono" type="password" placeholder="Paste SECRET_VAULT_ADMIN_TOKEN…" />
          <button class="btn secondary" id="btn-token-login">Use Admin Token</button>
        </div>
      </details>
    </div>

    <div class="tabs">
      <button class="tab active" data-tab="secrets">Secrets</button>
      <button class="tab" data-tab="leases">Leases & Audit</button>
      <button class="tab" data-tab="passkeys">Passkeys & 2FA</button>
    </div>

    <div class="card" id="tab-secrets">
      <div class="row">
        <div style="font-weight:700">Stored Secrets</div>
        <button class="btn small primary hidden" id="btn-toggle-add">+ Add Secret</button>
      </div>
      <div class="card hidden" id="add-form" style="background:var(--card2)">
        <div class="field">
          <label for="s-name">Secret Name</label>
          <input id="s-name" class="input mono" placeholder="OPENAI_API_KEY" />
        </div>
        <div class="field">
          <label for="s-value">Secret Value</label>
          <input id="s-value" class="input mono" type="password" placeholder="Paste API key…" />
        </div>
        <div class="field">
          <label for="s-hosts">Allowed Proxy Hosts (comma-separated)</label>
          <input id="s-hosts" class="input mono" placeholder="api.openai.com, *.googleapis.com" />
        </div>
        <div class="field">
          <label for="s-desc">Description (optional)</label>
          <input id="s-desc" class="input" placeholder="Production key" />
        </div>
        <div class="field hidden" id="s-totp-wrap">
          <label for="s-totp">2FA Code (6 digits)</label>
          <input id="s-totp" class="input mono" inputmode="numeric" maxlength="6" placeholder="123456" />
        </div>
        <div class="row">
          <button class="btn secondary" id="btn-cancel-add">Cancel</button>
          <button class="btn primary" id="btn-save-secret">Save Secret</button>
        </div>
      </div>
      <div id="secrets-list"></div>
    </div>

    <div class="card hidden" id="tab-leases">
      <div class="row">
        <div style="font-weight:700">Active Capability Leases</div>
        <button class="btn small danger" id="btn-revoke-all">Revoke All</button>
      </div>
      <div id="leases-list"></div>
      <div style="font-weight:700;margin-top:8px">Recent Security Audit</div>
      <div id="audit-list"></div>
    </div>

    <div class="card hidden" id="tab-passkeys">
      <div class="row">
        <div style="font-weight:700">Registered Passkeys (Fingerprints)</div>
        <button class="btn small primary hidden" id="btn-add-passkey">+ Enroll This Device</button>
      </div>
      <div class="subtitle">Passkeys use hardware-backed ECDSA P-256 keys (FaceID / TouchID / Android Fingerprint). Works on HTTPS (Tailscale Serve) or localhost.</div>
      <div id="passkeys-list"></div>
    </div>
  </div>

  <script>
    const state = {
      unlocked: false,
      adminToken: sessionStorage.getItem('sv_admin_token') || '',
      enrollToken: new URLSearchParams(location.search).get('enroll') || '',
      health: null,
      secrets: [],
      leases: [],
      audit: [],
      passkeys: [],
      tab: 'secrets',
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

    async function refresh() {
      try {
        const [health, sec, ls, aud, auth] = await Promise.all([
          api('/health', { method: 'GET' }),
          api('/secrets', { method: 'GET' }),
          api('/leases', { method: 'GET' }),
          api('/audit?limit=30', { method: 'GET' }),
          api('/auth/status', { method: 'GET' }),
        ]);
        state.health = health;
        state.secrets = sec.secrets || [];
        state.leases = ls.leases || [];
        state.audit = aud.audit || [];
        state.passkeys = auth.passkeys || [];
        state.unlocked = Boolean(auth.authenticated);
        render();
      } catch (err) {
        notify(err.message, 'err');
      }
    }

    async function enrollPasskey(label) {
      if (!window.PublicKeyCredential) {
        throw new Error('Passkeys require HTTPS (Tailscale Serve) or localhost in a modern browser.');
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
      if (location.search.includes('enroll=')) {
        history.replaceState({}, '', location.pathname);
      }
      notify('Passkey registered! You can now unlock Secret Vault with your fingerprint.', 'ok');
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
      notify('Unlocked with Fingerprint / Passkey (15 min session).', 'ok');
      await refresh();
    }

    function render() {
      const h = state.health;
      $('status-line').textContent = h
        ? 'Proxy: ' + h.proxyHost + ':' + h.proxyPort + ' · ' + state.secrets.length + ' secrets · ' + state.passkeys.length + ' passkey(s)' + (state.unlocked ? ' · UNLOCKED' : ' · LOCKED')
        : 'Connecting…';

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
        ? '<div class="subtitle">No secrets stored in this daemon yet.</div>'
        : state.secrets.map((s) =>
            '<div class="item"><div><div class="mono" style="font-weight:700">' + esc(s.name) + ' <span class="badge">' + esc(s.masked) + '</span></div><div>' +
            (s.allowedHosts?.length ? s.allowedHosts.map((x) => '<span class="badge ok mono">' + esc(x) + '</span>').join('') : '<span class="badge warn">No proxy hosts</span>') +
            '</div></div>' +
            (state.unlocked ? '<div class="row"><button class="btn small secondary" data-edit-hosts="' + esc(s.name) + '">Hosts</button><button class="btn small danger" data-del-secret="' + esc(s.name) + '">Delete</button></div>' : '') +
            '</div>'
          ).join('');

      const activeLeases = state.leases.filter((l) => l.active);
      $('leases-list').innerHTML = activeLeases.length === 0
        ? '<div class="subtitle">No active leases.</div>'
        : activeLeases.map((l) =>
            '<div class="item"><div><div class="mono" style="font-weight:700">' + esc(l.secretName) + ' · ' + esc(l.leaseId) + '</div><div class="subtitle">Hosts: ' + esc((l.allowedHosts || []).join(', ')) + ' · uses: ' + esc(l.uses) + '</div></div>' +
            '<button class="btn small danger" data-revoke="' + esc(l.leaseId) + '">Revoke</button></div>'
          ).join('');

      $('audit-list').innerHTML = state.audit.length === 0
        ? '<div class="subtitle">No audit events yet.</div>'
        : state.audit.slice(0, 20).map((e) =>
            '<div class="item"><div><span class="badge ' + (e.action === 'BLOCKED_EXFIL' ? 'danger' : e.action === 'ALLOWED_SWAP' ? 'ok' : '') + '">' + esc(e.action) + '</span> <span class="mono">' + esc(e.secretName || '') + (e.targetHost ? ' → ' + esc(e.targetHost) : '') + '</span></div><div class="subtitle">' + esc(e.timestamp) + '</div></div>'
          ).join('');

      $('passkeys-list').innerHTML = state.passkeys.length === 0
        ? '<div class="subtitle">No Passkeys enrolled yet. Run <code>sudo secret-vault-admin enroll-passkey</code> to get a 1-tap enrollment link for your phone.</div>'
        : state.passkeys.map((p) =>
            '<div class="item"><div><div style="font-weight:700">' + esc(p.label) + '</div><div class="subtitle mono">rpId: ' + esc(p.rpId) + ' · added: ' + esc(p.createdAt || '') + '</div></div>' +
            (state.unlocked ? '<button class="btn small danger" data-del-pk="' + esc(p.credentialId) + '">Remove</button>' : '') +
            '</div>'
          ).join('');

      document.querySelectorAll('[data-revoke]').forEach((b) => b.onclick = async () => {
        try { await api('/leases/' + encodeURIComponent(b.dataset.revoke), { method: 'DELETE' }); notify('Lease revoked.'); refresh(); } catch (e) { notify(e.message, 'err'); }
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
        const next = prompt('Allowed hosts for ' + b.dataset.editHosts + ' (comma-separated):', (cur?.allowedHosts || []).join(', '));
        if (next === null) return;
        try {
          const totpCode = state.health?.totp?.enabled ? (prompt('Enter 6-digit 2FA code:') || '') : undefined;
          await api('/admin/secrets/' + encodeURIComponent(b.dataset.editHosts) + '/policy', {
            method: 'PATCH',
            body: JSON.stringify({ allowedHosts: next, totpCode }),
          });
          notify('Updated hosts for ' + b.dataset.editHosts);
          refresh();
        } catch (e) { notify(e.message, 'err'); }
      });
      document.querySelectorAll('[data-del-pk]').forEach((b) => b.onclick = async () => {
        if (!confirm('Remove this Passkey?')) return;
        try { await api('/admin/passkeys/' + encodeURIComponent(b.dataset.delPk), { method: 'DELETE' }); notify('Passkey removed.'); refresh(); } catch (e) { notify(e.message, 'err'); }
      });
    }

    document.querySelectorAll('.tab').forEach((el) => el.onclick = () => { state.tab = el.dataset.tab; render(); });
    $('btn-refresh').onclick = () => refresh();
    $('btn-lock').onclick = async () => {
      state.adminToken = '';
      sessionStorage.removeItem('sv_admin_token');
      await api('/auth/logout', { method: 'POST', body: '{}' }).catch(() => {});
      notify('Vault Admin locked.', 'info');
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
    $('btn-toggle-add').onclick = () => $('add-form').classList.toggle('hidden');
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
        notify('Secret saved & encrypted.', 'ok');
        refresh();
      } catch (e) { notify(e.message, 'err'); }
    };
    $('btn-revoke-all').onclick = async () => {
      try { await api('/leases/revoke-all', { method: 'POST', body: '{}' }); notify('All active leases revoked.', 'info'); refresh(); } catch (e) { notify(e.message, 'err'); }
    };

    refresh();
  </script>
</body>
</html>`;
}
