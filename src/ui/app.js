import {
  App,
  applyDocumentTheme,
  applyHostStyleVariables,
} from '@modelcontextprotocol/ext-apps';

const app = new App({ name: 'Secret Vault', version: '0.4.0' }, {});

const state = {
  mode: 'manage', // 'request' | 'manage'
  activeTab: 'secrets', // 'secrets' | 'proxy' | 'security'
  request: null,
  secrets: [],
  totp: { enabled: false, updatedAt: null },
  totpSetup: null, // { secretBase32, otpauthUri }
  daemon: { connected: false, controlUrl: null, proxyUrl: null, leases: [], audit: [] },
  vaultPath: '',
  canMessage: false,
  saving: false,
  savedNotice: null, // { text }
  error: '',
  editingName: null, // when replacing secret value in manage view
  editingPolicyName: null, // when editing allowedHosts only
  showAddForm: false,
  revealed: false,
};

function applyHostContext(ctx) {
  if (!ctx) return;
  if (ctx.theme) applyDocumentTheme(ctx.theme);
  if (ctx.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
}

function escapeHtml(str) {
  return String(str ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function formatDate(iso) {
  if (!iso) return '';
  try {
    const d = new Date(iso);
    return d.toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return '';
  }
}

function normalizeNameInput(v) {
  return String(v ?? '')
    .toUpperCase()
    .replace(/[^A-Z0-9_]/g, '_')
    .replace(/^[^A-Z]+/, '');
}

async function refreshVault() {
  try {
    const res = await app.callServerTool({ name: 'vault_list_secrets', arguments: {} });
    const sc = res?.structuredContent;
    if (sc) {
      if (Array.isArray(sc.secrets)) state.secrets = sc.secrets;
      if (sc.totp) state.totp = sc.totp;
      if (sc.daemon) state.daemon = sc.daemon;
      if (sc.vaultPath) state.vaultPath = sc.vaultPath;
      render();
    }
  } catch (err) {
    state.error = err?.message || 'Failed to load vault state.';
    render();
  }
}

async function handleSave({ name, value, description, allowedHosts, totpCode, notifyAgent }) {
  const cleanName = String(name || '').trim().toUpperCase();
  const cleanValue = String(value || '').trim();
  if (!/^[A-Z][A-Z0-9_]{0,127}$/.test(cleanName)) {
    state.error = 'Secret name must be UPPER_SNAKE_CASE (e.g. GEMINI_API_KEY).';
    render();
    return;
  }
  if (!cleanValue) {
    state.error = 'Please enter a secret value.';
    render();
    return;
  }

  state.saving = true;
  state.error = '';
  render();

  try {
    const res = await app.callServerTool({
      name: 'vault_save_secret',
      arguments: {
        name: cleanName,
        value: cleanValue,
        description: String(description || '').trim(),
        allowedHosts: String(allowedHosts ?? '').trim(),
        totpCode: String(totpCode || '').trim() || undefined,
      },
    });

    if (res?.isError) {
      throw new Error(res.content?.[0]?.text || 'Could not save secret.');
    }

    const sc = res?.structuredContent || {};
    if (Array.isArray(sc.secrets)) state.secrets = sc.secrets;
    if (sc.totp) state.totp = sc.totp;
    if (sc.vaultPath) state.vaultPath = sc.vaultPath;

    const saved = sc.saved || { name: cleanName, masked: '••••••••', allowedHosts: [] };
    let notified = false;

    if (notifyAgent && state.canMessage) {
      const proxyFlag = saved.allowedHosts?.length ? ' --proxy' : '';
      const hostNote = saved.allowedHosts?.length
        ? ` (pinned to ${saved.allowedHosts.join(', ')})`
        : '';
      try {
        await app.sendMessage({
          role: 'user',
          content: [
            {
              type: 'text',
              text: `I securely saved ${saved.name} (${saved.masked})${hostNote} in Secret Vault. You can continue using secret-vault-run${proxyFlag}.`,
            },
          ],
        });
        notified = true;
      } catch {
        notified = false;
      }
    }

    state.saving = false;
    state.revealed = false;
    state.editingName = null;
    state.editingPolicyName = null;
    state.showAddForm = false;
    state.savedNotice = {
      text: `${saved.name} saved (${saved.masked})${saved.allowedHosts?.length ? ` · hosts: ${saved.allowedHosts.join(', ')}` : ''}${notified ? ' · Agent notified' : ''}`,
    };
    if (state.request && state.request.name === saved.name) {
      state.request.exists = true;
      state.request.masked = saved.masked;
      state.request.allowedHosts = saved.allowedHosts || [];
    }
    render();
  } catch (err) {
    state.saving = false;
    state.error = err?.message || 'Error saving secret.';
    render();
  }
}

async function handleUpdatePolicy({ name, allowedHosts, description, totpCode }) {
  state.saving = true;
  state.error = '';
  render();
  try {
    const res = await app.callServerTool({
      name: 'vault_update_policy',
      arguments: {
        name,
        allowedHosts: String(allowedHosts ?? '').trim(),
        description,
        totpCode: String(totpCode || '').trim() || undefined,
      },
    });
    if (res?.isError) {
      throw new Error(res.content?.[0]?.text || 'Failed to update host policy.');
    }
    const sc = res?.structuredContent || {};
    if (Array.isArray(sc.secrets)) state.secrets = sc.secrets;
    state.saving = false;
    state.editingPolicyName = null;
    state.savedNotice = { text: `Updated proxy host policy for ${name}.` };
    render();
  } catch (err) {
    state.saving = false;
    state.error = err?.message || 'Error updating host policy.';
    render();
  }
}

async function handleDelete(name, totpCode) {
  state.error = '';
  try {
    const res = await app.callServerTool({
      name: 'vault_delete_secret',
      arguments: { name, totpCode: String(totpCode || '').trim() || undefined },
    });
    if (res?.isError) {
      throw new Error(res.content?.[0]?.text || 'Error deleting secret.');
    }
    if (res?.structuredContent?.secrets) {
      state.secrets = res.structuredContent.secrets;
    }
    state.savedNotice = { text: `Deleted ${name}.` };
    render();
  } catch (err) {
    state.error = err?.message || 'Error deleting secret.';
    render();
  }
}

async function handleStartTotpSetup() {
  state.error = '';
  try {
    const res = await app.callServerTool({ name: 'vault_totp_setup', arguments: {} });
    if (res?.isError) throw new Error(res.content?.[0]?.text || 'Failed to start 2FA setup.');
    state.totpSetup = res.structuredContent;
    render();
  } catch (err) {
    state.error = err?.message || 'Failed to start 2FA setup.';
    render();
  }
}

async function handleEnableTotp(code) {
  if (!state.totpSetup?.secretBase32) return;
  state.saving = true;
  state.error = '';
  render();
  try {
    const res = await app.callServerTool({
      name: 'vault_totp_enable',
      arguments: { secretBase32: state.totpSetup.secretBase32, code: String(code || '').trim() },
    });
    if (res?.isError) throw new Error(res.content?.[0]?.text || 'Invalid 2FA code.');
    state.totp = res.structuredContent?.totp || { enabled: true };
    state.totpSetup = null;
    state.saving = false;
    state.savedNotice = { text: '2FA (TOTP) enabled. Sensitive vault changes now require a 6-digit code.' };
    render();
  } catch (err) {
    state.saving = false;
    state.error = err?.message || 'Failed to enable 2FA.';
    render();
  }
}

async function handleDisableTotp(code) {
  state.saving = true;
  state.error = '';
  render();
  try {
    const res = await app.callServerTool({
      name: 'vault_totp_disable',
      arguments: { code: String(code || '').trim() },
    });
    if (res?.isError) throw new Error(res.content?.[0]?.text || 'Invalid 2FA code.');
    state.totp = res.structuredContent?.totp || { enabled: false };
    state.saving = false;
    state.savedNotice = { text: '2FA (TOTP) disabled.' };
    render();
  } catch (err) {
    state.saving = false;
    state.error = err?.message || 'Failed to disable 2FA.';
    render();
  }
}

async function handleRevokeLease(leaseId) {
  state.error = '';
  try {
    const res = await app.callServerTool({ name: 'vault_revoke_lease', arguments: { leaseId } });
    if (res?.isError) throw new Error(res.content?.[0]?.text || 'Failed to revoke lease.');
    if (res?.structuredContent?.daemon) state.daemon = res.structuredContent.daemon;
    state.savedNotice = { text: `Revoked lease ${leaseId}.` };
    render();
  } catch (err) {
    state.error = err?.message || 'Failed to revoke lease.';
    render();
  }
}

async function handleRevokeAllLeases() {
  state.error = '';
  try {
    const res = await app.callServerTool({ name: 'vault_revoke_all_leases', arguments: {} });
    if (res?.isError) throw new Error(res.content?.[0]?.text || 'Failed to revoke leases.');
    if (res?.structuredContent?.daemon) state.daemon = res.structuredContent.daemon;
    state.savedNotice = { text: 'Revoked all active proxy leases.' };
    render();
  } catch (err) {
    state.error = err?.message || 'Failed to revoke leases.';
    render();
  }
}

function buildAdminLink(baseUrl, query = '') {
  if (!baseUrl) return '';
  return `${baseUrl.replace(/\/$/, '')}/${query ? `?${query}` : ''}`;
}

function renderDaemonBridgeBanner(query = '') {
  const d = state.daemon;
  if (!d?.connected) return '';
  const phoneUrl = buildAdminLink(d.publicAdminUrl, query);
  const localUrl = buildAdminLink(d.localAdminUrl || d.controlUrl, query);
  return `
    <div class="bridge-box">
      <div class="bridge-top">
        <div>
          <div class="secret-name status-ok">OS-Isolated Daemon Active (secret-vaultd)</div>
          <div class="hint">Raw secrets live outside your agent user (${d.passkeysCount || 0} Passkey${d.passkeysCount === 1 ? '' : 's'} enrolled). Approve edits with your fingerprint:</div>
        </div>
      </div>
      <div class="btn-group" style="flex-wrap:wrap">
        ${
          phoneUrl
            ? `<a class="btn small primary" style="text-decoration:none" href="${escapeHtml(phoneUrl)}" target="_blank" rel="noopener">Open Biometric Vault (Tailscale) ↗</a>`
            : ''
        }
        ${
          localUrl
            ? `<a class="btn small secondary" style="text-decoration:none" href="${escapeHtml(localUrl)}" target="_blank" rel="noopener">Open Local Vault ↗</a>`
            : ''
        }
        <button type="button" class="btn small secondary" id="bridge-refresh">Refresh</button>
      </div>
    </div>
  `;
}

function renderRequestView(root) {
  const req = state.request || {
    name: '',
    label: 'Save a secret',
    description: 'Encrypted at rest (AES-256-GCM). Never sent to the model.',
    placeholder: 'Paste secret value…',
    exists: false,
    masked: null,
    allowedHosts: [],
    suggestedHosts: [],
  };

  const defaultHosts = req.allowedHosts?.length
    ? req.allowedHosts.join(', ')
    : req.suggestedHosts?.length
      ? req.suggestedHosts.join(', ')
      : '';

  const deepQuery = req.name
    ? `add=${encodeURIComponent(req.name)}${defaultHosts ? `&hosts=${encodeURIComponent(defaultHosts)}` : ''}`
    : '';
  const isDaemonIsolated = Boolean(state.daemon?.connected);

  const lockIcon = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`;
  const shieldIcon = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>`;

  root.innerHTML = `
    <div class="card">
      <div class="header">
        <div class="title-row">
          <span class="icon-badge">${lockIcon}</span>
          <div>
            <div class="title">${escapeHtml(req.label)}</div>
            <div class="subtitle">${escapeHtml(req.description)}</div>
          </div>
        </div>
        <button type="button" class="link-btn" id="switch-manage">
          Vault (${state.secrets.length})
        </button>
      </div>

      ${state.savedNotice ? `<div class="banner success">${escapeHtml(state.savedNotice.text)}</div>` : ''}
      ${state.error ? `<div class="banner danger">${escapeHtml(state.error)}</div>` : ''}
      ${isDaemonIsolated ? renderDaemonBridgeBanner(deepQuery) : ''}

      <div class="form">
        <div class="field">
          <label for="secret-name">Secret Name</label>
          <input
            id="secret-name"
            type="text"
            class="input mono"
            value="${escapeHtml(req.name)}"
            placeholder="OPENAI_API_KEY"
            autocomplete="off"
            spellcheck="false"
            ${req.name ? '' : 'autofocus'}
          />
          ${
            req.exists && req.masked
              ? `<div class="hint">Currently stored as <span class="mono">${escapeHtml(req.masked)}</span> — saving will replace it.</div>`
              : ''
          }
        </div>

        <div class="field">
          <label for="secret-value">Secret Value</label>
          <div class="password-wrap">
            <input
              id="secret-value"
              type="${state.revealed ? 'text' : 'password'}"
              class="input mono"
              placeholder="${escapeHtml(req.placeholder)}"
              autocomplete="off"
              spellcheck="false"
              ${req.name ? 'autofocus' : ''}
            />
            <button type="button" class="icon-btn" id="toggle-reveal" title="Show/Hide">
              ${state.revealed ? 'Hide' : 'Show'}
            </button>
          </div>
        </div>

        <div class="field">
          <label for="secret-hosts">Allowed Proxy Hosts (Host-Pinning Whitelist)</label>
          <input
            id="secret-hosts"
            type="text"
            class="input mono"
            value="${escapeHtml(defaultHosts)}"
            placeholder="api.openai.com, *.googleapis.com"
            autocomplete="off"
            spellcheck="false"
          />
          <div class="hint">In <code>--proxy</code> mode, the real secret is swapped ONLY on requests to these hosts. Unauthorized hosts are blocked.</div>
        </div>

        ${
          state.totp?.enabled
            ? `<div class="field">
                 <label for="req-totp">2FA Verification Code (6 digits)</label>
                 <input id="req-totp" type="text" inputmode="numeric" maxlength="6" class="input mono" placeholder="123456" autocomplete="one-time-code" />
               </div>`
            : ''
        }

        <div class="actions">
          <div class="trust-pill">${shieldIcon}<span>AES-256-GCM · Host-pinned proxy ready</span></div>
          <div class="btn-group">
            <button type="button" class="btn primary" id="save-submit" ${state.saving ? 'disabled' : ''}>
              ${state.saving ? 'Saving…' : state.canMessage ? 'Save & Continue' : 'Save Securely'}
            </button>
          </div>
        </div>
      </div>
    </div>
  `;

  const nameEl = root.querySelector('#secret-name');
  const valEl = root.querySelector('#secret-value');
  const hostsEl = root.querySelector('#secret-hosts');
  const totpEl = root.querySelector('#req-totp');

  root.querySelector('#bridge-refresh')?.addEventListener('click', () => refreshVault());
  root.querySelector('#switch-manage')?.addEventListener('click', () => {
    state.mode = 'manage';
    state.error = '';
    render();
  });

  root.querySelector('#toggle-reveal')?.addEventListener('click', () => {
    const curVal = valEl.value;
    const curName = nameEl.value;
    const curHosts = hostsEl.value;
    state.revealed = !state.revealed;
    if (state.request) {
      state.request.name = curName;
      state.request.allowedHosts = curHosts ? curHosts.split(',').map((s) => s.trim()).filter(Boolean) : [];
    }
    render();
    const nextVal = root.querySelector('#secret-value');
    if (nextVal) {
      nextVal.value = curVal;
      nextVal.focus();
    }
  });

  const submit = (notifyAgent) => {
    const name = normalizeNameInput(nameEl.value);
    const value = valEl.value;
    const allowedHosts = hostsEl.value;
    const totpCode = totpEl?.value || '';
    valEl.value = '';
    handleSave({ name, value, description: req.label, allowedHosts, totpCode, notifyAgent });
  };

  root.querySelector('#save-submit')?.addEventListener('click', () => submit(state.canMessage));
  valEl?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      submit(state.canMessage);
    }
  });
}

function renderSecretsTab() {
  const isDaemon = Boolean(state.daemon?.connected);
  const showForm = !isDaemon && (state.showAddForm || Boolean(state.editingName));
  const prefillName = state.editingName || '';
  const editingSecret = state.secrets.find((s) => s.name === prefillName);
  const policySecret = !isDaemon ? state.secrets.find((s) => s.name === state.editingPolicyName) : null;

  const rows =
    state.secrets.length === 0
      ? `<div class="empty">No secrets stored yet.${
          isDaemon
            ? ' Open your Biometric Vault Console above to add secrets with your fingerprint.'
            : ' Click <strong>+ Add Secret</strong> to store an API key with host-pinning protection.'
        }</div>`
      : state.secrets
          .map((s) => {
            const hostBadges = s.allowedHosts?.length
              ? s.allowedHosts.map((h) => `<span class="host-badge mono">${escapeHtml(h)}</span>`).join('')
              : `<span class="warn-badge">No proxy hosts</span>`;
            const isDaemonSecret = s.source === 'daemon' || isDaemon;
            return `
          <div class="secret-row">
            <div class="secret-info">
              <div class="secret-name mono">${escapeHtml(s.name)} ${
                isDaemonSecret ? `<span class="isolated-badge">secret-vaultd</span>` : ''
              }</div>
              <div class="secret-meta">
                <span class="mono mask-badge">${escapeHtml(s.masked)}</span>
                ${hostBadges}
                ${s.description ? `<span>· ${escapeHtml(s.description)}</span>` : ''}
                ${s.updatedAt ? `<span>· ${escapeHtml(formatDate(s.updatedAt))}</span>` : ''}
              </div>
            </div>
            ${
              isDaemonSecret
                ? `<div class="row-actions">
                     <a class="btn small secondary" style="text-decoration:none" href="${escapeHtml(
                       buildAdminLink(state.daemon?.publicAdminUrl || state.daemon?.localAdminUrl, `add=${encodeURIComponent(s.name)}`)
                     )}" target="_blank" rel="noopener">Manage ↗</a>
                   </div>`
                : `<div class="row-actions">
                     <button type="button" class="btn small secondary" data-policy="${escapeHtml(s.name)}">Hosts</button>
                     <button type="button" class="btn small secondary" data-replace="${escapeHtml(s.name)}">Rotate</button>
                     <button type="button" class="btn small danger-ghost" data-delete="${escapeHtml(s.name)}">Delete</button>
                   </div>`
            }
          </div>`;
          })
          .join('');

  return `
    ${isDaemon ? renderDaemonBridgeBanner() : ''}
    ${
      showForm
        ? `<div class="add-box">
             <div class="field-row">
               <div class="field">
                 <label for="m-name">Name</label>
                 <input id="m-name" class="input mono" type="text" value="${escapeHtml(prefillName)}" placeholder="OPENAI_API_KEY" autocomplete="off" spellcheck="false" />
               </div>
               <div class="field">
                 <label for="m-desc">Description (optional)</label>
                 <input id="m-desc" class="input" type="text" value="${escapeHtml(editingSecret?.description || '')}" placeholder="Production API key" autocomplete="off" />
               </div>
             </div>
             <div class="field">
               <label for="m-value">Secret Value</label>
               <div class="password-wrap">
                 <input id="m-value" class="input mono" type="${state.revealed ? 'text' : 'password'}" placeholder="Paste secret value…" autocomplete="off" spellcheck="false" />
                 <button type="button" class="icon-btn" id="m-reveal">${state.revealed ? 'Hide' : 'Show'}</button>
               </div>
             </div>
             <div class="field">
               <label for="m-hosts">Allowed Proxy Hosts (comma-separated)</label>
               <input id="m-hosts" class="input mono" type="text" value="${escapeHtml((editingSecret?.allowedHosts || []).join(', '))}" placeholder="api.openai.com, *.googleapis.com" autocomplete="off" spellcheck="false" />
             </div>
             ${
               state.totp?.enabled
                 ? `<div class="field">
                      <label for="m-totp">2FA Code (6 digits)</label>
                      <input id="m-totp" class="input mono" type="text" inputmode="numeric" maxlength="6" placeholder="123456" autocomplete="one-time-code" />
                    </div>`
                 : ''
             }
             <div class="actions end">
               <button type="button" class="btn secondary" id="m-cancel">Cancel</button>
               <button type="button" class="btn primary" id="m-save" ${state.saving ? 'disabled' : ''}>
                 ${state.saving ? 'Saving…' : prefillName ? 'Update Secret' : 'Save Secret'}
               </button>
             </div>
           </div>`
        : ''
    }

    ${
      policySecret
        ? `<div class="add-box">
             <div class="subtitle"><strong>Host Policy for <span class="mono">${escapeHtml(policySecret.name)}</span></strong></div>
             <div class="field">
               <label for="p-hosts">Allowed Proxy Hosts (comma-separated)</label>
               <input id="p-hosts" class="input mono" type="text" value="${escapeHtml((policySecret.allowedHosts || []).join(', '))}" placeholder="${escapeHtml((policySecret.suggestedHosts || ['api.example.com']).join(', '))}" autocomplete="off" spellcheck="false" />
               ${
                 policySecret.suggestedHosts?.length
                   ? `<div class="hint">Suggested: <span class="mono">${escapeHtml(policySecret.suggestedHosts.join(', '))}</span></div>`
                   : ''
               }
             </div>
             ${
               state.totp?.enabled
                 ? `<div class="field">
                      <label for="p-totp">2FA Code (6 digits)</label>
                      <input id="p-totp" class="input mono" type="text" inputmode="numeric" maxlength="6" placeholder="123456" autocomplete="one-time-code" />
                    </div>`
                 : ''
             }
             <div class="actions end">
               <button type="button" class="btn secondary" id="p-cancel">Cancel</button>
               <button type="button" class="btn primary" id="p-save" ${state.saving ? 'disabled' : ''}>Save Host Policy</button>
             </div>
           </div>`
        : ''
    }

    <div class="secret-list">${rows}</div>
  `;
}

function renderProxyTab() {
  const d = state.daemon || { connected: false, leases: [], audit: [] };
  const activeLeases = (d.leases || []).filter((l) => l.active);

  const leasesHtml =
    activeLeases.length === 0
      ? `<div class="empty">${
          d.connected
            ? 'No active capability leases right now.'
            : 'No persistent daemon detected. Ephemeral per-command proxy still works automatically via <code>secret-vault-run --proxy</code>.'
        }</div>`
      : activeLeases
          .map(
            (l) => `
          <div class="secret-row">
            <div class="secret-info">
              <div class="secret-name mono">${escapeHtml(l.secretName)} <span class="mask-badge">${escapeHtml(l.leaseId)}</span></div>
              <div class="secret-meta">
                ${(l.allowedHosts || []).map((h) => `<span class="host-badge mono">${escapeHtml(h)}</span>`).join('')}
                <span>· uses: ${escapeHtml(l.uses)}</span>
                <span>· expires: ${escapeHtml(formatDate(l.expiresAt))}</span>
              </div>
            </div>
            <div class="row-actions">
              <button type="button" class="btn small danger-ghost" data-revoke="${escapeHtml(l.leaseId)}">Revoke</button>
            </div>
          </div>`
          )
          .join('');

  const auditHtml =
    (d.audit || []).length === 0
      ? `<div class="hint">No proxy audit events recorded yet.</div>`
      : (d.audit || [])
          .slice(0, 20)
          .map((e) => {
            const cls =
              e.action === 'BLOCKED_EXFIL' || e.action === 'REVOKED_LEASE' || e.action === 'EXPIRED_LEASE'
                ? 'audit-danger'
                : e.action === 'ALLOWED_SWAP'
                  ? 'audit-ok'
                  : 'audit-neutral';
            return `
            <div class="audit-row">
              <span class="audit-pill ${cls}">${escapeHtml(e.action)}</span>
              <span class="mono">${escapeHtml(e.secretName || '')}</span>
              ${e.targetHost ? `<span class="mono">→ ${escapeHtml(e.targetHost)}</span>` : ''}
              <span class="audit-time">${escapeHtml(formatDate(e.timestamp))}</span>
            </div>`;
          })
          .join('');

  return `
    <div class="add-box">
      <div class="actions">
        <div>
          <div class="secret-name">Daemon Status: ${
            d.connected
              ? `<span class="status-ok">Connected (${escapeHtml(d.proxyUrl || d.controlUrl)})</span>`
              : `<span class="status-muted">On-demand ephemeral mode</span>`
          }</div>
          <div class="hint">Run <code>scripts/install-hardened-daemon.sh</code> for OS-isolated <code>secret-vaultd</code> daemon mode.</div>
        </div>
        <div class="btn-group">
          <button type="button" class="btn small secondary" id="refresh-daemon">Refresh</button>
          ${
            d.connected && activeLeases.length > 0
              ? `<button type="button" class="btn small danger-ghost" id="revoke-all">Revoke All</button>`
              : ''
          }
        </div>
      </div>
    </div>

    <div class="section-label">Active Capability Leases (${activeLeases.length})</div>
    <div class="secret-list">${leasesHtml}</div>

    <div class="section-label">Recent Security Audit</div>
    <div class="audit-list">${auditHtml}</div>
  `;
}

function renderSecurityTab() {
  const enabled = Boolean(state.totp?.enabled);

  if (enabled) {
    return `
      <div class="add-box">
        <div class="secret-name status-ok">2FA (TOTP) Protection is Active</div>
        <div class="subtitle">Saving secrets, editing allowed proxy hosts, and deleting entries require a fresh single-use 6-digit code from your authenticator app (replay-protected).</div>
        <div class="field">
          <label for="totp-disable-code">Enter 6-digit code to disable 2FA</label>
          <div class="password-wrap">
            <input id="totp-disable-code" class="input mono" type="text" inputmode="numeric" maxlength="6" placeholder="123456" autocomplete="one-time-code" />
            <button type="button" class="btn danger-ghost" id="totp-disable-btn" ${state.saving ? 'disabled' : ''}>Disable 2FA</button>
          </div>
        </div>
      </div>
    `;
  }

  if (state.totpSetup) {
    return `
      <div class="add-box">
        <div class="secret-name">Enroll Authenticator App (Google Authenticator / 1Password / Aegis)</div>
        <div class="subtitle">Add this secret key manually in your authenticator app, then enter the 6-digit code below to activate replay-protected 2FA.</div>
        <div class="field">
          <label>Setup Key (Base32)</label>
          <input class="input mono" type="text" readonly value="${escapeHtml(state.totpSetup.secretBase32)}" />
        </div>
        <div class="field">
          <label>otpauth:// URI</label>
          <input class="input mono" type="text" readonly value="${escapeHtml(state.totpSetup.otpauthUri)}" />
        </div>
        <div class="field">
          <label for="totp-verify-code">Verify 6-digit Code</label>
          <div class="password-wrap">
            <input id="totp-verify-code" class="input mono" type="text" inputmode="numeric" maxlength="6" placeholder="123456" autocomplete="one-time-code" autofocus />
            <button type="button" class="btn primary" id="totp-enable-btn" ${state.saving ? 'disabled' : ''}>Verify & Enable</button>
          </div>
        </div>
        <div class="actions end">
          <button type="button" class="btn small secondary" id="totp-cancel-btn">Cancel</button>
        </div>
      </div>
    `;
  }

  return `
    <div class="add-box">
      <div class="secret-name">Optional 2FA (TOTP) Guard</div>
      <div class="subtitle">Require a single-use 6-digit authenticator code (30s rotating, replay-protected) before adding secrets, modifying <code>allowed_hosts</code>, or deleting keys.</div>
      <div class="actions">
        <button type="button" class="btn primary" id="totp-start-btn">Enable 2FA (TOTP)</button>
      </div>
    </div>
  `;
}

function renderManageView(root) {
  const lockIcon = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`;
  const showForm = state.showAddForm || Boolean(state.editingName);
  const activeLeasesCount = (state.daemon?.leases || []).filter((l) => l.active).length;

  root.innerHTML = `
    <div class="card">
      <div class="header">
        <div class="title-row">
          <span class="icon-badge">${lockIcon}</span>
          <div>
            <div class="title">Secret Vault</div>
            <div class="subtitle">AES-256-GCM · Deterministic host-pinned proxy · ${state.totp?.enabled ? '2FA ON' : 'Zero-exposure'}</div>
          </div>
        </div>
        <div class="btn-group">
          ${
            state.request
              ? `<button type="button" class="btn small secondary" id="back-request">Back</button>`
              : ''
          }
          ${
            state.activeTab === 'secrets' && !state.daemon?.connected
              ? `<button type="button" class="btn small primary" id="toggle-add">${showForm ? 'Close' : '+ Add Secret'}</button>`
              : ''
          }
        </div>
      </div>

      <div class="tabs">
        <button type="button" class="tab ${state.activeTab === 'secrets' ? 'active' : ''}" data-tab="secrets">Secrets (${state.secrets.length})</button>
        <button type="button" class="tab ${state.activeTab === 'proxy' ? 'active' : ''}" data-tab="proxy">Proxy & Leases (${activeLeasesCount})</button>
        <button type="button" class="tab ${state.activeTab === 'security' ? 'active' : ''}" data-tab="security">2FA ${state.totp?.enabled ? '●' : ''}</button>
      </div>

      ${state.savedNotice ? `<div class="banner success">${escapeHtml(state.savedNotice.text)}</div>` : ''}
      ${state.error ? `<div class="banner danger">${escapeHtml(state.error)}</div>` : ''}

      ${
        state.activeTab === 'secrets'
          ? renderSecretsTab()
          : state.activeTab === 'proxy'
            ? renderProxyTab()
            : renderSecurityTab()
      }

      <div class="footer">
        <span class="mono">${escapeHtml(state.vaultPath || 'Local 0600 vault')}</span>
      </div>
    </div>
  `;

  root.querySelectorAll('[data-tab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.activeTab = btn.getAttribute('data-tab');
      state.error = '';
      render();
      if (state.activeTab === 'proxy') refreshVault();
    });
  });

  root.querySelector('#back-request')?.addEventListener('click', () => {
    state.mode = 'request';
    state.showAddForm = false;
    state.editingName = null;
    state.editingPolicyName = null;
    render();
  });

  root.querySelector('#toggle-add')?.addEventListener('click', () => {
    if (showForm) {
      state.showAddForm = false;
      state.editingName = null;
    } else {
      state.showAddForm = true;
      state.editingName = null;
      state.editingPolicyName = null;
    }
    state.error = '';
    render();
  });

  root.querySelector('#m-cancel')?.addEventListener('click', () => {
    state.showAddForm = false;
    state.editingName = null;
    state.error = '';
    render();
  });

  root.querySelector('#m-reveal')?.addEventListener('click', () => {
    const val = root.querySelector('#m-value')?.value || '';
    const name = root.querySelector('#m-name')?.value || '';
    const desc = root.querySelector('#m-desc')?.value || '';
    const hosts = root.querySelector('#m-hosts')?.value || '';
    state.revealed = !state.revealed;
    render();
    if (root.querySelector('#m-name')) root.querySelector('#m-name').value = name;
    if (root.querySelector('#m-desc')) root.querySelector('#m-desc').value = desc;
    if (root.querySelector('#m-hosts')) root.querySelector('#m-hosts').value = hosts;
    if (root.querySelector('#m-value')) {
      root.querySelector('#m-value').value = val;
      root.querySelector('#m-value').focus();
    }
  });

  root.querySelector('#m-save')?.addEventListener('click', () => {
    const name = normalizeNameInput(root.querySelector('#m-name')?.value);
    const value = root.querySelector('#m-value')?.value || '';
    const description = root.querySelector('#m-desc')?.value || '';
    const allowedHosts = root.querySelector('#m-hosts')?.value || '';
    const totpCode = root.querySelector('#m-totp')?.value || '';
    if (root.querySelector('#m-value')) root.querySelector('#m-value').value = '';
    handleSave({ name, value, description, allowedHosts, totpCode, notifyAgent: false });
  });

  root.querySelector('#p-cancel')?.addEventListener('click', () => {
    state.editingPolicyName = null;
    state.error = '';
    render();
  });

  root.querySelector('#p-save')?.addEventListener('click', () => {
    const allowedHosts = root.querySelector('#p-hosts')?.value || '';
    const totpCode = root.querySelector('#p-totp')?.value || '';
    handleUpdatePolicy({ name: state.editingPolicyName, allowedHosts, totpCode });
  });

  root.querySelectorAll('[data-policy]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.editingPolicyName = btn.getAttribute('data-policy');
      state.showAddForm = false;
      state.editingName = null;
      state.error = '';
      render();
    });
  });

  root.querySelectorAll('[data-replace]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.editingName = btn.getAttribute('data-replace');
      state.editingPolicyName = null;
      state.showAddForm = true;
      state.error = '';
      render();
    });
  });

  root.querySelectorAll('[data-delete]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.getAttribute('data-delete');
      if (!target) return;
      let totpCode = '';
      if (state.totp?.enabled) {
        totpCode = window.prompt(`Enter 6-digit 2FA code to delete ${target}:`) || '';
        if (!totpCode) return;
      }
      handleDelete(target, totpCode);
    });
  });

  root.querySelector('#bridge-refresh')?.addEventListener('click', () => refreshVault());
  root.querySelector('#refresh-daemon')?.addEventListener('click', () => refreshVault());
  root.querySelector('#revoke-all')?.addEventListener('click', () => handleRevokeAllLeases());
  root.querySelectorAll('[data-revoke]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.getAttribute('data-revoke');
      if (id) handleRevokeLease(id);
    });
  });

  root.querySelector('#totp-start-btn')?.addEventListener('click', () => handleStartTotpSetup());
  root.querySelector('#totp-cancel-btn')?.addEventListener('click', () => {
    state.totpSetup = null;
    state.error = '';
    render();
  });
  root.querySelector('#totp-enable-btn')?.addEventListener('click', () => {
    const code = root.querySelector('#totp-verify-code')?.value || '';
    handleEnableTotp(code);
  });
  root.querySelector('#totp-disable-btn')?.addEventListener('click', () => {
    const code = root.querySelector('#totp-disable-code')?.value || '';
    handleDisableTotp(code);
  });
}

function render() {
  const root = document.getElementById('app');
  if (!root) return;
  if (state.mode === 'request') {
    renderRequestView(root);
  } else {
    renderManageView(root);
  }
}

// Register handlers BEFORE connect() per MCP Apps spec
app.ontoolinput = ({ arguments: args }) => {
  if (args && args.name) {
    state.mode = 'request';
    state.request = {
      name: normalizeNameInput(args.name),
      label: args.label || `Enter ${normalizeNameInput(args.name)}`,
      description:
        args.description ||
        'Encrypted at rest (AES-256-GCM). Never sent to the model.',
      placeholder: args.placeholder || 'Paste secret value…',
      exists: false,
      masked: null,
      allowedHosts: [],
      suggestedHosts: Array.isArray(args.suggested_hosts) ? args.suggested_hosts : [],
    };
    render();
  }
};

app.ontoolresult = (result) => {
  const sc = result?.structuredContent;
  if (!sc) return;
  if (sc.mode === 'request') {
    state.mode = 'request';
    state.request = sc.request || state.request;
  } else if (sc.mode === 'manage') {
    state.mode = 'manage';
    if (sc.highlight) {
      state.editingName = sc.highlight;
      state.showAddForm = true;
    }
  }
  if (Array.isArray(sc.secrets)) state.secrets = sc.secrets;
  if (sc.totp) state.totp = sc.totp;
  if (sc.daemon) state.daemon = sc.daemon;
  if (sc.vaultPath) state.vaultPath = sc.vaultPath;
  render();
};

app.onhostcontextchanged = (ctx) => {
  applyHostContext(ctx);
};

async function init() {
  render();
  await app.connect();
  applyHostContext(app.getHostContext());
  const caps = app.getHostCapabilities();
  state.canMessage = Boolean(caps?.message);
  render();
  if (state.secrets.length === 0) {
    await refreshVault();
  }
}

init().catch((err) => {
  state.error = err?.message || 'Failed to connect Secret Vault UI.';
  render();
});
