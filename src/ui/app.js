import {
  App,
  applyDocumentTheme,
  applyHostStyleVariables,
} from '@modelcontextprotocol/ext-apps';

const app = new App({ name: 'Secret Vault', version: '0.2.0' }, {});

const state = {
  mode: 'manage', // 'request' | 'manage'
  request: null,
  secrets: [],
  vaultPath: '',
  canMessage: false,
  saving: false,
  savedNotice: null, // { name, masked, notified }
  error: '',
  editingName: null, // when replacing an existing secret in manage view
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

async function refreshSecrets() {
  try {
    const res = await app.callServerTool({ name: 'vault_list_secrets', arguments: {} });
    if (res?.structuredContent?.secrets) {
      state.secrets = res.structuredContent.secrets;
      state.vaultPath = res.structuredContent.vaultPath || state.vaultPath;
      render();
    }
  } catch (err) {
    state.error = err?.message || 'Failed to load secrets.';
    render();
  }
}

async function handleSave({ name, value, description, notifyAgent }) {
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
      },
    });

    if (res?.isError) {
      throw new Error(res.content?.[0]?.text || 'Could not save secret.');
    }

    const sc = res?.structuredContent || {};
    if (Array.isArray(sc.secrets)) state.secrets = sc.secrets;
    if (sc.vaultPath) state.vaultPath = sc.vaultPath;

    const saved = sc.saved || { name: cleanName, masked: '••••••••' };
    let notified = false;

    if (notifyAgent && state.canMessage) {
      try {
        await app.sendMessage({
          role: 'user',
          content: [
            {
              type: 'text',
              text: `I securely saved ${saved.name} (${saved.masked}) in Secret Vault. You can continue now using secret-vault-run.`,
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
    state.showAddForm = false;
    state.savedNotice = {
      name: saved.name,
      masked: saved.masked,
      notified,
    };
    if (state.request && state.request.name === saved.name) {
      state.request.exists = true;
      state.request.masked = saved.masked;
    }
    render();
  } catch (err) {
    state.saving = false;
    state.error = err?.message || 'Error saving secret.';
    render();
  }
}

async function handleDelete(name) {
  state.error = '';
  try {
    const res = await app.callServerTool({
      name: 'vault_delete_secret',
      arguments: { name },
    });
    if (res?.structuredContent?.secrets) {
      state.secrets = res.structuredContent.secrets;
    }
    if (state.savedNotice?.name === name) state.savedNotice = null;
    render();
  } catch (err) {
    state.error = err?.message || 'Error deleting secret.';
    render();
  }
}

function renderRequestView(root) {
  const req = state.request || {
    name: '',
    label: 'Save a secret',
    description: 'Stored locally with 0600 permissions. Never sent to the model.',
    placeholder: 'Paste secret value…',
    exists: false,
    masked: null,
  };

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

      ${
        state.savedNotice
          ? `<div class="banner success">
               <strong>${escapeHtml(state.savedNotice.name)}</strong> saved (${escapeHtml(state.savedNotice.masked)})
               ${state.savedNotice.notified ? '· Agent notified' : ''}
             </div>`
          : ''
      }

      ${
        state.error
          ? `<div class="banner danger">${escapeHtml(state.error)}</div>`
          : ''
      }

      <div class="form">
        <div class="field">
          <label for="secret-name">Secret Name</label>
          <input
            id="secret-name"
            type="text"
            class="input mono"
            value="${escapeHtml(req.name)}"
            placeholder="GEMINI_API_KEY"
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

        <div class="actions">
          <div class="trust-pill">${shieldIcon}<span>Zero-exposure · local 0600 vault</span></div>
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

  root.querySelector('#switch-manage')?.addEventListener('click', () => {
    state.mode = 'manage';
    state.error = '';
    render();
  });

  root.querySelector('#toggle-reveal')?.addEventListener('click', () => {
    const curVal = valEl.value;
    const curName = nameEl.value;
    state.revealed = !state.revealed;
    if (state.request) state.request.name = curName;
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
    valEl.value = '';
    handleSave({ name, value, description: req.label, notifyAgent });
  };

  root.querySelector('#save-submit')?.addEventListener('click', () => submit(state.canMessage));
  valEl?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      submit(state.canMessage);
    }
  });
}

function renderManageView(root) {
  const lockIcon = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`;

  const rows =
    state.secrets.length === 0
      ? `<div class="empty">No secrets stored yet. Click <strong>+ Add Secret</strong> to store an API key safely without pasting it in chat.</div>`
      : state.secrets
          .map(
            (s) => `
          <div class="secret-row">
            <div class="secret-info">
              <div class="secret-name mono">${escapeHtml(s.name)}</div>
              <div class="secret-meta">
                <span class="mono mask-badge">${escapeHtml(s.masked)}</span>
                ${s.description ? `<span>· ${escapeHtml(s.description)}</span>` : ''}
                ${s.updatedAt ? `<span>· ${escapeHtml(formatDate(s.updatedAt))}</span>` : ''}
              </div>
            </div>
            <div class="row-actions">
              <button type="button" class="btn small secondary" data-replace="${escapeHtml(s.name)}">Rotate</button>
              <button type="button" class="btn small danger-ghost" data-delete="${escapeHtml(s.name)}">Delete</button>
            </div>
          </div>`
          )
          .join('');

  const showForm = state.showAddForm || Boolean(state.editingName);
  const prefillName = state.editingName || '';

  root.innerHTML = `
    <div class="card">
      <div class="header">
        <div class="title-row">
          <span class="icon-badge">${lockIcon}</span>
          <div>
            <div class="title">Secret Vault</div>
            <div class="subtitle">Local 0600 secrets · never visible to the model</div>
          </div>
        </div>
        <div class="btn-group">
          ${
            state.request
              ? `<button type="button" class="btn small secondary" id="back-request">Back</button>`
              : ''
          }
          <button type="button" class="btn small primary" id="toggle-add">
            ${showForm ? 'Close' : '+ Add Secret'}
          </button>
        </div>
      </div>

      ${
        state.savedNotice
          ? `<div class="banner success">
               <strong>${escapeHtml(state.savedNotice.name)}</strong> saved (${escapeHtml(state.savedNotice.masked)})
             </div>`
          : ''
      }

      ${
        state.error
          ? `<div class="banner danger">${escapeHtml(state.error)}</div>`
          : ''
      }

      ${
        showForm
          ? `<div class="add-box">
               <div class="field-row">
                 <div class="field">
                   <label for="m-name">Name</label>
                   <input id="m-name" class="input mono" type="text" value="${escapeHtml(prefillName)}" placeholder="GEMINI_API_KEY" autocomplete="off" spellcheck="false" />
                 </div>
                 <div class="field">
                   <label for="m-desc">Description (optional)</label>
                   <input id="m-desc" class="input" type="text" placeholder="Paid Tier video generation" autocomplete="off" />
                 </div>
               </div>
               <div class="field">
                 <label for="m-value">Secret Value</label>
                 <div class="password-wrap">
                   <input id="m-value" class="input mono" type="${state.revealed ? 'text' : 'password'}" placeholder="Paste secret value…" autocomplete="off" spellcheck="false" />
                   <button type="button" class="icon-btn" id="m-reveal">${state.revealed ? 'Hide' : 'Show'}</button>
                 </div>
               </div>
               <div class="actions end">
                 <button type="button" class="btn secondary" id="m-cancel">Cancel</button>
                 <button type="button" class="btn primary" id="m-save" ${state.saving ? 'disabled' : ''}>
                   ${state.saving ? 'Saving…' : prefillName ? 'Update Secret' : 'Save Secret'}
                 </button>
               </div>
             </div>`
          : ''
      }

      <div class="secret-list">${rows}</div>

      <div class="footer">
        <span class="mono">${escapeHtml(state.vaultPath || 'Local 0600 vault')}</span>
      </div>
    </div>
  `;

  root.querySelector('#back-request')?.addEventListener('click', () => {
    state.mode = 'request';
    state.showAddForm = false;
    state.editingName = null;
    render();
  });

  root.querySelector('#toggle-add')?.addEventListener('click', () => {
    if (showForm) {
      state.showAddForm = false;
      state.editingName = null;
    } else {
      state.showAddForm = true;
      state.editingName = null;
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
    state.revealed = !state.revealed;
    render();
    if (root.querySelector('#m-name')) root.querySelector('#m-name').value = name;
    if (root.querySelector('#m-desc')) root.querySelector('#m-desc').value = desc;
    if (root.querySelector('#m-value')) {
      root.querySelector('#m-value').value = val;
      root.querySelector('#m-value').focus();
    }
  });

  root.querySelector('#m-save')?.addEventListener('click', () => {
    const name = normalizeNameInput(root.querySelector('#m-name')?.value);
    const value = root.querySelector('#m-value')?.value || '';
    const description = root.querySelector('#m-desc')?.value || '';
    if (root.querySelector('#m-value')) root.querySelector('#m-value').value = '';
    handleSave({ name, value, description, notifyAgent: false });
  });

  root.querySelectorAll('[data-replace]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.editingName = btn.getAttribute('data-replace');
      state.showAddForm = true;
      state.error = '';
      render();
    });
  });

  root.querySelectorAll('[data-delete]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.getAttribute('data-delete');
      if (target) handleDelete(target);
    });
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
        'Stored locally with 0600 permissions. Never sent to the model.',
      placeholder: args.placeholder || 'Paste secret value…',
      exists: false,
      masked: null,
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
    await refreshSecrets();
  }
}

init().catch((err) => {
  state.error = err?.message || 'Failed to connect Secret Vault UI.';
  render();
});
