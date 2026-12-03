import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { normalizeHostList, suggestAllowedHosts } from './host-policy.mjs';
import { SecretVaultStore, normalizeSecretName, validateSecretName } from './vault-store.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const APP_URI = 'ui://secret-vault/app.html';
const RESOURCE_MIME_TYPE = 'text/html;profile=mcp-app';

function parseDataDir(argv) {
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--data-dir=')) return a.slice('--data-dir='.length);
    if (a.startsWith('--data_dir=')) return a.slice('--data_dir='.length);
    if ((a === '--data-dir' || a === '--data_dir') && argv[i + 1]) return argv[i + 1];
  }
  return process.env.SECRET_VAULT_DATA_DIR || '';
}

function loadAppHtml() {
  const override = process.env.SECRET_VAULT_APP_HTML;
  const htmlPath = override && fs.existsSync(override)
    ? override
    : path.join(__dirname, 'app.html');
  return fs.readFileSync(htmlPath, 'utf8');
}

function detectTailscaleAdminUrl(controlPort) {
  try {
    const out = execFileSync('tailscale', ['serve', 'status'], {
      encoding: 'utf8',
      timeout: 700,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    const lines = out.split(/\r?\n/);
    let currentUrl = null;
    for (const line of lines) {
      const m = line.match(/^(https:\/\/[^\s]+)/);
      if (m) currentUrl = m[1].replace(/\/$/, '');
      if (currentUrl && line.includes(`127.0.0.1:${controlPort}`)) {
        return currentUrl;
      }
    }
  } catch {
    // Tailscale not installed or not serving
  }
  return null;
}

function discoverDaemonInfo() {
  if (process.env.SECRET_VAULT_DAEMON_URL) {
    return {
      controlUrl: process.env.SECRET_VAULT_DAEMON_URL,
      publicAdminUrl: process.env.SECRET_VAULT_PUBLIC_URL || null,
    };
  }
  const candidates = [
    '/run/secret-vaultd/daemon.json',
    path.join(os.homedir(), '.config', 'antigravity-secret-vault', 'daemon.json'),
  ];
  for (const file of candidates) {
    if (!fs.existsSync(file)) continue;
    try {
      const info = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (info?.controlUrl) {
        return {
          controlUrl: info.controlUrl,
          publicAdminUrl: info.publicAdminUrl || null,
        };
      }
    } catch {
      // Ignore invalid discovery file
    }
  }
  return { controlUrl: null, publicAdminUrl: null };
}

function discoverDaemonUrl() {
  return discoverDaemonInfo().controlUrl;
}

async function queryDaemonSnapshot() {
  const { controlUrl, publicAdminUrl } = discoverDaemonInfo();
  if (!controlUrl) {
    return {
      connected: false,
      controlUrl: null,
      localAdminUrl: null,
      publicAdminUrl: null,
      proxyUrl: null,
      passkeysCount: 0,
      secrets: [],
      leases: [],
      audit: [],
      totp: null,
    };
  }
  const base = controlUrl.replace(/\/$/, '');
  const parsedCtrl = new URL(base);
  const localAdminUrl = `http://localhost:${parsedCtrl.port || '48124'}`;
  try {
    const [healthRes, secretsRes, leasesRes, auditRes] = await Promise.all([
      fetch(`${base}/health`, { signal: AbortSignal.timeout(800) }),
      fetch(`${base}/secrets`, { signal: AbortSignal.timeout(800) }),
      fetch(`${base}/leases`, { signal: AbortSignal.timeout(800) }),
      fetch(`${base}/audit?limit=40`, { signal: AbortSignal.timeout(800) }),
    ]);
    if (!healthRes.ok) {
      return {
        connected: false,
        controlUrl,
        localAdminUrl,
        publicAdminUrl,
        proxyUrl: null,
        passkeysCount: 0,
        secrets: [],
        leases: [],
        audit: [],
        totp: null,
      };
    }
    const health = await healthRes.json();
    const secretsData = secretsRes.ok ? await secretsRes.json() : { secrets: [] };
    const leasesData = leasesRes.ok ? await leasesRes.json() : { leases: [] };
    const auditData = auditRes.ok ? await auditRes.json() : { audit: [] };
    const resolvedPublicUrl = publicAdminUrl || detectTailscaleAdminUrl(parsedCtrl.port || '48124');
    return {
      connected: true,
      controlUrl,
      localAdminUrl,
      publicAdminUrl: resolvedPublicUrl,
      proxyUrl: health.proxyHost && health.proxyPort ? `http://${health.proxyHost}:${health.proxyPort}` : null,
      passkeysCount: Number(health.passkeysCount || 0),
      activeLeaseCount: health.activeLeaseCount || 0,
      secrets: secretsData.secrets || [],
      totp: secretsData.totp || health.totp || null,
      leases: leasesData.leases || [],
      audit: auditData.audit || [],
    };
  } catch {
    return {
      connected: false,
      controlUrl,
      localAdminUrl,
      publicAdminUrl,
      proxyUrl: null,
      passkeysCount: 0,
      secrets: [],
      leases: [],
      audit: [],
      totp: null,
    };
  }
}

function getEffectiveMetadata(daemon) {
  const local = store.listMetadata();
  if (!daemon?.connected || !Array.isArray(daemon.secrets)) return local;
  const byName = new Map(local.map((s) => [s.name, s]));
  for (const s of daemon.secrets) {
    byName.set(s.name, { ...s, source: 'daemon' });
  }
  return [...byName.values()].sort((a, b) => a.name.localeCompare(b.name));
}

const dataDir = parseDataDir(process.argv.slice(2));
const store = new SecretVaultStore(dataDir);

const server = new McpServer({
  name: 'secret-vault',
  version: '0.5.0',
});

// 1. Register the single-file MCP App HTML resource
server.registerResource(
  'secret-vault-app',
  APP_URI,
  {
    title: 'Secret Vault UI',
    description: 'Zero-exposure secret input card, host-pinning policy manager, and 2FA settings for Antigravity.',
    mimeType: RESOURCE_MIME_TYPE,
    _meta: {
      ui: {
        prefersBorder: true,
      },
    },
  },
  async () => ({
    contents: [
      {
        uri: APP_URI,
        mimeType: RESOURCE_MIME_TYPE,
        text: loadAppHtml(),
        _meta: {
          ui: {
            prefersBorder: true,
          },
        },
      },
    ],
  })
);

// 2. Inline secret request tool (renders password + allowed_hosts card directly in conversation)
server.registerTool(
  'request_secret',
  {
    title: 'Request a secret securely',
    description:
      'Displays a secure masked input box inline in the chat so the user can save a secret (API key, token, password) and approve its allowed proxy destination hosts directly into the local 0600 Secret Vault without ever pasting it into the conversation or exposing it to the model.',
    inputSchema: {
      name: z
        .string()
        .optional()
        .describe('Environment variable / secret name in UPPER_SNAKE_CASE, e.g. GEMINI_API_KEY.'),
      label: z
        .string()
        .optional()
        .describe('Short human-friendly title shown in the card, e.g. "Gemini API Key (Paid Tier)".'),
      description: z
        .string()
        .optional()
        .describe('Why this secret is needed and where the user can get it.'),
      placeholder: z
        .string()
        .optional()
        .describe('Optional placeholder hint for the input field (never a real key).'),
      suggested_hosts: z
        .array(z.string())
        .optional()
        .describe(
          'Optional suggested destination hostnames for proxy host-pinning (e.g. ["api.openai.com"]). Shown to the user for human approval; never auto-saved without user confirmation.'
        ),
    },
    _meta: {
      ui: {
        resourceUri: APP_URI,
      },
    },
  },
  async (args = {}) => {
    const cleanName = args.name ? normalizeSecretName(args.name) : '';
    let existing = null;
    if (cleanName) {
      try {
        existing = store.has(cleanName);
      } catch {
        existing = null;
      }
    }
    let suggestedHosts = [];
    try {
      suggestedHosts = args.suggested_hosts?.length
        ? normalizeHostList(args.suggested_hosts)
        : suggestAllowedHosts(cleanName);
    } catch {
      suggestedHosts = suggestAllowedHosts(cleanName);
    }

    const daemon = await queryDaemonSnapshot();
    const secrets = getEffectiveMetadata(daemon);
    const totp = daemon.connected && daemon.totp ? daemon.totp : store.getTotpStatus();
    if (cleanName && (!existing || !existing.exists)) {
      const fromDaemon = secrets.find((s) => s.name === cleanName);
      if (fromDaemon) {
        existing = { exists: true, ...fromDaemon };
      }
    }

    const structuredContent = {
      mode: 'request',
      request: {
        name: cleanName,
        label: args.label || (cleanName ? `Enter ${cleanName}` : 'Add a secret'),
        description:
          args.description ||
          'Encrypted at rest with AES-256-GCM (0600). Supports host-pinned proxy mode so agents never see raw keys.',
        placeholder: args.placeholder || 'Paste secret value…',
        exists: Boolean(existing?.exists),
        masked: existing?.masked || null,
        allowedHosts: existing?.allowedHosts || [],
        suggestedHosts,
      },
      secrets,
      totp,
      daemon,
      vaultPath: store.vaultPath,
    };

    const statusLine = existing?.exists
      ? `Opened the secure Secret Vault prompt for ${cleanName} (currently stored as ${existing.masked}; user can replace it or adjust allowed hosts in the card).`
      : cleanName
        ? `Opened the secure Secret Vault prompt for ${cleanName}. Wait for the user to save it in the card.`
        : 'Opened the secure Secret Vault prompt inline. Wait for the user to save a secret.';

    return {
      content: [{ type: 'text', text: statusLine }],
      structuredContent,
    };
  }
);

// 3. Vault Manager tool (inline, side pane "+" menu, and global left sidebar)
server.registerTool(
  'open_secret_vault',
  {
    title: 'Secret Vault',
    description:
      'Opens the Secret Vault manager UI to add, rotate, delete secrets, manage allowed proxy hosts, revoke active leases, and configure 2FA (TOTP) without exposing raw values to the model.',
    inputSchema: {
      highlight: z
        .string()
        .optional()
        .describe('Optional secret name to highlight or pre-fill.'),
    },
    _meta: {
      ui: {
        resourceUri: APP_URI,
      },
      'com.google.antigravity/ui': {
        entrypoints: [
          { type: 'aux_pane', title: 'Secret Vault' },
          { type: 'global', title: 'Secret Vault' },
        ],
      },
    },
  },
  async (args = {}) => {
    const daemon = await queryDaemonSnapshot();
    const secrets = getEffectiveMetadata(daemon);
    const totp = daemon.connected && daemon.totp ? daemon.totp : store.getTotpStatus();
    const highlight = args?.highlight ? normalizeSecretName(args.highlight) : '';
    return {
      content: [
        {
          type: 'text',
          text: `Secret Vault opened (${secrets.length} secret${secrets.length === 1 ? '' : 's'} stored${totp.enabled ? ', 2FA enabled' : ''}).`,
        },
      ],
      structuredContent: {
        mode: 'manage',
        highlight,
        secrets,
        totp,
        daemon,
        vaultPath: daemon.connected ? `daemon (${daemon.controlUrl})` : store.vaultPath,
      },
    };
  }
);

// 4. Model-visible metadata-only tools (NEVER return raw secret values!)
server.registerTool(
  'list_secrets',
  {
    title: 'List stored secret names',
    description:
      'Lists the names, descriptions, allowed proxy hosts, and masked previews of secrets stored in Secret Vault. Never exposes raw secret values.',
    inputSchema: {},
  },
  async () => {
    const daemon = await queryDaemonSnapshot();
    const secrets = getEffectiveMetadata(daemon);
    const totp = daemon.connected && daemon.totp ? daemon.totp : store.getTotpStatus();
    const summary =
      secrets.length === 0
        ? 'No secrets stored in Secret Vault yet.'
        : secrets
            .map((s) => {
              const hosts = s.allowedHosts?.length ? ` [hosts: ${s.allowedHosts.join(', ')}]` : ' [no proxy hosts]';
              return `- ${s.name} (${s.masked})${hosts}${s.description ? `: ${s.description}` : ''}`;
            })
            .join('\n');
    return {
      content: [{ type: 'text', text: summary }],
      structuredContent: { secrets, count: secrets.length, totp, daemonConnected: daemon.connected },
    };
  }
);

server.registerTool(
  'has_secret',
  {
    title: 'Check whether a secret exists',
    description:
      'Checks if a secret exists in Secret Vault and returns only its masked preview, allowed proxy hosts, and metadata (never its raw value).',
    inputSchema: {
      name: z.string().describe('Secret name, e.g. GEMINI_API_KEY.'),
    },
  },
  async ({ name }) => {
    const clean = validateSecretName(normalizeSecretName(name));
    const daemon = await queryDaemonSnapshot();
    const daemonHit = daemon.connected ? (daemon.secrets || []).find((s) => s.name === clean) : null;
    const info = daemonHit ? { exists: true, ...daemonHit } : store.has(clean);
    const proxyHint = info.allowedHosts?.length
      ? ` Allowed hosts: [${info.allowedHosts.join(', ')}] — use "secret-vault-run --proxy --secret ${info.name} -- <cmd>" so the process never touches the raw key.`
      : ` No allowed_hosts configured yet — pin allowed hosts in Secret Vault Admin to use --proxy mode.`;
    const text = info.exists
      ? `Secret ${info.name} is stored (${info.masked}).${proxyHint}`
      : `Secret ${info.name} is NOT stored yet. Call request_secret to let the user enter it securely.`;
    return {
      content: [{ type: 'text', text }],
      structuredContent: info,
    };
  }
);

// 5. APP-ONLY tools (visibility: ["app"]) — hidden from the model!
server.registerTool(
  'vault_save_secret',
  {
    title: 'Save secret (app-only)',
    description: 'Internal app-only tool to store a secret and its allowed proxy hosts in the encrypted 0600 vault.',
    inputSchema: {
      name: z.string(),
      value: z.string(),
      description: z.string().optional(),
      allowedHosts: z.union([z.string(), z.array(z.string())]).optional(),
      totpCode: z.string().optional(),
    },
    _meta: {
      ui: {
        visibility: ['app'],
      },
    },
  },
  async ({ name, value, description, allowedHosts, totpCode }) => {
    const saved = store.save(name, value, description || '', {
      allowedHosts,
      totpCode,
    });
    const secrets = store.listMetadata();
    return {
      content: [{ type: 'text', text: `Saved ${saved.name} (${saved.masked}).` }],
      structuredContent: {
        saved,
        secrets,
        totp: store.getTotpStatus(),
        vaultPath: store.vaultPath,
      },
    };
  }
);

server.registerTool(
  'vault_update_policy',
  {
    title: 'Update secret host policy (app-only)',
    description: 'Internal app-only tool to update allowed proxy hosts and description without re-entering the secret value.',
    inputSchema: {
      name: z.string(),
      allowedHosts: z.union([z.string(), z.array(z.string())]),
      description: z.string().optional(),
      totpCode: z.string().optional(),
    },
    _meta: {
      ui: {
        visibility: ['app'],
      },
    },
  },
  async ({ name, allowedHosts, description, totpCode }) => {
    const updated = store.updatePolicy(name, { allowedHosts, description, totpCode });
    const secrets = store.listMetadata();
    return {
      content: [{ type: 'text', text: `Updated host policy for ${updated.name}.` }],
      structuredContent: {
        updated,
        secrets,
        totp: store.getTotpStatus(),
        vaultPath: store.vaultPath,
      },
    };
  }
);

server.registerTool(
  'vault_delete_secret',
  {
    title: 'Delete secret (app-only)',
    description: 'Internal app-only tool to remove a secret from the local vault.',
    inputSchema: {
      name: z.string(),
      totpCode: z.string().optional(),
    },
    _meta: {
      ui: {
        visibility: ['app'],
      },
    },
  },
  async ({ name, totpCode }) => {
    const clean = validateSecretName(normalizeSecretName(name));
    const removed = store.remove(clean, { totpCode });
    const secrets = store.listMetadata();
    return {
      content: [{ type: 'text', text: `Deleted ${clean}.` }],
      structuredContent: {
        removed,
        secrets,
        totp: store.getTotpStatus(),
        vaultPath: store.vaultPath,
      },
    };
  }
);

server.registerTool(
  'vault_list_secrets',
  {
    title: 'Refresh secret list & proxy status (app-only)',
    description: 'Internal app-only tool to fetch current secret metadata, 2FA state, and live daemon leases/audit for the UI.',
    inputSchema: {},
    _meta: {
      ui: {
        visibility: ['app'],
      },
    },
  },
  async () => {
    const daemon = await queryDaemonSnapshot();
    const secrets = getEffectiveMetadata(daemon);
    const totp = daemon.connected && daemon.totp ? daemon.totp : store.getTotpStatus();
    return {
      content: [{ type: 'text', text: `${secrets.length} secrets` }],
      structuredContent: {
        secrets,
        totp,
        daemon,
        vaultPath: daemon.connected ? `daemon (${daemon.controlUrl})` : store.vaultPath,
      },
    };
  }
);

server.registerTool(
  'vault_totp_setup',
  {
    title: 'Start 2FA TOTP setup (app-only)',
    description: 'Generates a fresh TOTP secret and otpauth URI for the human to add to an authenticator app.',
    inputSchema: {},
    _meta: {
      ui: {
        visibility: ['app'],
      },
    },
  },
  async () => {
    const setup = store.createTotpSetup('SecretVault');
    return {
      content: [{ type: 'text', text: 'Generated TOTP 2FA setup secret.' }],
      structuredContent: setup,
    };
  }
);

server.registerTool(
  'vault_totp_enable',
  {
    title: 'Verify & enable 2FA TOTP (app-only)',
    description: 'Verifies a 6-digit TOTP code and enables 2FA protection on sensitive vault changes.',
    inputSchema: {
      secretBase32: z.string(),
      code: z.string(),
    },
    _meta: {
      ui: {
        visibility: ['app'],
      },
    },
  },
  async ({ secretBase32, code }) => {
    const res = store.enableTotp(secretBase32, code);
    return {
      content: [{ type: 'text', text: '2FA (TOTP) enabled for Secret Vault.' }],
      structuredContent: { ...res, totp: store.getTotpStatus() },
    };
  }
);

server.registerTool(
  'vault_totp_disable',
  {
    title: 'Disable 2FA TOTP (app-only)',
    description: 'Requires a valid 6-digit TOTP code to disable 2FA protection.',
    inputSchema: {
      code: z.string(),
    },
    _meta: {
      ui: {
        visibility: ['app'],
      },
    },
  },
  async ({ code }) => {
    const res = store.disableTotp(code);
    return {
      content: [{ type: 'text', text: '2FA (TOTP) disabled for Secret Vault.' }],
      structuredContent: { ...res, totp: store.getTotpStatus() },
    };
  }
);

server.registerTool(
  'vault_revoke_lease',
  {
    title: 'Revoke a proxy capability lease (app-only)',
    description: 'Immediately revokes an active capability lease on the connected secret-vault-daemon.',
    inputSchema: {
      leaseId: z.string(),
    },
    _meta: {
      ui: {
        visibility: ['app'],
      },
    },
  },
  async ({ leaseId }) => {
    const controlUrl = discoverDaemonUrl();
    if (!controlUrl) {
      throw new Error('No running secret-vault-daemon detected.');
    }
    const res = await fetch(`${controlUrl.replace(/\/$/, '')}/leases/${encodeURIComponent(leaseId)}`, {
      method: 'DELETE',
      signal: AbortSignal.timeout(1500),
    });
    if (!res.ok) throw new Error(`Daemon returned HTTP ${res.status}`);
    const daemon = await queryDaemonSnapshot();
    return {
      content: [{ type: 'text', text: `Revoked lease ${leaseId}.` }],
      structuredContent: { ok: true, daemon },
    };
  }
);

server.registerTool(
  'vault_revoke_all_leases',
  {
    title: 'Revoke all active leases (app-only)',
    description: 'Kill switch: revokes all active capability leases on the connected secret-vault-daemon.',
    inputSchema: {},
    _meta: {
      ui: {
        visibility: ['app'],
      },
    },
  },
  async () => {
    const controlUrl = discoverDaemonUrl();
    if (!controlUrl) {
      throw new Error('No running secret-vault-daemon detected.');
    }
    const res = await fetch(`${controlUrl.replace(/\/$/, '')}/leases/revoke-all`, {
      method: 'POST',
      signal: AbortSignal.timeout(1500),
    });
    if (!res.ok) throw new Error(`Daemon returned HTTP ${res.status}`);
    const daemon = await queryDaemonSnapshot();
    return {
      content: [{ type: 'text', text: 'Revoked all active proxy leases.' }],
      structuredContent: { ok: true, daemon },
    };
  }
);

const transport = new StdioServerTransport();
await server.connect(transport);
