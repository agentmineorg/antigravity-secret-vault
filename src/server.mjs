import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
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

const dataDir = parseDataDir(process.argv.slice(2));
const store = new SecretVaultStore(dataDir);

const server = new McpServer({
  name: 'secret-vault',
  version: '0.3.0',
});

// 1. Register the single-file MCP App HTML resource
server.registerResource(
  'secret-vault-app',
  APP_URI,
  {
    title: 'Secret Vault UI',
    description: 'Zero-exposure secret input card and vault manager UI for Antigravity.',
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

// 2. Inline secret request tool (renders password box directly in the conversation)
server.registerTool(
  'request_secret',
  {
    title: 'Request a secret securely',
    description:
      'Displays a secure masked input box inline in the chat so the user can save a secret (API key, token, password) directly into the local 0600 Secret Vault without ever pasting it into the conversation or exposing it to the model.',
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
    const secrets = store.listMetadata();
    const structuredContent = {
      mode: 'request',
      request: {
        name: cleanName,
        label: args.label || (cleanName ? `Enter ${cleanName}` : 'Add a secret'),
        description:
          args.description ||
          'Encrypted at rest with AES-256-GCM (0600). Never sent to the model or saved in chat history.',
        placeholder: args.placeholder || 'Paste secret value…',
        exists: Boolean(existing?.exists),
        masked: existing?.masked || null,
      },
      secrets,
      vaultPath: store.vaultPath,
    };

    const statusLine = existing?.exists
      ? `Opened the secure Secret Vault prompt for ${cleanName} (currently stored as ${existing.masked}; user can replace it in the card).`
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
      'Opens the Secret Vault manager UI to add, rotate, or delete locally stored secrets without exposing their values to the model.',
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
    const secrets = store.listMetadata();
    const highlight = args?.highlight ? normalizeSecretName(args.highlight) : '';
    return {
      content: [
        {
          type: 'text',
          text: `Secret Vault opened (${secrets.length} secret${secrets.length === 1 ? '' : 's'} stored).`,
        },
      ],
      structuredContent: {
        mode: 'manage',
        highlight,
        secrets,
        vaultPath: store.vaultPath,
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
      'Lists the names, descriptions, and masked previews of secrets stored in Secret Vault. Never exposes raw secret values.',
    inputSchema: {},
  },
  async () => {
    const secrets = store.listMetadata();
    const summary =
      secrets.length === 0
        ? 'No secrets stored in Secret Vault yet.'
        : secrets
            .map((s) => `- ${s.name} (${s.masked})${s.description ? `: ${s.description}` : ''}`)
            .join('\n');
    return {
      content: [{ type: 'text', text: summary }],
      structuredContent: { secrets, count: secrets.length },
    };
  }
);

server.registerTool(
  'has_secret',
  {
    title: 'Check whether a secret exists',
    description:
      'Checks if a secret exists in Secret Vault and returns only its masked preview and metadata (never its raw value).',
    inputSchema: {
      name: z.string().describe('Secret name, e.g. GEMINI_API_KEY.'),
    },
  },
  async ({ name }) => {
    const info = store.has(name);
    const text = info.exists
      ? `Secret ${info.name} is stored (${info.masked}). Use secret-vault-run to inject it into commands.`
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
    description: 'Internal app-only tool to store a secret in the local 0600 vault.',
    inputSchema: {
      name: z.string(),
      value: z.string(),
      description: z.string().optional(),
    },
    _meta: {
      ui: {
        visibility: ['app'],
      },
    },
  },
  async ({ name, value, description }) => {
    const saved = store.save(name, value, description || '');
    const secrets = store.listMetadata();
    return {
      content: [{ type: 'text', text: `Saved ${saved.name} (${saved.masked}).` }],
      structuredContent: {
        saved,
        secrets,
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
    },
    _meta: {
      ui: {
        visibility: ['app'],
      },
    },
  },
  async ({ name }) => {
    const clean = validateSecretName(normalizeSecretName(name));
    const removed = store.remove(clean);
    const secrets = store.listMetadata();
    return {
      content: [{ type: 'text', text: `Deleted ${clean}.` }],
      structuredContent: {
        removed,
        secrets,
        vaultPath: store.vaultPath,
      },
    };
  }
);

server.registerTool(
  'vault_list_secrets',
  {
    title: 'Refresh secret list (app-only)',
    description: 'Internal app-only tool to fetch current secret metadata for the UI.',
    inputSchema: {},
    _meta: {
      ui: {
        visibility: ['app'],
      },
    },
  },
  async () => {
    const secrets = store.listMetadata();
    return {
      content: [{ type: 'text', text: `${secrets.length} secrets` }],
      structuredContent: {
        secrets,
        vaultPath: store.vaultPath,
      },
    };
  }
);

const transport = new StdioServerTransport();
await server.connect(transport);
