import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as esbuild from 'esbuild';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');
const DIST = path.join(ROOT, 'dist');

fs.mkdirSync(DIST, { recursive: true });
fs.mkdirSync(path.join(ROOT, 'bin'), { recursive: true });
fs.mkdirSync(path.join(ROOT, 'scripts'), { recursive: true });

// 1. Bundle browser MCP App UI into single self-contained HTML
const uiBuild = await esbuild.build({
  entryPoints: [path.join(ROOT, 'src/ui/app.js')],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  minify: true,
  write: false,
});

const jsBundle = uiBuild.outputFiles[0].text.replaceAll('</script>', '<\\/script>');
const template = fs.readFileSync(path.join(ROOT, 'src/ui/template.html'), 'utf8');
const finalHtml = template.replace('/*__APP_BUNDLE__*/', () => jsBundle);
fs.writeFileSync(path.join(DIST, 'app.html'), finalHtml, 'utf8');

// 2. Bundle MCP server into single self-contained ESM file
await esbuild.build({
  entryPoints: [path.join(ROOT, 'src/server.mjs')],
  bundle: true,
  format: 'esm',
  platform: 'node',
  target: 'node20',
  banner: {
    js: "import { createRequire as __createRequire } from 'node:module'; const require = __createRequire(import.meta.url);",
  },
  outfile: path.join(DIST, 'server.mjs'),
});

// 3. Bundle standalone CLI runner (with built-in deterministic MITM proxy support)
await esbuild.build({
  entryPoints: [path.join(ROOT, 'src/runner.mjs')],
  bundle: true,
  format: 'esm',
  platform: 'node',
  target: 'node20',
  outfile: path.join(ROOT, 'bin/secret-vault-run'),
});
fs.chmodSync(path.join(ROOT, 'bin/secret-vault-run'), 0o755);

// Mirror cross-platform runner under scripts/ (preserves 0755 in Marketplace bundles)
const scriptRunnerPath = path.join(ROOT, 'scripts/secret-vault-run.mjs');
fs.copyFileSync(path.join(ROOT, 'bin/secret-vault-run'), scriptRunnerPath);
fs.chmodSync(scriptRunnerPath, 0o755);

// 4. Bundle standalone persistent daemon (for OS-isolated vaultd user or remote host)
await esbuild.build({
  entryPoints: [path.join(ROOT, 'src/daemon-entry.mjs')],
  bundle: true,
  format: 'esm',
  platform: 'node',
  target: 'node20',
  outfile: path.join(ROOT, 'bin/secret-vault-daemon'),
});
fs.chmodSync(path.join(ROOT, 'bin/secret-vault-daemon'), 0o755);

const scriptDaemonPath = path.join(ROOT, 'scripts/secret-vault-daemon.mjs');
fs.copyFileSync(path.join(ROOT, 'bin/secret-vault-daemon'), scriptDaemonPath);
fs.chmodSync(scriptDaemonPath, 0o755);

// 4b. Bundle human admin CLI (for managing isolated secret-vaultd & enrolling Passkeys)
await esbuild.build({
  entryPoints: [path.join(ROOT, 'src/admin-entry.mjs')],
  bundle: true,
  format: 'esm',
  platform: 'node',
  target: 'node20',
  outfile: path.join(ROOT, 'bin/secret-vault-admin'),
});
fs.chmodSync(path.join(ROOT, 'bin/secret-vault-admin'), 0o755);

const scriptAdminPath = path.join(ROOT, 'scripts/secret-vault-admin.mjs');
fs.copyFileSync(path.join(ROOT, 'bin/secret-vault-admin'), scriptAdminPath);
fs.chmodSync(scriptAdminPath, 0o755);

// 4c. Bundle Linux PAM Passkey sudo helper
await esbuild.build({
  entryPoints: [path.join(ROOT, 'src/pam-passkey-sudo.mjs')],
  bundle: true,
  format: 'esm',
  platform: 'node',
  target: 'node20',
  outfile: path.join(ROOT, 'bin/pam-passkey-sudo'),
});
fs.chmodSync(path.join(ROOT, 'bin/pam-passkey-sudo'), 0o755);

const scriptPamPath = path.join(ROOT, 'scripts/pam-passkey-sudo.mjs');
fs.copyFileSync(path.join(ROOT, 'bin/pam-passkey-sudo'), scriptPamPath);
fs.chmodSync(scriptPamPath, 0o755);

// 5. Create executable MCP launcher
const launcherPath = path.join(ROOT, 'bin/secret-vault-mcp');
fs.writeFileSync(
  launcherPath,
  `#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "\${BASH_SOURCE[0]}")" && pwd)"
exec node "\${SCRIPT_DIR}/../dist/server.mjs" "$@"
`,
  { mode: 0o755 }
);
fs.chmodSync(launcherPath, 0o755);

console.log(
  'Built dist/app.html (%d bytes), dist/server.mjs (%d bytes), bin/secret-vault-run (%d bytes), bin/secret-vault-daemon (%d bytes)',
  fs.statSync(path.join(DIST, 'app.html')).size,
  fs.statSync(path.join(DIST, 'server.mjs')).size,
  fs.statSync(path.join(ROOT, 'bin/secret-vault-run')).size,
  fs.statSync(path.join(ROOT, 'bin/secret-vault-daemon')).size
);
