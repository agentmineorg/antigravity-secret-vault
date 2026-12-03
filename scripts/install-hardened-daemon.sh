#!/usr/bin/env bash
# install-hardened-daemon.sh
# Sets up Antigravity Secret Vault in OS-isolated single-machine mode (Linux systemd):
#   - Dedicated system user: secret-vaultd (no login shell, no home directory)
#   - Isolated vault storage: /var/lib/secret-vault (0700, owned by secret-vaultd)
#   - Deterministic HTTPS MITM proxy on 127.0.0.1:48123 + Control API on 127.0.0.1:48124
#   - Public CA certificate exported to /run/secret-vaultd/ca.crt (0644)
#
# Regular users (and AI agents running under your user) can ONLY use opaque placeholder
# tokens through the proxy — they get "Permission denied" if they try to read vault.json.
#
# Usage:
#   sudo ./scripts/install-hardened-daemon.sh
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Error: Please run this installer as root (e.g. sudo $0)." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DAEMON_SRC="${ROOT}/scripts/secret-vault-daemon.mjs"

if [[ ! -f "${DAEMON_SRC}" ]]; then
  echo "Error: ${DAEMON_SRC} not found. Run 'npm run build' first." >&2
  exit 1
fi

NODE_SRC="${NODE_BIN:-$(command -v node || true)}"
if [[ -z "${NODE_SRC}" && -n "${SUDO_USER:-}" ]]; then
  SUDO_HOME="$(getent passwd "${SUDO_USER}" | cut -d: -f6 || true)"
  if [[ -n "${SUDO_HOME}" ]]; then
    NODE_SRC="$(ls -1 "${SUDO_HOME}"/.nvm/versions/node/v*/bin/node 2>/dev/null | sort -V | tail -n1 || true)"
  fi
fi
if [[ -z "${NODE_SRC}" || ! -x "${NODE_SRC}" ]]; then
  echo "Error: node (>= 20) not found. Pass NODE_BIN=\$(which node) sudo -E $0" >&2
  exit 1
fi
NODE_SRC="$(readlink -f "${NODE_SRC}")"

VAULT_USER="secret-vaultd"
INSTALL_DIR="/usr/local/lib/antigravity-secret-vault"
DATA_DIR="/var/lib/secret-vault"
RUN_DIR="/run/secret-vaultd"
SERVICE_FILE="/etc/systemd/system/secret-vaultd.service"
PROXY_PORT="${SECRET_VAULT_PROXY_PORT:-48123}"
CONTROL_PORT="${SECRET_VAULT_CONTROL_PORT:-48124}"

echo "[1/5] Ensuring system user '${VAULT_USER}' exists..."
if ! id -u "${VAULT_USER}" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin "${VAULT_USER}"
fi

echo "[2/5] Installing root-owned Node runtime, daemon & admin CLI into ${INSTALL_DIR}..."
install -d -o root -g root -m 0755 "${INSTALL_DIR}"
# Copy node binary into root-owned directory if it lives under /home (prevents user tampering & works with ProtectHome=yes)
if [[ "${NODE_SRC}" == /home/* ]]; then
  install -o root -g root -m 0755 "${NODE_SRC}" "${INSTALL_DIR}/node"
  NODE_BIN="${INSTALL_DIR}/node"
else
  NODE_BIN="${NODE_SRC}"
fi
install -o root -g root -m 0755 "${DAEMON_SRC}" "${INSTALL_DIR}/secret-vault-daemon.mjs"
if [[ -f "${ROOT}/scripts/secret-vault-admin.mjs" ]]; then
  install -o root -g root -m 0755 "${ROOT}/scripts/secret-vault-admin.mjs" "${INSTALL_DIR}/secret-vault-admin.mjs"
  cat > /usr/local/bin/secret-vault-admin <<WRAP
#!/usr/bin/env bash
set -euo pipefail
exec "${NODE_BIN}" "${INSTALL_DIR}/secret-vault-admin.mjs" "\$@"
WRAP
  chown root:root /usr/local/bin/secret-vault-admin
  chmod 0755 /usr/local/bin/secret-vault-admin
fi

echo "[3/5] Creating isolated vault directory ${DATA_DIR} (0700 ${VAULT_USER})..."
install -d -o "${VAULT_USER}" -g "${VAULT_USER}" -m 0700 "${DATA_DIR}"
install -d -o "${VAULT_USER}" -g "${VAULT_USER}" -m 0755 "${RUN_DIR}"

ADMIN_ENV_FILE="${DATA_DIR}/daemon.env"
if [[ ! -f "${ADMIN_ENV_FILE}" ]]; then
  ADMIN_TOKEN="$(openssl rand -hex 32)"
  cat > "${ADMIN_ENV_FILE}" <<EOF
SECRET_VAULT_DATA_DIR=${DATA_DIR}
SECRET_VAULT_KEY_PATH=${DATA_DIR}/.master.key
SECRET_VAULT_PROXY_HOST=127.0.0.1
SECRET_VAULT_PROXY_PORT=${PROXY_PORT}
SECRET_VAULT_CONTROL_HOST=127.0.0.1
SECRET_VAULT_CONTROL_PORT=${CONTROL_PORT}
SECRET_VAULT_ADMIN_TOKEN=${ADMIN_TOKEN}
SECRET_VAULT_CA_EXPORT_PATH=${RUN_DIR}/ca.crt
EOF
  chown "${VAULT_USER}:${VAULT_USER}" "${ADMIN_ENV_FILE}"
  chmod 0600 "${ADMIN_ENV_FILE}"
fi

echo "[4/5] Writing hardened systemd service ${SERVICE_FILE}..."
cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=Antigravity Secret Vault Deterministic Proxy & Lease Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${VAULT_USER}
Group=${VAULT_USER}
EnvironmentFile=${ADMIN_ENV_FILE}
RuntimeDirectory=secret-vaultd
RuntimeDirectoryMode=0755
ExecStart=${NODE_BIN} ${INSTALL_DIR}/secret-vault-daemon.mjs --data-dir ${DATA_DIR} --proxy-port ${PROXY_PORT} --control-port ${CONTROL_PORT} --ca-export ${RUN_DIR}/ca.crt
ExecStartPost=/bin/sh -c 'printf "{\\"proxyUrl\\":\\"http://127.0.0.1:${PROXY_PORT}\\",\\"controlUrl\\":\\"http://127.0.0.1:${CONTROL_PORT}\\",\\"caCertPath\\":\\"${RUN_DIR}/ca.crt\\"}\n" > ${RUN_DIR}/daemon.json && chmod 0644 ${RUN_DIR}/daemon.json'
Restart=on-failure
RestartSec=2

# systemd kernel hardening
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=${DATA_DIR} ${RUN_DIR}
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
EOF

echo "[5/5] Enabling and starting secret-vaultd.service..."
systemctl daemon-reload
systemctl enable --now secret-vaultd.service
sleep 1
systemctl --no-pager --full status secret-vaultd.service || true

cat <<EOF

================================================================================
Secret Vault Hardened Daemon Installed!
================================================================================
- Vault & Master Key : ${DATA_DIR} (0700, owned by ${VAULT_USER})
- HTTPS MITM Proxy   : http://127.0.0.1:${PROXY_PORT}
- Control API        : http://127.0.0.1:${CONTROL_PORT}
- Public CA Cert     : ${RUN_DIR}/ca.crt

IMPORTANT — Completing OS Isolation on a Single Computer:
1. Verify you know your Linux login password BEFORE changing sudoers:
     su - \$USER -c "echo Password OK"
2. Remove passwordless sudo (NOPASSWD) for your agent user in /etc/sudoers
   or /etc/sudoers.d/* using 'sudo visudo' so an AI agent cannot escalate to root
   and read ${DATA_DIR}.
3. (Optional) Remove your agent user from root-equivalent groups ('docker', 'libvirt')
   or switch Docker to Rootless mode (dockerd-rootless-setuptool.sh).
4. (Optional) Enable 2FA (TOTP) for Linux sudo via 'libpam-google-authenticator'
   AND enable 2FA inside the Secret Vault UI (2FA tab) for single-use 6-digit codes.
================================================================================
EOF
