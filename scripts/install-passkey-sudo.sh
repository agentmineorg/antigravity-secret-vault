#!/usr/bin/env bash
# install-passkey-sudo.sh
# Upgrades the OS-isolated secret-vaultd daemon to the latest build AND safely enables
# biometric Passkey (phone/laptop fingerprint) approval for Linux `sudo` via PAM.
#
# Safety guarantees:
# - Uses PAM `sufficient` before `@include common-auth`, so your normal Linux password
#   ALWAYS works as fallback (you can never lock yourself out if you lose your phone).
# - Sets `Defaults timestamp_timeout=0` so every single `sudo` command requires its own
#   fresh hardware fingerprint tap (zero 15-min cached sudo ticket).
# - Hard-blocks Passkey approval for sensitive paths (/var/lib/secret-vault, /etc/sudoers,
#   /etc/pam.d, /etc/shadow) so agents can never trick you into exposing vault.json.
#
# Usage:
#   sudo ./scripts/install-passkey-sudo.sh
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Error: Please run as root (sudo $0)." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
INSTALL_DIR="/usr/local/lib/antigravity-secret-vault"
DATA_DIR="/var/lib/secret-vault"
ADMIN_ENV_FILE="${DATA_DIR}/daemon.env"
PAM_SUDO="/etc/pam.d/sudo"
PAM_BACKUP="/etc/pam.d/sudo.pre-secret-vault.bak"
PAM_WRAPPER="${INSTALL_DIR}/pam-passkey-sudo.sh"
SUDOERS_DROPIN="/etc/sudoers.d/secret-vault-passkey"

if [[ ! -f "${ADMIN_ENV_FILE}" ]]; then
  echo "Error: secret-vaultd is not installed yet. Run sudo ${SCRIPT_DIR}/install-hardened-daemon.sh first." >&2
  exit 1
fi

NODE_BIN="${INSTALL_DIR}/node"
if [[ ! -x "${NODE_BIN}" ]]; then
  NODE_BIN="$(command -v node || true)"
fi
if [[ -z "${NODE_BIN}" || ! -x "${NODE_BIN}" ]]; then
  echo "Error: node runtime not found at ${INSTALL_DIR}/node or in PATH." >&2
  exit 1
fi

echo "[1/5] Updating root-owned secret-vaultd, admin CLI, and PAM Passkey helper..."
install -o root -g root -m 0755 "${ROOT}/scripts/secret-vault-daemon.mjs" "${INSTALL_DIR}/secret-vault-daemon.mjs"
install -o root -g root -m 0755 "${ROOT}/scripts/secret-vault-admin.mjs" "${INSTALL_DIR}/secret-vault-admin.mjs"
install -o root -g root -m 0755 "${ROOT}/scripts/pam-passkey-sudo.mjs" "${INSTALL_DIR}/pam-passkey-sudo.mjs"

cat > "${PAM_WRAPPER}" <<EOF
#!/usr/bin/env bash
set -euo pipefail
exec "${NODE_BIN}" "${INSTALL_DIR}/pam-passkey-sudo.mjs"
EOF
chown root:root "${PAM_WRAPPER}"
chmod 0755 "${PAM_WRAPPER}"

echo "[2/5] Recording Tailscale HTTPS URL (if active) and restarting secret-vaultd..."
PUBLIC_URL="${SECRET_VAULT_PUBLIC_URL:-}"
if [[ -z "${PUBLIC_URL}" ]] && command -v tailscale >/dev/null 2>&1; then
  PUBLIC_URL="$(tailscale serve status 2>/dev/null | awk '/^https:\/\//{u=$1} /127\.0\.0\.1:48124/{print u; exit}' | sed 's:/*$::' || true)"
fi
if [[ -n "${PUBLIC_URL}" ]]; then
  grep -v '^SECRET_VAULT_PUBLIC_URL=' "${ADMIN_ENV_FILE}" > "${ADMIN_ENV_FILE}.tmp" || true
  printf 'SECRET_VAULT_PUBLIC_URL=%s\n' "${PUBLIC_URL}" >> "${ADMIN_ENV_FILE}.tmp"
  chown secret-vaultd:secret-vaultd "${ADMIN_ENV_FILE}.tmp"
  chmod 0600 "${ADMIN_ENV_FILE}.tmp"
  mv "${ADMIN_ENV_FILE}.tmp" "${ADMIN_ENV_FILE}"
fi

systemctl restart secret-vaultd.service
sleep 1
systemctl is-active --quiet secret-vaultd.service && echo "secret-vaultd.service is active."

echo "[3/5] Configuring /etc/pam.d/sudo (with automatic backup + password fallback)..."
if [[ ! -f "${PAM_BACKUP}" ]]; then
  cp -p "${PAM_SUDO}" "${PAM_BACKUP}"
  echo "Backed up original ${PAM_SUDO} to ${PAM_BACKUP}"
fi

PAM_LINE="auth    sufficient    pam_exec.so seteuid stdout ${NODE_BIN} ${INSTALL_DIR}/pam-passkey-sudo.mjs"
TMP_PAM="$(mktemp)"
# Remove any previous secret-vault pam-passkey-sudo line so re-runs upgrade cleanly
grep -v 'pam-passkey-sudo' "${PAM_SUDO}" | grep -v '# Antigravity Secret Vault: biometric Passkey sudo' > "${TMP_PAM}.clean"
awk -v line="${PAM_LINE}" '
  !inserted && /^@include[[:space:]]+common-auth/ {
    print "# Antigravity Secret Vault: biometric Passkey sudo approval (falls back to password)"
    print line
    inserted = 1
  }
  { print }
  END {
    if (!inserted) {
      print "# Antigravity Secret Vault: biometric Passkey sudo approval"
      print line
    }
  }
' "${TMP_PAM}.clean" > "${TMP_PAM}"
rm -f "${TMP_PAM}.clean"
chown root:root "${TMP_PAM}"
chmod 0644 "${TMP_PAM}"
mv "${TMP_PAM}" "${PAM_SUDO}"
echo "Enabled Passkey approval (with seteuid) in ${PAM_SUDO}"

echo "[4/5] Enforcing per-command sudo approval (Defaults timestamp_timeout=0)..."
TMP_SUDOERS="$(mktemp)"
cat > "${TMP_SUDOERS}" <<EOF
# Require a fresh Passkey fingerprint (or password) for every single sudo invocation.
Defaults timestamp_timeout=0
EOF
visudo -cf "${TMP_SUDOERS}"
install -o root -g root -m 0440 "${TMP_SUDOERS}" "${SUDOERS_DROPIN}"
rm -f "${TMP_SUDOERS}"

echo "[5/5] Done!"
cat <<EOF

================================================================================
Passkey Biometric Sudo Enabled!
================================================================================
- Phone / PWA Console : ${PUBLIC_URL:-http://localhost:48124}
- Every 'sudo <cmd>' will now send an instant approval card to your phone.
- Tap "Approve with Fingerprint" to authorize ONLY that single command.
- Your regular Linux password STILL works as fallback if your phone is unavailable.
- Sensitive paths (/var/lib/secret-vault, /etc/sudoers, /etc/pam.d, /etc/shadow)
  are hard-blocked from Passkey auto-approval.

To disable / rollback anytime:
  sudo cp ${PAM_BACKUP} ${PAM_SUDO} && sudo rm -f ${SUDOERS_DROPIN}
================================================================================
EOF

if [[ -x "${SCRIPT_DIR}/security-audit.sh" ]]; then
  "${SCRIPT_DIR}/security-audit.sh" "${SUDO_USER:-}"
fi
