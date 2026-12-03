#!/usr/bin/env bash
# security-audit.sh
# Audits single-machine OS isolation for Antigravity Secret Vault.
# Checks:
#   1. Live filesystem isolation of /var/lib/secret-vault for the agent user
#   2. Any active NOPASSWD rules in /etc/sudoers and /etc/sudoers.d/*
#   3. Root-equivalent groups (docker, libvirt, lxd, disk)
#   4. secret-vaultd health & enrolled Passkeys count
set -euo pipefail

AUDIT_USER="${1:-${SUDO_USER:-${USER:-}}}"
DATA_DIR="/var/lib/secret-vault"
CONTROL_PORT="${SECRET_VAULT_CONTROL_PORT:-48124}"
WARNINGS=0

echo ""
echo "================================================================================"
echo "Secret Vault Security Audit (user: ${AUDIT_USER:-unknown})"
echo "================================================================================"

# 1. Verify /var/lib/secret-vault is unreadable by the agent user
if [[ -n "${AUDIT_USER}" && "${AUDIT_USER}" != "root" && -d "${DATA_DIR}" ]]; then
  CAN_READ=0
  if [[ "${EUID}" -eq 0 ]]; then
    su -s /bin/sh "${AUDIT_USER}" -c "ls '${DATA_DIR}' >/dev/null 2>&1" 2>/dev/null && CAN_READ=1 || true
  else
    ls "${DATA_DIR}" >/dev/null 2>&1 && CAN_READ=1 || true
  fi
  if [[ "${CAN_READ}" -eq 1 ]]; then
    echo "[WARN] User '${AUDIT_USER}' CAN read ${DATA_DIR}! Expected Permission denied."
    WARNINGS=$((WARNINGS + 1))
  else
    echo "[OK]   OS isolation verified: '${AUDIT_USER}' gets Permission denied on ${DATA_DIR}."
  fi
fi

# 2. Detect active NOPASSWD rules in /etc/sudoers and /etc/sudoers.d/*
if [[ "${EUID}" -eq 0 ]]; then
  NOPASSWD_HITS="$(grep -rnE '^[^#].*NOPASSWD' /etc/sudoers /etc/sudoers.d/ 2>/dev/null || true)"
  if [[ -n "${NOPASSWD_HITS}" ]]; then
    echo "[WARN] Passwordless sudo (NOPASSWD) rules detected:"
    while IFS= read -r line; do
      echo "         ${line}"
    done <<< "${NOPASSWD_HITS}"
    echo "       -> An AI agent running as '${AUDIT_USER}' could escalate to root via NOPASSWD."
    echo "       -> After verifying your password (su - ${AUDIT_USER} -c 'echo OK'), disable"
    echo "          blanket NOPASSWD rules using 'sudo visudo' or moving the drop-in file."
    WARNINGS=$((WARNINGS + 1))
  else
    echo "[OK]   No active NOPASSWD sudo rules found."
  fi
else
  if sudo -n true 2>/dev/null; then
    echo "[WARN] Current user has active NOPASSWD sudo! An agent could escalate to root."
    WARNINGS=$((WARNINGS + 1))
  else
    echo "[OK]   Current user does not have blanket NOPASSWD sudo."
  fi
fi

# 3. Check root-equivalent Linux groups
if [[ -n "${AUDIT_USER}" && "${AUDIT_USER}" != "root" ]]; then
  USER_GROUPS="$(id -nG "${AUDIT_USER}" 2>/dev/null || true)"
  PRIV_GROUPS=()
  for g in docker libvirt lxd disk; do
    if [[ " ${USER_GROUPS} " == *" ${g} "* ]]; then
      PRIV_GROUPS+=("${g}")
    fi
  done
  if [[ "${#PRIV_GROUPS[@]}" -gt 0 ]]; then
    echo "[WARN] User '${AUDIT_USER}' belongs to privileged/root-equivalent group(s): ${PRIV_GROUPS[*]}"
    echo "       -> For strict isolation, consider Docker Rootless mode or removing unused groups."
    WARNINGS=$((WARNINGS + 1))
  else
    echo "[OK]   No root-equivalent groups (docker/libvirt/lxd/disk) assigned to '${AUDIT_USER}'."
  fi
fi

# 4. Check daemon health & Passkey enrollment
HEALTH_JSON="$(curl -fsS --max-time 2 "http://127.0.0.1:${CONTROL_PORT}/health" 2>/dev/null || true)"
if [[ -n "${HEALTH_JSON}" ]]; then
  PK_COUNT="$(echo "${HEALTH_JSON}" | grep -oE '"passkeysCount":[0-9]+' | cut -d: -f2 || echo "0")"
  echo "[OK]   secret-vaultd is running on 127.0.0.1:${CONTROL_PORT} (Passkeys enrolled: ${PK_COUNT:-0})."
  if [[ "${PK_COUNT:-0}" == "0" ]]; then
    echo "[TIP]  No Passkey registered yet. Run:"
    echo "         sudo secret-vault-admin enroll-passkey"
  fi
else
  echo "[WARN] secret-vaultd is not responding on http://127.0.0.1:${CONTROL_PORT}/health."
  WARNINGS=$((WARNINGS + 1))
fi

echo "--------------------------------------------------------------------------------"
if [[ "${WARNINGS}" -eq 0 ]]; then
  echo "Audit Result: PASS (0 warnings)"
else
  echo "Audit Result: ${WARNINGS} warning(s) found — review items marked [WARN] above."
fi
echo "================================================================================"
