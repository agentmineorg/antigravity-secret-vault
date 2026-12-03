#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT}/release"
VERSION="$(node -p "require('${ROOT}/package.json').version")"
ARCHIVE="${OUT_DIR}/antigravity-secret-vault-${VERSION}.tar.gz"

mkdir -p "${OUT_DIR}"
npm --prefix "${ROOT}" run build >/dev/null

STAGE="$(mktemp -d)"
trap 'rm -rf "${STAGE}"' EXIT
mkdir -p "${STAGE}/secret-vault/scripts"

cp -R \
  "${ROOT}/plugin.json" \
  "${ROOT}/mcp_config.json" \
  "${ROOT}/README.md" \
  "${ROOT}/LICENSE" \
  "${ROOT}/assets" \
  "${ROOT}/bin" \
  "${ROOT}/dist" \
  "${ROOT}/skills" \
  "${ROOT}/rules" \
  "${STAGE}/secret-vault/"

cp "${ROOT}/scripts/secret-vault-run.mjs" "${STAGE}/secret-vault/scripts/secret-vault-run.mjs"
cp "${ROOT}/scripts/secret-vault-daemon.mjs" "${STAGE}/secret-vault/scripts/secret-vault-daemon.mjs"
cp "${ROOT}/scripts/secret-vault-admin.mjs" "${STAGE}/secret-vault/scripts/secret-vault-admin.mjs"
cp "${ROOT}/scripts/pam-passkey-sudo.mjs" "${STAGE}/secret-vault/scripts/pam-passkey-sudo.mjs"
cp "${ROOT}/scripts/install-hardened-daemon.sh" "${STAGE}/secret-vault/scripts/install-hardened-daemon.sh"
cp "${ROOT}/scripts/install-passkey-sudo.sh" "${STAGE}/secret-vault/scripts/install-passkey-sudo.sh"
cp "${ROOT}/scripts/security-audit.sh" "${STAGE}/secret-vault/scripts/security-audit.sh"
chmod 755 "${STAGE}/secret-vault/scripts/"*

tar -czf "${ARCHIVE}" -C "${STAGE}" secret-vault
echo "Created shareable plugin archive: ${ARCHIVE} ($(du -h "${ARCHIVE}" | cut -f1))"
