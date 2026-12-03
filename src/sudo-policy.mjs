/**
 * Deterministic policy guard for biometric Passkey sudo approvals.
 * Even if an approval request arrives, commands attempting to read/tamper with the vault,
 * sudoers, PAM, or shadow passwords are HARD-BLOCKED from Passkey auto-approval
 * (forcing manual terminal password entry).
 */

const HARD_DENY_PATTERNS = [
  /\/var\/lib\/secret-vault/i,
  /\.master\.key/i,
  /daemon\.env/i,
  /\/etc\/sudoers/i,
  /\bvisudo\b/i,
  /\/etc\/pam\.d/i,
  /\/etc\/shadow/i,
  /vuos-nopasswd/i,
  /pam-passkey-sudo/i,
];

const HIGH_RISK_PATTERNS = [
  /\b(bash|sh|zsh|fish|dash|su|login)\b/i,
  /\b(rm\s+-rf|dd\s+|mkfs|fdisk|parted|chmod\s+777|chown\s+root)\b/i,
  /\b(useradd|usermod|passwd|chpasswd)\b/i,
  /\/usr\/local\/lib\/antigravity-secret-vault/i,
  /\bsystemctl\s+(stop|disable|mask)\s+secret-vaultd\b/i,
];

export function evaluateSudoCommandPolicy(command) {
  const cmd = String(command ?? '').trim();
  if (!cmd) {
    return { allowed: false, hardBlocked: true, highRisk: true, reason: 'Empty command is not permitted.' };
  }

  for (const re of HARD_DENY_PATTERNS) {
    if (re.test(cmd)) {
      return {
        allowed: false,
        hardBlocked: true,
        highRisk: true,
        reason: `Hard-blocked by Secret Vault anti-tamper policy (matched ${re.source}). Use manual terminal password instead.`,
      };
    }
  }

  let highRisk = false;
  for (const re of HIGH_RISK_PATTERNS) {
    if (re.test(cmd)) {
      highRisk = true;
      break;
    }
  }

  return {
    allowed: true,
    hardBlocked: false,
    highRisk,
    reason: null,
  };
}
