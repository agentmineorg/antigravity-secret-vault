/**
 * Deterministic host pinning & allowlist validation for Secret Vault proxy mode.
 * Pure functions, zero external dependencies.
 */

const EXACT_HOST_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;
const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;

export const KNOWN_PROVIDER_HOSTS = Object.freeze({
  OPENAI_API_KEY: ['api.openai.com'],
  OPENAI_KEY: ['api.openai.com'],
  GEMINI_API_KEY: ['generativelanguage.googleapis.com'],
  GOOGLE_API_KEY: ['generativelanguage.googleapis.com'],
  ANTHROPIC_API_KEY: ['api.anthropic.com'],
  CLAUDE_API_KEY: ['api.anthropic.com'],
  CLOUDFLARE_API_TOKEN: ['api.cloudflare.com'],
  CLOUDFLARE_API_KEY: ['api.cloudflare.com'],
  CLOUDFLARE_FOCALIS_API_KEY: ['api.cloudflare.com'],
  CF_API_TOKEN: ['api.cloudflare.com'],
  GITHUB_TOKEN: ['api.github.com', 'uploads.github.com'],
  GH_TOKEN: ['api.github.com', 'uploads.github.com'],
  STRIPE_API_KEY: ['api.stripe.com'],
  STRIPE_SECRET_KEY: ['api.stripe.com'],
  ELEVENLABS_API_KEY: ['api.elevenlabs.io'],
  FAL_KEY: ['fal.run', 'queue.fal.run', '*.fal.run'],
  FAL_API_KEY: ['fal.run', 'queue.fal.run', '*.fal.run'],
  REPLICATE_API_TOKEN: ['api.replicate.com'],
  GROQ_API_KEY: ['api.groq.com'],
  OPENROUTER_API_KEY: ['openrouter.ai'],
  RESEND_API_KEY: ['api.resend.com'],
  XAI_API_KEY: ['api.x.ai'],
  PERPLEXITY_API_KEY: ['api.perplexity.ai'],
  SLACK_BOT_TOKEN: ['slack.com', '*.slack.com'],
  SLACK_TOKEN: ['slack.com', '*.slack.com'],
  NOTION_API_KEY: ['api.notion.com'],
  NOTION_TOKEN: ['api.notion.com'],
  VERCEL_TOKEN: ['api.vercel.com'],
  NETLIFY_AUTH_TOKEN: ['api.netlify.com'],
  TELEGRAM_BOT_TOKEN: ['api.telegram.org'],
  DISCORD_BOT_TOKEN: ['discord.com'],
  HF_TOKEN: ['huggingface.co', '*.huggingface.co'],
  HUGGINGFACE_TOKEN: ['huggingface.co', '*.huggingface.co'],
  SUPABASE_SERVICE_ROLE_KEY: ['*.supabase.co'],
  SUPABASE_ANON_KEY: ['*.supabase.co'],
});

export function suggestAllowedHosts(secretName) {
  const key = String(secretName ?? '').trim().toUpperCase();
  if (!key) return [];
  if (KNOWN_PROVIDER_HOSTS[key]) {
    return [...KNOWN_PROVIDER_HOSTS[key]];
  }
  if (key.includes('OPENAI')) return ['api.openai.com'];
  if (key.includes('ANTHROPIC') || key.includes('CLAUDE')) return ['api.anthropic.com'];
  if (key.includes('GEMINI')) return ['generativelanguage.googleapis.com'];
  if (key.includes('CLOUDFLARE')) return ['api.cloudflare.com'];
  if (key.includes('GITHUB')) return ['api.github.com'];
  if (key.includes('STRIPE')) return ['api.stripe.com'];
  if (key.includes('SUPABASE')) return ['*.supabase.co'];
  if (key.includes('ELEVENLABS')) return ['api.elevenlabs.io'];
  if (key.includes('OPENROUTER')) return ['openrouter.ai'];
  if (key.includes('RESEND')) return ['api.resend.com'];
  if (key.includes('VERCEL')) return ['api.vercel.com'];
  if (key.includes('NETLIFY')) return ['api.netlify.com'];
  return [];
}

/**
 * Strips protocol/path/port if accidentally provided and validates an allowlist pattern.
 * Allowed forms:
 * - Exact hostname: "api.openai.com", "localhost", "127.0.0.1"
 * - Subdomain wildcard: "*.openai.com" (requires at least 2 domain labels after "*.")
 * Rejected: "*", "*.*", "*.com", empty, invalid characters, credentials in URL.
 */
export function normalizeHostPattern(raw) {
  let s = String(raw ?? '').trim().toLowerCase();
  if (!s) return null;

  // Reject anything containing whitespace or userinfo "@"
  if (/\s|@/.test(s)) {
    throw new Error(`Invalid allowed host pattern "${raw}".`);
  }

  // Strip scheme if user pasted a full URL like "https://api.openai.com/v1"
  if (s.startsWith('https://') || s.startsWith('http://')) {
    try {
      const u = new URL(s);
      s = u.hostname.toLowerCase();
    } catch {
      throw new Error(`Invalid allowed host URL "${raw}".`);
    }
  } else {
    // Strip trailing slash/path or port
    s = s.split('/')[0];
    if (s.startsWith('[') && s.includes(']')) {
      s = s.slice(1, s.indexOf(']'));
    } else if (s.includes(':')) {
      s = s.split(':')[0];
    }
  }

  // Remove trailing DNS root dot
  s = s.replace(/\.$/, '');
  if (!s) return null;

  if (s.startsWith('*.')) {
    const suffix = s.slice(2);
    // Require at least 2 labels (e.g. "openai.com", never "*.com" or "*")
    if (!suffix.includes('.') || !EXACT_HOST_RE.test(suffix) || IPV4_RE.test(suffix)) {
      throw new Error(
        `Wildcard host "${raw}" is too broad or invalid. Use at least two labels like "*.openai.com".`
      );
    }
    return `*.${suffix}`;
  }

  if (s.includes('*')) {
    throw new Error(`Invalid wildcard syntax in "${raw}". Only leading "*." is supported.`);
  }

  if (s === '::1') return '::1';

  if (IPV4_RE.test(s)) {
    const octets = s.split('.').map(Number);
    if (octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
      throw new Error(`Invalid IPv4 host "${raw}".`);
    }
    return s;
  }

  if (!EXACT_HOST_RE.test(s)) {
    throw new Error(`Invalid host pattern "${raw}".`);
  }
  return s;
}

export function normalizeHostList(input) {
  if (input === undefined || input === null) return [];
  const rawItems = Array.isArray(input)
    ? input
    : String(input)
        .split(/[\n,;]+/)
        .map((x) => x.trim());
  const seen = new Set();
  const result = [];
  for (const item of rawItems) {
    if (!item || !String(item).trim()) continue;
    const norm = normalizeHostPattern(item);
    if (norm && !seen.has(norm)) {
      seen.add(norm);
      result.push(norm);
    }
  }
  return result;
}

export function normalizeTargetHost(raw) {
  let s = String(raw ?? '').trim().toLowerCase();
  if (!s) return '';
  if (s.startsWith('[')) {
    const end = s.indexOf(']');
    if (end > 0) return s.slice(1, end);
  }
  const colonIdx = s.indexOf(':');
  if (colonIdx > -1) {
    s = s.slice(0, colonIdx);
  }
  return s.replace(/\.$/, '');
}

/**
 * Deterministic host matcher. Deny-by-default if allowedHosts is empty.
 */
export function isHostAllowed(targetHost, allowedHosts) {
  const host = normalizeTargetHost(targetHost);
  if (!host || !Array.isArray(allowedHosts) || allowedHosts.length === 0) {
    return false;
  }

  for (const rawPattern of allowedHosts) {
    const pattern = String(rawPattern ?? '').trim().toLowerCase().replace(/\.$/, '');
    if (!pattern) continue;
    if (pattern === host) return true;
    if (pattern.startsWith('*.')) {
      const suffix = pattern.slice(2);
      if (suffix && host.endsWith(`.${suffix}`) && host.length > suffix.length + 1) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Allows a caller (e.g. CLI --host) to NARROW a secret's vault allowedHosts, never widen them.
 */
export function narrowAllowedHosts(vaultAllowedHosts, requestedHosts) {
  const base = normalizeHostList(vaultAllowedHosts);
  const req = normalizeHostList(requestedHosts);
  if (req.length === 0) return base;
  if (base.length === 0) {
    throw new Error(
      'This secret has no allowed_hosts configured in Secret Vault. Configure allowed hosts in the Vault UI before using proxy mode.'
    );
  }

  const narrowed = [];
  for (const h of req) {
    if (h.startsWith('*.')) {
      // Wildcard request is only valid if exact same wildcard or broader wildcard exists in base
      const suffix = h.slice(2);
      const covered = base.some((b) => {
        if (b === h) return true;
        if (b.startsWith('*.')) {
          const bSuffix = b.slice(2);
          return suffix.endsWith(`.${bSuffix}`);
        }
        return false;
      });
      if (!covered) {
        throw new Error(`Requested host pattern "${h}" is not permitted by vault policy [${base.join(', ')}].`);
      }
      narrowed.push(h);
    } else if (isHostAllowed(h, base)) {
      narrowed.push(h);
    } else {
      throw new Error(`Requested host "${h}" is not permitted by vault policy [${base.join(', ')}].`);
    }
  }
  return narrowed;
}
