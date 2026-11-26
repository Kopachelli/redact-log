/**
 * Sensitive key detection via tokenization — precise enough that
 * "bypass"/"compass" don't match but "userPassword"/"api_key" do.
 */

const SINGLE_TERMS = new Set([
  'password', 'passwd', 'passphrase', 'secret', 'token', 'apikey',
  'authorization', 'credential', 'credentials', 'cookie', 'cookies',
  'jwt', 'ssn', 'cvv', 'pin', 'bearer', 'nonce', 'salt',
]);

const BIGRAM_TERMS = new Set([
  'api key', 'access key', 'private key', 'secret key', 'session key',
  'signing key', 'encryption key', 'client secret', 'auth token',
  'access token', 'refresh token', 'id token', 'api secret',
  'credit card', 'card number', 'security code',
]);

/** Split a key into lowercase word tokens: camelCase, snake, kebab, digits. */
export function tokenizeKey(key: string): string[] {
  return key
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

export function isSensitiveKeyName(key: string): boolean {
  const tokens = tokenizeKey(key);
  if (!tokens.length) return false;
  for (const t of tokens) if (SINGLE_TERMS.has(t)) return true;
  for (let i = 0; i + 1 < tokens.length; i++) {
    if (BIGRAM_TERMS.has(`${tokens[i]} ${tokens[i + 1]}`)) return true;
  }
  // Concatenated forms: "apikey", "accesstoken", "clientsecret".
  const joined = tokens.join('');
  for (const term of ['apikey', 'accesstoken', 'refreshtoken', 'idtoken', 'clientsecret', 'privatekey', 'sessionkey', 'signingkey', 'apikeysecret']) {
    if (joined === term || joined.endsWith(term) || joined.startsWith(term)) return true;
  }
  return false;
}

/**
 * String patterns for secrets embedded in free text.
 * Each pattern must have high precision — a false positive redacts data,
 * a false negative leaks a secret.
 */
export const SECRET_PATTERNS: { re: RegExp; replace: (m: string) => string }[] = [
  // PEM private key blocks
  { re: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, replace: () => '[REDACTED:PRIVATE KEY]' },
  // Authorization / Bearer headers
  { re: /\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{8,}/gi, replace: (m) => m.replace(/\s+\S+$/, ' [REDACTED]') },
  // JWTs
  { re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, replace: () => '[REDACTED:JWT]' },
  // OpenAI/Anthropic-style keys
  { re: /\b(sk|pk|api)[-_](?:live|test|proj|ant)?[-_]?[A-Za-z0-9_-]{16,}\b/g, replace: () => '[REDACTED:API KEY]' },
  // GitHub tokens
  { re: /\b(ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}\b/g, replace: () => '[REDACTED:GITHUB TOKEN]' },
  // Slack tokens
  { re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, replace: () => '[REDACTED:SLACK TOKEN]' },
  // AWS access key IDs
  { re: /\bAKIA[0-9A-Z]{16}\b/g, replace: () => '[REDACTED:AWS KEY]' },
  // Stripe-style keys
  { re: /\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b/g, replace: () => '[REDACTED:STRIPE KEY]' },
  // URL-embedded credentials: scheme://user:pass@host
  { re: /\b([a-z][a-z0-9+.-]*:\/\/)[^/\s:@]+:[^/\s@]+@/gi, replace: (m) => m.replace(/:[^/\s@]+@/, ':***@') },
  // NOTE: bare 64-hex strings are intentionally NOT redacted — they are
  // usually tx hashes / content digests, and key-based redaction already
  // covers labeled secrets.
];

export interface RedactOptions {
  /** Extra key names to always redact (exact token match after normalization). */
  extraKeys?: string[];
  /** Extra regexes tested against the raw key. */
  extraKeyPatterns?: RegExp[];
  /** Keys/patterns to never redact. */
  allowlist?: (key: string) => boolean;
  /** Replacement for redacted values. Default '[REDACTED]'. */
  mask?: string | ((key: string) => string);
  /** Max recursion depth. Default 32. Deeper values become '[TRUNCATED]'. */
  maxDepth?: number;
  /** Max total nodes visited. Default 100_000. */
  maxNodes?: number;
  /** Also scrub secrets embedded in string values. Default true. */
  scrubStrings?: boolean;
  /** Custom string scrubber; receives the raw string, returns cleaned. */
  scrubString?: (s: string) => string;
}
