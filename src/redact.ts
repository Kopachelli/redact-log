import { SECRET_PATTERNS, isSensitiveKeyName } from './patterns.js';
import type { RedactOptions } from './patterns.js';

const DEFAULT_MASK = '[REDACTED]';

function maskFor(key: string, options: RedactOptions): string {
  return typeof options.mask === 'function' ? options.mask(key) : (options.mask ?? DEFAULT_MASK);
}

function isSensitiveKey(key: string, options: RedactOptions): boolean {
  if (options.allowlist?.(key)) return false;
  if (isSensitiveKeyName(key)) return true;
  if ((options.extraKeys ?? []).some((k) => key.toLowerCase().includes(k.toLowerCase()))) return true;
  return (options.extraKeyPatterns ?? []).some((re) => re.test(key));
}

/** Scrub known secret patterns from a free-form string. */
export function scrubString(s: string, options: RedactOptions = {}): string {
  if (options.scrubStrings === false) return s;
  const scrub = options.scrubString ?? ((v: string) => {
    let out = v;
    for (const { re, replace } of SECRET_PATTERNS) out = out.replace(re, replace);
    return out;
  });
  return scrub(s);
}

interface Ctx {
  options: RedactOptions;
  nodes: number;
  maxNodes: number;
  /** Objects on the current recursion path — cycle detection. */
  path: WeakSet<object>;
}

function redactValue(value: unknown, key: string | null, depth: number, ctx: Ctx): unknown {
  if (++ctx.nodes > ctx.maxNodes) return '[TRUNCATED: NODE LIMIT]';
  if (depth > (ctx.options.maxDepth ?? 32)) return '[TRUNCATED: DEPTH]';

  if (value === null || value === undefined) return value;

  if (typeof value === 'string') {
    if (key !== null && isSensitiveKey(key, ctx.options)) return maskFor(key, ctx.options);
    return scrubString(value, ctx.options);
  }
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') {
    return typeof value === 'bigint' ? value.toString() : value;
  }
  if (value instanceof Date) return value.toISOString();
  if (value instanceof Error) return redactError(value, ctx.options);
  if (value instanceof Uint8Array) return `[BYTES ${value.length}]`;
  if (ArrayBuffer.isView(value)) return `[BYTES ${value.byteLength}]`;
  if (value instanceof ArrayBuffer) return `[BYTES ${value.byteLength}]`;
  if (typeof value === 'function') return `[FUNCTION ${value.name || 'anonymous'}]`;
  if (typeof value === 'symbol') return value.toString();

  if (Array.isArray(value)) {
    if (ctx.path.has(value)) return '[CIRCULAR]';
    ctx.path.add(value);
    const arr = value.map((v) => redactValue(v, null, depth + 1, ctx));
    ctx.path.delete(value);
    return arr;
  }
  if (typeof value === 'object') {
    if (ctx.path.has(value)) return '[CIRCULAR]';
    ctx.path.add(value);
    try {
      return redactObject(value, key, depth, ctx);
    } finally {
      ctx.path.delete(value);
    }
  }
  return String(value);
}

function redactObject(value: object, key: string | null, depth: number, ctx: Ctx): unknown {
    if (value instanceof Map) {
      const out = new Map();
      for (const [k, v] of value) out.set(redactValue(k, null, depth + 1, ctx), redactValue(v, String(k), depth + 1, ctx));
      return out;
    }
    if (value instanceof Set) {
      return new Set([...value].map((v) => redactValue(v, null, depth + 1, ctx)));
    }
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = isSensitiveKey(k, ctx.options) ? maskFor(k, ctx.options) : redactValue(v, k, depth + 1, ctx);
    }
    return out;
}

/**
 * Recursively redact secrets from any JSON-ish value.
 * Returns a new value; the input is never mutated.
 */
export function redact<T = unknown>(value: T, options: RedactOptions = {}): T {
  const ctx: Ctx = { options, nodes: 0, maxNodes: options.maxNodes ?? 100_000, path: new WeakSet() };
  return redactValue(value, null, 0, ctx) as T;
}

/** Redact an Error for logging: message + own enumerable props, stack scrubbed. */
export function redactError(error: unknown, options: RedactOptions = {}): Record<string, unknown> {
  if (!(error instanceof Error)) return { value: redact(error, options) };
  const out: Record<string, unknown> = {
    name: error.name,
    message: scrubString(error.message, options),
  };
  if (error.stack) out.stack = scrubString(error.stack, options);
  for (const [k, v] of Object.entries(error)) {
    out[k] = isSensitiveKey(k, options) ? maskFor(k, options) : redact(v, options);
  }
  return out;
}

/** Redact a JSON string (parse → redact → stringify). Falls back to string scrub on parse failure. */
export function redactJson(json: string, options: RedactOptions = {}): string {
  try {
    return JSON.stringify(redact(JSON.parse(json), options));
  } catch {
    return scrubString(json, options);
  }
}
