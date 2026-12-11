# redact-log

[![npm](https://img.shields.io/npm/v/redact-log)](https://www.npmjs.com/package/redact-log) [![minzip](https://img.shields.io/bundlephobia/minzip/redact-log)](https://bundlephobia.com/package/redact-log) [![zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)](https://www.npmjs.com/package/redact-log?activeTab=dependencies)

Recursive secret redaction for logs, errors, and API payloads. Zero dependencies.

```ts
import { redact, redactError, scrubString } from 'redact-log';

// Structured values: sensitive keys masked at any depth
const safe = redact({
  user: 'alice',
  auth: { password: 'hunter2', sessionKey: 'abc' },
  request: { headers: { Authorization: 'Bearer eyJ…' } },
});
// safe.auth.password === '[REDACTED]', safe.user untouched

// Errors: message + stack + own props scrubbed
console.log(redactError(err));

// Free text: known secret shapes masked in place
scrubString('failed: Bearer abc123… ghp_…');
```

## Two layers, both precise

**Key-based** — tokens the key into words (`userPassword`, `api_key`, `clientSecret`, `x-auth-token`) and matches against a curated term list. Deliberately *doesn't* substring-match: `bypass`, `compass`, and `tokenizer` stay intact.

**Pattern-based** — high-precision shapes in free text: PEM blocks, JWTs, `Bearer`/`Basic` credentials, OpenAI/Anthropic/GitHub/Slack/Stripe/AWS key formats, URL-embedded `user:pass@`.

Deliberately **not** redacted: bare 64-hex strings — those are usually tx hashes and content digests, and your logs need them.

## Guards

`maxDepth` (32) and `maxNodes` (100k) truncate pathological inputs instead of hanging or blowing the stack. Circular references redact correctly as `[CIRCULAR]` instead of corrupting output or looping. Input is never mutated; class instances degrade to safe representations (`[BYTES n]`, `[FUNCTION name]`).

## API

```ts
redact(value, options?) → redacted deep copy
redactError(error, options?) → { name, message, stack, ...props }
redactJson(jsonString, options?) → redacted JSON string
scrubString(text, options?) → scrubbed text
isSensitiveKeyName(key) → boolean   // for your own pipelines
tokenizeKey(key) → string[]
```

Options: `extraKeys`, `extraKeyPatterns`, `allowlist`, `mask`, `maxDepth`, `maxNodes`, `scrubStrings`, `scrubString`.

## Honest limits

- Redaction is best-effort pattern matching, not proof. A secret in an unrecognized format will pass through — that's why `extraKeys`/`scrubString` hooks exist.
- It's for *your* logs. Don't send redacted output anywhere you wouldn't send the raw secret.

## Install

```sh
npm install redact-log
```

## Related packages

- [bounded-json](https://github.com/Kopachelli/bounded-json) — adversarial JSON parsing
- [verifiable-log](https://github.com/Kopachelli/verifiable-log) — tamper-evident audit logs

All by the same author; zero dependencies, MIT.
