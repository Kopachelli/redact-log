import { test } from 'node:test';
import assert from 'node:assert/strict';
import { redact, redactError, redactJson, scrubString, isSensitiveKeyName } from '../dist/esm/index.js';

test('redacts sensitive keys at any depth', () => {
  const input = {
    user: 'alice',
    auth: { password: 'hunter2', nested: { apiKey: 'sk-live-abc123' } }, // gitleaks:allow
    headers: { Authorization: 'Bearer tok_abc', 'x-tenant': 'acme' },
  };
  const out = redact(input) as any;
  assert.equal(out.user, 'alice');
  assert.equal(out.auth.password, '[REDACTED]');
  assert.equal(out.auth.nested.apiKey, '[REDACTED]');
  assert.equal(out.headers.Authorization, '[REDACTED]');
  assert.equal(out.headers['x-tenant'], 'acme');
});

test('does not over-redact lookalike keys', () => {
  assert.equal(isSensitiveKeyName('bypass'), false);
  assert.equal(isSensitiveKeyName('compass'), false);
  assert.equal(isSensitiveKeyName('tokenizer'), false);
  assert.equal(isSensitiveKeyName('userPassword'), true);
  assert.equal(isSensitiveKeyName('api_key'), true);
  assert.equal(isSensitiveKeyName('clientSecret'), true);
  assert.equal(isSensitiveKeyName('sessionKey'), true);
});

test('scrubs secrets embedded in strings', () => {
  const dirty = 'call failed: Bearer abcdef1234567890 token rejected for ghp_abcdefghijklmnopqrstuvwxyz123456';
  const clean = scrubString(dirty);
  assert.ok(!clean.includes('abcdef1234567890'));
  assert.ok(!clean.includes('ghp_'));
  assert.ok(clean.includes('[REDACTED'));
});

test('scrubs JWTs and PEM blocks', () => {
  const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'; // gitleaks:allow (public jwt.io example)
  assert.ok(!scrubString(`token=${jwt}`).includes(jwt));
  const pem = '-----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY-----';
  assert.ok(!scrubString(pem).includes('MIIabc'));
});

test('scrubs URL credentials but keeps tx hashes', () => {
  const tx = '0x' + 'ab'.repeat(32);
  const clean = scrubString(`tx=${tx} db=postgres://user:s3cret@host/db`);
  assert.ok(clean.includes(tx), 'tx hash preserved');
  assert.ok(!clean.includes('s3cret'), 'password scrubbed');
});

test('redactJson round-trips', () => {
  const out = redactJson('{"password":"x","ok":1}');
  const parsed = JSON.parse(out);
  assert.equal(parsed.password, '[REDACTED]');
  assert.equal(parsed.ok, 1);
});

test('redactError keeps shape, scrubs stack', () => {
  const err = new Error('auth failed for Bearer secrettoken123456');
  (err as any).apiKey = 'sk-should-not-appear';
  const out = redactError(err);
  assert.equal(out.name, 'Error');
  assert.ok(!String(out.message).includes('secrettoken123456'));
  assert.equal(out.apiKey, '[REDACTED]');
});

test('allowlist exempts keys', () => {
  const out = redact({ token: 'keepme' }, { allowlist: (k) => k === 'token' }) as any;
  assert.equal(out.token, 'keepme');
});

test('custom mask', () => {
  const out = redact({ password: 'x' }, { mask: '***' }) as any;
  assert.equal(out.password, '***');
});

test('depth guard truncates deep structures', () => {
  let deep: any = { leaf: 1 };
  for (let i = 0; i < 50; i++) deep = { child: deep };
  const out = redact(deep, { maxDepth: 10 }) as any;
  let cur = out, depth = 0;
  while (cur.child && typeof cur.child === 'object') { cur = cur.child; depth++; }
  assert.ok(depth <= 12);
});

test('input is not mutated', () => {
  const input = { password: 'x', nested: { token: 'y' } };
  redact(input);
  assert.equal(input.password, 'x');
  assert.equal(input.nested.token, 'y');
});

test('circular references produce [CIRCULAR] instead of depth garbage', () => {
  const o: Record<string, unknown> = { name: 'x', password: 'hunter2' };
  o.self = o;
  const out = redact(o) as Record<string, unknown>;
  assert.equal(out.self, '[CIRCULAR]');
  assert.equal(out.password, '[REDACTED]');
});

test('shared (non-cyclic) references are redacted twice, not marked circular', () => {
  const inner = { token: 'abc' };
  const out = redact({ a: inner, b: inner }) as Record<string, Record<string, unknown>>;
  assert.equal(out.a.token, '[REDACTED]');
  assert.equal(out.b.token, '[REDACTED]');
});
