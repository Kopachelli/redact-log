// Wrap your logger once; every downstream call is safe.
import { redact, redactError } from '../dist/esm/index.js';

// Simulate an error report containing secrets at multiple depths
const report = {
  ts: new Date().toISOString(),
  user: { id: 'u_123', email: 'a@b.c' },
  request: {
    headers: {
      Authorization: 'Bearer sk-live-abcdef1234567890',
      'x-api-key': 'pk_test_zzzz',
      'user-agent': 'agent/1.0',
    },
    body: { prompt: 'summarize this', callbackUrl: 'https://hooks.slack.com/services/T00/B00/xxxx' },
  },
  config: { databaseUrl: 'postgres://admin:s3cr3t@db.internal:5432/app', retries: 3 },
};

console.log(JSON.stringify(redact(report), null, 2));

try {
  throw new Error('upstream said: invalid token ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456');
} catch (e) {
  console.log('\nredacted error:', JSON.stringify(redactError(e), null, 2).slice(0, 400));
}
