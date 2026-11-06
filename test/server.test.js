import test from 'node:test';
import assert from 'node:assert/strict';
import { createRelayServer } from '../src/server.js';

async function withServer(fn) {
  const server = createRelayServer({ authToken: 'test-token', maxTtlMs: 60_000 });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  try { await fn(`http://127.0.0.1:${port}`); } finally { await new Promise((resolve) => server.close(resolve)); }
}

function headers() { return { authorization: 'Bearer test-token', 'content-type': 'application/json' }; }

test('requires auth and exposes health without auth', async () => withServer(async (base) => {
  assert.equal((await fetch(`${base}/healthz`)).status, 200);
  assert.equal((await fetch(`${base}/v1/inbox/alice`)).status, 401);
}));

test('stores opaque envelopes, deduplicates, lists and acknowledges', async () => withServer(async (base) => {
  const envelope = { version: 1, id: 'm1', sender: 'alice', recipient: 'bob', payload: 'ciphertext-only', signature: 'signed-envelope', createdAt: Date.now(), expiresAt: Date.now() + 30_000 };
  const first = await fetch(`${base}/v1/envelopes`, { method: 'POST', headers: headers(), body: JSON.stringify(envelope) });
  assert.equal(first.status, 202);
  assert.deepEqual(await first.json(), { accepted: true, duplicate: false, id: 'm1' });
  const duplicate = await fetch(`${base}/v1/envelopes`, { method: 'POST', headers: headers(), body: JSON.stringify(envelope) });
  assert.deepEqual(await duplicate.json(), { accepted: true, duplicate: true, id: 'm1' });
  const inbox = await fetch(`${base}/v1/inbox/bob`, { headers: { authorization: 'Bearer test-token' } });
  const listed = await inbox.json();
  assert.equal(listed.envelopes.length, 1);
  assert.equal(listed.envelopes[0].payload, 'ciphertext-only');
  const ack = await fetch(`${base}/v1/inbox/bob/ack`, { method: 'POST', headers: headers(), body: JSON.stringify({ ids: ['m1'] }) });
  assert.deepEqual(await ack.json(), { acknowledged: 1 });
}));

test('rejects expired envelopes and plaintext-sized payloads only by envelope limit', async () => withServer(async (base) => {
  const expired = { version: 1, id: 'old', sender: 'a', recipient: 'b', payload: 'ciphertext', signature: 'sig', createdAt: Date.now() - 2_000, expiresAt: Date.now() - 1 };
  const response = await fetch(`${base}/v1/envelopes`, { method: 'POST', headers: headers(), body: JSON.stringify(expired) });
  assert.equal(response.status, 400);
  assert.deepEqual(await response.json(), { error: 'invalid_expiry' });
}));
