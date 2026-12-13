import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRelayServer } from '../src/server.js';

async function withServer(fn, options = {}) {
  const server = createRelayServer({ authToken: 'test-token', maxTtlMs: 60_000, ...options });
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


test('scoped peer tokens restrict sender, inbox and acknowledgement identity', async () => {
  const hash = (token) => createHash('sha256').update(token).digest('hex');
  await withServer(async (base) => {
    const alice = { authorization: 'Bearer alice-token', 'content-type': 'application/json' };
    const bob = { authorization: 'Bearer bob-token', 'content-type': 'application/json' };
    const envelope = { version: 1, id: 'm-scoped', sender: 'alice', recipient: 'bob', payload: 'Y2lwaGVydGV4dA==', signature: 'c2ln', createdAt: Date.now(), expiresAt: Date.now() + 30_000 };
    assert.equal((await fetch(`${base}/v1/envelopes`, { method: 'POST', headers: alice, body: JSON.stringify(envelope) })).status, 202);
    assert.equal((await fetch(`${base}/v1/envelopes`, { method: 'POST', headers: alice, body: JSON.stringify({ ...envelope, id: 'm-forged', sender: 'bob' }) })).status, 403);
    assert.equal((await fetch(`${base}/v1/inbox/alice`, { headers: alice })).status, 200);
    assert.equal((await fetch(`${base}/v1/inbox/bob`, { headers: alice })).status, 403);
    const inbox = await fetch(`${base}/v1/inbox/bob`, { headers: bob });
    assert.equal((await inbox.json()).envelopes[0].id, 'm-scoped');
    assert.equal((await fetch(`${base}/v1/inbox/bob/ack`, { method: 'POST', headers: alice, body: JSON.stringify({ ids: ['m-scoped'] }) })).status, 403);
    assert.equal((await fetch(`${base}/v1/inbox/bob/ack`, { method: 'POST', headers: bob, body: JSON.stringify({ ids: ['m-scoped'] }) })).status, 200);
  }, { peerTokenHashes: { alice: hash('alice-token'), bob: hash('bob-token') } });
});

test('persists opaque queued envelopes and acknowledgements across restart', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'oc-chat-relay-'));
  const stateFile = join(directory, 'queue.json');
  const options = { authToken: 'test-token', stateFile, maxTtlMs: 60_000 };
  const envelope = { version: 1, id: 'm-persist', sender: 'alice', recipient: 'bob', payload: 'opaque-ciphertext', signature: 'opaque-signature', createdAt: Date.now(), expiresAt: Date.now() + 30_000 };
  const serve = async (server, action) => {
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const base = `http://127.0.0.1:${server.address().port}`;
    try { await action(base); } finally { await new Promise((resolve) => server.close(resolve)); }
  };
  try {
    await serve(createRelayServer(options), async (base) => {
      const result = await fetch(`${base}/v1/envelopes`, { method: 'POST', headers: headers(), body: JSON.stringify(envelope) });
      assert.equal(result.status, 202);
    });
    assert.equal(statSync(stateFile).mode & 0o777, 0o600);
    const persisted = readFileSync(stateFile, 'utf8');
    assert.match(persisted, /opaque-ciphertext/);
    await serve(createRelayServer(options), async (base) => {
      const inbox = await fetch(`${base}/v1/inbox/bob`, { headers: { authorization: 'Bearer test-token' } });
      assert.equal((await inbox.json()).envelopes[0].id, 'm-persist');
      const ack = await fetch(`${base}/v1/inbox/bob/ack`, { method: 'POST', headers: headers(), body: JSON.stringify({ ids: ['m-persist'] }) });
      assert.deepEqual(await ack.json(), { acknowledged: 1 });
    });
    await serve(createRelayServer(options), async (base) => {
      const inbox = await fetch(`${base}/v1/inbox/bob`, { headers: { authorization: 'Bearer test-token' } });
      assert.deepEqual((await inbox.json()).envelopes, []);
    });
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('bounded long poll wakes when an envelope arrives', async () => withServer(async (base) => {
  const pending = fetch(`${base}/v1/inbox/bob?waitMs=2000`, { headers: { authorization: 'Bearer test-token' } });
  await new Promise((resolve) => setTimeout(resolve, 20));
  const envelope = { version: 1, id: 'm-wake', sender: 'alice', recipient: 'bob', payload: 'Y2lwaGVydGV4dA==', signature: 'c2ln', createdAt: Date.now(), expiresAt: Date.now() + 30_000 };
  await fetch(`${base}/v1/envelopes`, { method: 'POST', headers: headers(), body: JSON.stringify(envelope) });
  const response = await pending;
  assert.equal(response.status, 200);
  assert.equal((await response.json()).envelopes[0].id, 'm-wake');
}));

test('rejects a long-poll duration above the configured cap', async () => withServer(async (base) => {
  const response = await fetch(`${base}/v1/inbox/bob?waitMs=25001`, { headers: { authorization: 'Bearer test-token' } });
  assert.equal(response.status, 400);
  assert.deepEqual(await response.json(), { error: 'invalid_wait_ms' });
}));
