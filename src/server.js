import http from 'node:http';
import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';

const DEFAULT_MAX_PAYLOAD = 64 * 1024;
const DEFAULT_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const DEFAULT_MAX_QUEUE = 1000;
const MAX_WAIT_MS = 25_000;
const DEFAULT_MAX_TOTAL_QUEUE = 10_000;
const MAX_STATE_FILE_BYTES = 64 * 1024 * 1024;
const ENVELOPE_VERSION = 1;
const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000;

function json(res, status, body) {
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  res.end(JSON.stringify(body));
}

function parsePeerTokenHashes(value) {
  const input = typeof value === 'string' ? JSON.parse(value || '{}') : (value ?? {});
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new Error('invalid_peer_token_map');
  const entries = Object.entries(input);
  if (entries.length > 10_000) throw new Error('peer_token_map_too_large');
  const result = new Map();
  for (const [peerId, hash] of entries) {
    if (!peerId || peerId.length > 256 || typeof hash !== 'string' || !/^[a-f0-9]{64}$/i.test(hash)) {
      throw new Error('invalid_peer_token_entry');
    }
    const normalized = hash.toLowerCase();
    if ([...result.values()].includes(normalized)) throw new Error('duplicate_peer_token_hash');
    result.set(peerId, normalized);
  }
  return result;
}

function safeEqualText(a, b) {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

function authenticate(req, authToken, allowInsecureDev, peerTokenHashes) {
  const header = req.headers.authorization ?? '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  if (authToken && safeEqualText(token, authToken)) return { role: 'admin', peerId: null };
  if (!authToken && allowInsecureDev) return { role: 'admin', peerId: null };
  if (token) {
    const hash = createHash('sha256').update(token).digest('hex');
    for (const [peerId, expectedHash] of peerTokenHashes) {
      if (safeEqualText(hash, expectedHash)) return { role: 'peer', peerId };
    }
  }
  return null;
}

async function readJson(req, maxBytes) {
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > maxBytes) throw new Error('body_too_large');
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new Error('invalid_json');
  }
}

function validateEnvelope(input, now, maxPayload, maxTtlMs) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new Error('invalid_envelope');
  if (input.version !== ENVELOPE_VERSION) throw new Error('unsupported_envelope_version');
  for (const field of ['id', 'sender', 'recipient', 'payload', 'signature']) {
    if (typeof input[field] !== 'string' || input[field].length === 0) throw new Error(`invalid_${field}`);
  }
  if (input.id.length > 128 || input.sender.length > 256 || input.recipient.length > 256 || input.signature.length > 4096) {
    throw new Error('field_too_large');
  }
  if (!/^[A-Za-z0-9+/=_-]+$/.test(input.payload) || Buffer.byteLength(input.payload, 'utf8') > maxPayload * 2) {
    throw new Error('invalid_payload');
  }
  if (!/^[A-Za-z0-9+/=_-]+$/.test(input.signature)) throw new Error('invalid_signature');
  const createdAt = Number(input.createdAt);
  const expiresAt = Number(input.expiresAt);
  if (!Number.isSafeInteger(createdAt) || createdAt > now + MAX_CLOCK_SKEW_MS || createdAt < now - maxTtlMs) throw new Error('invalid_created_at');
  if (!Number.isSafeInteger(expiresAt) || expiresAt <= now || expiresAt <= createdAt || expiresAt > now + maxTtlMs) throw new Error('invalid_expiry');
  return Object.freeze({
    version: ENVELOPE_VERSION,
    id: input.id,
    sender: input.sender,
    recipient: input.recipient,
    payload: input.payload,
    signature: input.signature,
    createdAt,
    expiresAt,
  });
}

function loadQueues(stateFile, { now, maxPayload, maxTtlMs, maxQueue, maxTotalQueue }) {
  if (!stateFile || !existsSync(stateFile)) return new Map();
  const stats = statSync(stateFile);
  if (!stats.isFile() || stats.size > MAX_STATE_FILE_BYTES) throw new Error('invalid_relay_state_file_size');
  let state;
  try {
    state = JSON.parse(readFileSync(stateFile, 'utf8'));
  } catch {
    throw new Error('invalid_relay_state_file');
  }
  if (state?.version !== 1 || !Array.isArray(state.envelopes)) throw new Error('invalid_relay_state_file');
  const queues = new Map();
  let total = 0;
  for (const raw of state.envelopes) {
    if (Number(raw?.expiresAt) <= now) continue;
    const envelope = validateEnvelope(raw, now, maxPayload, maxTtlMs);
    const queue = queues.get(envelope.recipient) ?? [];
    if (queue.length >= maxQueue || ++total > maxTotalQueue) throw new Error('relay_state_queue_limit_exceeded');
    queue.push(envelope);
    queues.set(envelope.recipient, queue);
  }
  return queues;
}

function persistQueues(stateFile, queues) {
  if (!stateFile) return;
  const envelopes = [...queues.values()].flat();
  const content = JSON.stringify({ version: 1, envelopes });
  if (Buffer.byteLength(content, 'utf8') > MAX_STATE_FILE_BYTES) throw new Error('relay_state_file_too_large');
  const directory = dirname(stateFile);
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  const temporary = `${stateFile}.${process.pid}.${randomUUID()}.tmp`;
  let descriptor;
  try {
    descriptor = openSync(temporary, 'wx', 0o600);
    writeFileSync(descriptor, content, 'utf8');
    fsyncSync(descriptor);
    closeSync(descriptor);
    descriptor = undefined;
    renameSync(temporary, stateFile);
    const dirDescriptor = openSync(directory, 'r');
    try { fsyncSync(dirDescriptor); } finally { closeSync(dirDescriptor); }
  } catch (error) {
    if (descriptor !== undefined) closeSync(descriptor);
    try { unlinkSync(temporary); } catch {}
    throw new Error('persistence_failed', { cause: error });
  }
}

function inboxSlice(queue, after, limit) {
  const start = after ? Math.max(queue.findIndex((item) => item.id === after) + 1, 0) : 0;
  return { start, envelopes: queue.slice(start, start + limit) };
}

export function createRelayServer(options = {}) {
  const authToken = options.authToken ?? process.env.OC_RELAY_AUTH_TOKEN ?? '';
  const allowInsecureDev = options.allowInsecureDev ?? process.env.OC_RELAY_ALLOW_INSECURE_DEV === '1';
  if (!authToken && !allowInsecureDev) throw new Error('OC_RELAY_AUTH_TOKEN is required');
  const peerTokenHashes = parsePeerTokenHashes(options.peerTokenHashes ?? process.env.OC_RELAY_PEER_TOKEN_HASHES_JSON);
  const maxPayload = options.maxPayload ?? DEFAULT_MAX_PAYLOAD;
  const maxTtlMs = options.maxTtlMs ?? DEFAULT_TTL_MS;
  const maxQueue = options.maxQueue ?? DEFAULT_MAX_QUEUE;
  const maxTotalQueue = options.maxTotalQueue ?? DEFAULT_MAX_TOTAL_QUEUE;
  const stateFileValue = options.stateFile ?? process.env.OC_RELAY_STATE_FILE ?? '';
  const stateFile = stateFileValue ? resolve(stateFileValue) : '';
  const queues = loadQueues(stateFile, { now: Date.now(), maxPayload, maxTtlMs, maxQueue, maxTotalQueue });
  const waiters = new Map();

  function wakeRecipient(recipient) {
    const pending = waiters.get(recipient);
    if (!pending) return;
    for (const wake of [...pending]) wake();
  }

  function waitForRecipient(recipient, waitMs, res) {
    return new Promise((resolve) => {
      let settled = false;
      const pending = waiters.get(recipient) ?? new Set();
      const finish = (connected = true) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        pending.delete(wake);
        if (!pending.size) waiters.delete(recipient);
        res.off('close', onClose);
        resolve(connected);
      };
      const wake = () => finish(true);
      const onClose = () => finish(false);
      const timer = setTimeout(() => finish(true), waitMs);
      pending.add(wake);
      waiters.set(recipient, pending);
      res.once('close', onClose);
    });
  }

  function purge(now = Date.now()) {
    let changed = false;
    for (const [recipient, queue] of queues) {
      const fresh = queue.filter((envelope) => envelope.expiresAt > now);
      if (fresh.length !== queue.length) changed = true;
      if (fresh.length) queues.set(recipient, fresh);
      else queues.delete(recipient);
    }
    return changed;
  }

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://relay.invalid');
      if (purge()) persistQueues(stateFile, queues);
      if (req.method === 'GET' && url.pathname === '/healthz') return json(res, 200, { status: 'ok' });
      const principal = authenticate(req, authToken, allowInsecureDev, peerTokenHashes);
      if (!principal) return json(res, 401, { error: 'unauthorized' });

      if (req.method === 'POST' && url.pathname === '/v1/envelopes') {
        const input = await readJson(req, maxPayload * 4);
        const envelope = validateEnvelope(input, Date.now(), maxPayload, maxTtlMs);
        if (principal.peerId && envelope.sender !== principal.peerId) return json(res, 403, { error: 'sender_not_authorized' });
        const queue = queues.get(envelope.recipient) ?? [];
        if (queue.some((item) => item.id === envelope.id)) return json(res, 202, { accepted: true, duplicate: true, id: envelope.id });
        const total = [...queues.values()].reduce((count, items) => count + items.length, 0);
        if (queue.length >= maxQueue) return json(res, 429, { error: 'recipient_queue_full' });
        if (total >= maxTotalQueue) return json(res, 429, { error: 'relay_queue_full' });
        queue.push(envelope);
        queues.set(envelope.recipient, queue);
        try {
          persistQueues(stateFile, queues);
        } catch (error) {
          queue.pop();
          if (!queue.length) queues.delete(envelope.recipient);
          throw error;
        }
        wakeRecipient(envelope.recipient);
        return json(res, 202, { accepted: true, duplicate: false, id: envelope.id });
      }

      const inbox = url.pathname.match(/^\/v1\/inbox\/([^/]+)$/);
      if (req.method === 'GET' && inbox) {
        const recipient = decodeURIComponent(inbox[1]);
        if (principal.peerId && recipient !== principal.peerId) return json(res, 403, { error: 'recipient_not_authorized' });
        const limit = Math.min(Math.max(Number(url.searchParams.get('limit') ?? 50), 1), 100);
        const after = url.searchParams.get('after');
        const waitMs = Number(url.searchParams.get('waitMs') ?? 0);
        if (!Number.isSafeInteger(waitMs) || waitMs < 0 || waitMs > MAX_WAIT_MS) return json(res, 400, { error: 'invalid_wait_ms' });
        let queue = queues.get(recipient) ?? [];
        let slice = inboxSlice(queue, after, limit);
        if (!slice.envelopes.length && waitMs > 0) {
          const connected = await waitForRecipient(recipient, waitMs, res);
          if (!connected || res.destroyed) return;
          purge();
          queue = queues.get(recipient) ?? [];
          slice = inboxSlice(queue, after, limit);
        }
        const next = queue.length > slice.start + limit ? queue[slice.start + limit - 1]?.id ?? null : null;
        return json(res, 200, { envelopes: slice.envelopes, next });
      }

      const ack = url.pathname.match(/^\/v1\/inbox\/([^/]+)\/ack$/);
      if (req.method === 'POST' && ack) {
        const recipient = decodeURIComponent(ack[1]);
        if (principal.peerId && recipient !== principal.peerId) return json(res, 403, { error: 'recipient_not_authorized' });
        const input = await readJson(req, 16 * 1024);
        if (!Array.isArray(input?.ids) || input.ids.some((id) => typeof id !== 'string' || id.length > 128)) return json(res, 400, { error: 'invalid_ids' });
        const queue = queues.get(recipient) ?? [];
        const remove = new Set(input.ids);
        const remaining = queue.filter((item) => !remove.has(item.id));
        if (remaining.length) queues.set(recipient, remaining); else queues.delete(recipient);
        try {
          persistQueues(stateFile, queues);
        } catch (error) {
          queues.set(recipient, queue);
          throw error;
        }
        return json(res, 200, { acknowledged: queue.length - remaining.length });
      }
      return json(res, 404, { error: 'not_found' });
    } catch (error) {
      const status = error.message === 'body_too_large' ? 413 : error.message === 'persistence_failed' ? 500 : 400;
      if (!res.headersSent && !res.destroyed) return json(res, status, { error: error.message || 'bad_request' });
    }
  });
  server.relayState = { queues, waiters };
  return server;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number(process.env.PORT ?? 15340);
  const bindHost = process.env.OC_RELAY_BIND_HOST ?? '127.0.0.1';
  const server = createRelayServer();
  server.listen(port, bindHost, () => console.log(`OC_CHAT relay listening on ${bindHost}:${port}`));
}
