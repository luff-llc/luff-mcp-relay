// What the device does with each request the relay hands it. The relay is not
// trusted: only sealed requests are accepted, each is checked for format, age and
// replay, and anything other than a pairing request must carry an agent key that
// this device issued. Tool rights stay with the upstream MCP server.
import { createHash, createHmac, randomBytes, randomInt, timingSafeEqual } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { fromB64url, openRequest } from 'marginalia-connect/sealed';
import { cleanLabel, writePrivate } from './state.mjs';
import { UpstreamError } from './upstream.mjs';

const B64URL = /^[A-Za-z0-9_-]+$/;
const MAX_SEALED_CHARS = 4_000_000;
const MAX_REPLY_BYTES = 2_000_000;
const PAIRING_TTL_MS = 10 * 60_000;
const MAX_PENDING_PAIRINGS = 5;
const HOME_STATUS = {
  name: 'ligature_home_status',
  description: 'Read the current participant, Colophon member and listed tool effects.',
  inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  annotations: { readOnlyHint: true, openWorldHint: false },
};
const CHAT_PROOF_CONTEXT = 'marginalia-oauth-pairing-v1\n';

const fail = (status, code, message) => ({ status, body: JSON.stringify({ error: { code, message } }) });
const rpcError = (id, code, message) => ({ status: 200, body: JSON.stringify({ jsonrpc: '2.0', id: id ?? null, error: { code, message } }) });
const header = (headers, name) => {
  for (const [key, value] of Object.entries(headers)) if (key.toLowerCase() === name) return value;
  return undefined;
};
const sameText = (left, right) => {
  const a = createHash('sha256').update(String(left)).digest(), b = createHash('sha256').update(String(right)).digest();
  return timingSafeEqual(a, b);
};
export const codeDigits = value => String(value ?? '').replace(/\D/g, '');

/// Remembers the nonces of accepted requests for as long as their timestamps stay
/// valid, on disk too, so a captured request cannot be replayed after a restart.
export class ReplayGuard {
  constructor({ path = null, windowSeconds = 300, now = () => Date.now() / 1000 } = {}) {
    Object.assign(this, { path, windowSeconds, now });
    this.seen = new Map();
    this.lines = 0;
    if (path && existsSync(path)) {
      for (const line of readFileSync(path, 'utf8').split('\n')) {
        const [ts, key] = line.split(' ');
        if (key && Number.isFinite(Number(ts))) this.seen.set(key, Number(ts));
      }
      this.#compact();
    }
  }

  fresh(ts) { return Number.isFinite(ts) && Math.abs(this.now() - ts) <= this.windowSeconds; }

  /// True the first time a nonce is offered, false when it was seen before.
  admit(epk, iv, ts) {
    const key = createHash('sha256').update(epk).update(iv).digest('base64url').slice(0, 32);
    if (this.seen.has(key)) return false;
    this.seen.set(key, ts);
    if (this.path) {
      appendFileSync(this.path, `${ts} ${key}\n`, { mode: 0o600 });
      if (++this.lines > 5_000) this.#compact();
    } else if (this.seen.size > 5_000) this.#prune();
    return true;
  }

  #prune() {
    // A timestamp is accepted up to one window either side of now, so an entry can
    // only be dropped once its timestamp is more than a window in the past.
    const oldest = this.now() - this.windowSeconds - 5;
    for (const [key, ts] of this.seen) if (ts < oldest) this.seen.delete(key);
  }

  #compact() {
    this.#prune();
    if (!this.path) return;
    writePrivate(this.path, [...this.seen].map(([key, ts]) => `${ts} ${key}\n`).join(''));
    this.lines = this.seen.size;
  }
}

export class DeviceGateway {
  constructor({ state, upstream, home, replay, onPairing = () => {}, log = () => {}, now = () => Date.now(), maxReplyBytes = MAX_REPLY_BYTES }) {
    Object.assign(this, { state, upstream, home, onPairing, log, now, maxReplyBytes });
    this.replay = replay ?? new ReplayGuard({ path: join(state.directory, 'replay.log') });
    this.pairings = new Map();
    this.approvals = join(state.directory, 'approvals');
    this.pendingPath = join(state.directory, 'pending.json');
    mkdirSync(this.approvals, { recursive: true, mode: 0o700 });
    this.#publishPending();
  }

  /// One relay envelope in, `{status, contentType, body}` out. Never throws.
  async handle(envelope) {
    const done = reply => ({ status: reply.status, contentType: 'application/json', body: Buffer.from(reply.body ?? '') });
    if (envelope?.method !== 'POST' || envelope.path !== '/sealed') {
      return done(fail(404, 'sealed_only', 'This device answers sealed requests only.'));
    }
    let opened, outer;
    try {
      const text = Buffer.from(String(envelope.body ?? ''), 'base64').toString('utf8');
      if (text.length > MAX_SEALED_CHARS) throw new Error('too large');
      outer = JSON.parse(text);
      if (outer?.v !== 1) return done(fail(400, 'sealed_version', 'Unsupported sealed-channel version.'));
      for (const [field, length] of [['epk', 32], ['iv', 12]]) {
        if (typeof outer[field] !== 'string' || !B64URL.test(outer[field]) || fromB64url(outer[field]).length !== length) throw new Error(field);
      }
      if (typeof outer.ct !== 'string' || !B64URL.test(outer.ct) || fromB64url(outer.ct).length < 17) throw new Error('ct');
      opened = openRequest(this.state.privateKey, text);
    } catch {
      return done(fail(400, 'sealed_invalid', 'The sealed request could not be opened.'));
    }
    // From here on the caller holds the reply key, so answers are sealed too.
    let reply;
    try {
      reply = await this.#opened(opened.request, outer);
    } catch (error) {
      this.log(`Request failed: ${error.message}`);
      reply = fail(500, 'device_error', 'The device could not handle the request.');
    }
    return done({ status: 200, body: opened.sealReply({ status: reply.status, contentType: 'application/json', body: reply.body ?? '' }) });
  }

  async #opened(request, outer) {
    const { method, path, headers, body, ts } = request;
    if (typeof method !== 'string' || typeof path !== 'string' || typeof body !== 'string'
      || !headers || typeof headers !== 'object' || Array.isArray(headers)
      || Object.values(headers).some(value => typeof value !== 'string')) {
      return fail(400, 'invalid_request', 'The sealed request is malformed.');
    }
    if (!this.replay.fresh(ts)) return fail(401, 'stale_request', 'The request is too old or too new. Check the clock, then send it again.');
    if (!this.replay.admit(fromB64url(outer.epk), fromB64url(outer.iv), ts)) return fail(409, 'replayed_request', 'This request was already received.');

    if (method === 'POST' && path === '/api/v1/pairings') return this.#openPairing(headers, body);
    const poll = method === 'GET' && /^\/api\/v1\/pairings\/([A-Za-z0-9_-]{8,64})$/.exec(path);
    if (poll) return this.#pollPairing(poll[1], header(headers, 'x-pairing-secret'));
    const status = this.home && method === 'GET' && path === '/api/v1/home/status';
    if (status || (method === 'POST' && path === '/mcp')) {
      const authorization = header(headers, 'authorization');
      const authority = this.home ?? this.state;
      const agent = authority.authenticate(authorization);
      if (!agent) return fail(401, 'unauthorized', 'An active key issued for this device is required.');
      const beforeSend = () => {
        if (!authority.authenticate(authorization)) throw new UpstreamError('Access was revoked before the call was dispatched.');
        if (this.home) this.home.upstream(agent);
      };
      if (status) {
        try {
          const body = JSON.stringify(await this.home.status(agent, beforeSend));
          if (Buffer.byteLength(body) > this.maxReplyBytes) return fail(413, 'reply_too_large', 'The member tool list is too large.');
          return { status: 200, body };
        } catch {
          if (!authority.authenticate(authorization)) return fail(401, 'unauthorized', 'The participant key was revoked.');
          return fail(503, 'member_unavailable', 'The bound member could not report its current tools.');
        }
      }
      return this.#mcp(body, agent, beforeSend);
    }
    return fail(404, 'not_found', 'Unknown route.');
  }

  // MARK: MCP

  async #mcp(body, agent, beforeSend) {
    let message;
    try { message = JSON.parse(body); } catch { return { ...rpcError(null, -32700, 'Parse error'), status: 400 }; }
    if (!message || typeof message !== 'object' || Array.isArray(message) || message.jsonrpc !== '2.0') {
      return { ...rpcError(null, -32600, 'Send one JSON-RPC 2.0 message per request.'), status: 400 };
    }
    // Notifications and client responses have no reply. The adapter owns the upstream
    // session, so they are accepted and not forwarded.
    if (typeof message.method !== 'string' || message.id === undefined || message.id === null) return { status: 202, body: '' };
    try {
      const upstream = this.home ? this.home.upstream(agent) : this.upstream;
      if (message.method === 'initialize') {
        const info = await upstream.start();
        beforeSend();
        const result = this.home
          ? { ...info, _meta: { ...info._meta, 'ligature/participant': agent.participant } }
          : info;
        return { status: 200, body: JSON.stringify({ jsonrpc: '2.0', id: message.id, result }) };
      }
      let answer;
      if (this.home && message.method === 'tools/call' && message.params?.name === HOME_STATUS.name) {
        const report = await this.home.status(agent, beforeSend);
        answer = { jsonrpc: '2.0', result: {
          content: [{ type: 'text', text: JSON.stringify(report) }], structuredContent: report,
        } };
      } else {
        answer = await upstream.request(message.method, message.params, beforeSend);
        if (this.home && message.method === 'tools/list' && Array.isArray(answer.result?.tools) && !message.params?.cursor) {
          if (answer.result.tools.some(tool => tool.name === HOME_STATUS.name)) throw new UpstreamError('The upstream uses the reserved Home status tool name.');
          answer = { ...answer, result: { ...answer.result, tools: [...answer.result.tools, HOME_STATUS] } };
        }
      }
      const reply = JSON.stringify({ ...answer, id: message.id });
      // Sealing and framing roughly double a reply, and the relay holds each one in memory.
      if (Buffer.byteLength(reply) > this.maxReplyBytes) return rpcError(message.id, -32000, 'The result is too large to send through the relay. Ask for less at a time.');
      return { status: 200, body: reply };
    } catch (error) {
      if (!(error instanceof UpstreamError)) throw error;
      return rpcError(message.id, -32000, error.message);
    }
  }

  // MARK: Pairing

  #expire() {
    let changed = false;
    for (const [id, pairing] of this.pairings) {
      if (this.now() - pairing.created > PAIRING_TTL_MS) { this.pairings.delete(id); changed = true; }
    }
    if (changed) this.#publishPending();
  }

  #publishPending() {
    const pending = [...this.pairings.values()].filter(pairing => pairing.state === 'pending')
      .map(({ id, code, name, client, via, hosted, created }) => ({ id, code, name, client, via, hosted, created: new Date(created).toISOString() }));
    writePrivate(this.pendingPath, JSON.stringify({ version: 1, mode: this.home ? 'home' : 'shared', pending }, null, 2) + '\n');
  }

  #openPairing(headers, body) {
    this.#expire();
    let asked;
    try { asked = JSON.parse(body); } catch { asked = null; }
    if (!asked || typeof asked !== 'object' || Array.isArray(asked) || typeof asked.name !== 'string') {
      return fail(400, 'invalid_request', 'A pairing request needs a name.');
    }
    // The relay signs pairings it opens for an OAuth chat app with the hash of the
    // library secret. Only the authenticated tunnel can produce that proof, and the
    // relay reads everything such an app sends and receives, so say which it is.
    const proof = header(headers, 'x-marginalia-chat-proof');
    let via = 'sealed bridge';
    if (proof !== undefined) {
      const expected = createHmac('sha256', createHash('sha256').update(this.state.secret).digest())
        .update(CHAT_PROOF_CONTEXT + body).digest('base64url');
      if (!sameText(proof, expected)) return fail(403, 'bad_proof', 'The pairing proof is not valid.');
      via = 'chat app through the relay';
    }
    const waiting = [...this.pairings.values()].filter(pairing => pairing.state === 'pending');
    if (waiting.length >= MAX_PENDING_PAIRINGS) return fail(429, 'too_many_pairings', 'Too many requests are waiting for approval on the device.');
    let code;
    do { code = String(randomInt(1_000_000)).padStart(6, '0'); } while (waiting.some(pairing => pairing.code === code));
    const pairing = {
      id: randomBytes(12).toString('base64url'), secret: randomBytes(24).toString('base64url'), code,
      name: cleanLabel(asked.name), client: cleanLabel(asked.client, 'unknown client').slice(0, 120), via,
      hosted: proof !== undefined, state: 'pending', created: this.now(),
    };
    this.pairings.set(pairing.id, pairing);
    this.#publishPending();
    this.onPairing({ ...pairing, secret: undefined, display: `${code.slice(0, 3)}-${code.slice(3)}` });
    return { status: 200, body: JSON.stringify({ id: pairing.id, code: `${code.slice(0, 3)}-${code.slice(3)}`, secret: pairing.secret,
      ...(this.home && pairing.hosted ? { approval: 'home-operator' } : {}) }) };
  }

  /// Record the local decision for a pending request code. Returns the request, or null.
  decide(code, allow, grant, hostedOnly = false) {
    this.#expire();
    const digits = codeDigits(code);
    const pairing = [...this.pairings.values()].find(item => item.state === 'pending' && item.code === digits);
    if (!pairing) return null;
    if (hostedOnly && (!this.home || !pairing.hosted)) throw new Error('This pairing lacks verified hosted OAuth provenance.');
    if (allow && this.home && !this.home.accepts(grant)) throw new Error('Approve the request for a current Home participant.');
    if (allow && !this.home && grant) throw new Error('This adapter serves a shared upstream. Use run-home for participant bindings.');
    pairing.grant = grant;
    pairing.state = allow ? 'approved' : 'denied';
    this.#publishPending();
    return pairing;
  }

  /// Decisions written by `ligature-device approve|deny` from another terminal.
  #readDecisions() {
    let names = [];
    try { names = readdirSync(this.approvals); } catch { return; }
    for (const name of names) {
      if (!/^\d{6}$/.test(name)) continue;
      const path = join(this.approvals, name);
      let decision = '';
      try { decision = readFileSync(path, 'utf8').trim(); } catch { /* raced */ }
      rmSync(path, { force: true });
      // Older plain-text decisions belong only to the generic adapter. New
      // decisions name the exact pending pairing so reused codes cannot inherit them.
      try {
        if (decision === 'allow' || decision === 'deny') {
          if (!this.home) this.decide(name, decision === 'allow');
        } else {
          const record = JSON.parse(decision);
          const pairing = this.pairings.get(record.pairing);
          if (pairing?.code === name && typeof record.allow === 'boolean') this.decide(name, record.allow, record.grant, record.hostedOnly === true);
        }
      } catch { this.log('Discarded a stale or incompatible pairing decision.'); }
    }
  }

  #pollPairing(id, secret) {
    this.#expire();
    this.#readDecisions();
    const pairing = this.pairings.get(id);
    if (!pairing || typeof secret !== 'string' || !sameText(secret, pairing.secret)) return fail(404, 'pairing_unknown', 'Unknown or expired pairing request.');
    if (pairing.state === 'pending') return { status: 200, body: JSON.stringify({ state: 'pending' }) };
    this.pairings.delete(id);
    if (pairing.state !== 'approved') return { status: 200, body: JSON.stringify({ state: 'denied' }) };
    // The key is created at the moment it is handed over, and handed over once.
    const via = `paired by ${pairing.via} (${pairing.client})`;
    if (this.home && !this.home.accepts(pairing.grant)) return { status: 200, body: JSON.stringify({ state: 'denied' }) };
    const { agent, token } = this.home
      ? this.home.issue(pairing.grant, pairing.name, via, pairing.hosted ? 'hosted-oauth' : 'sealed-client')
      : this.state.issueKey(pairing.name, via);
    this.log(`Issued a key to “${agent.name}” (${agent.id}).`);
    return { status: 200, body: JSON.stringify({ state: 'approved', token, scopes: ['mcp'], passthrough: true }) };
  }
}

/// Used by `ligature-device approve|deny`: leave a decision for the running adapter.
export function leaveDecision(directory, code, allow, grant, hostedOnly = false) {
  const digits = codeDigits(code);
  let snapshot;
  try { snapshot = JSON.parse(readFileSync(join(directory, 'pending.json'), 'utf8')); } catch { return null; }
  const request = snapshot.pending?.find(item => item.code === digits);
  if (!request) return null;
  if (hostedOnly && (snapshot.mode !== 'home' || request.hosted !== true)) throw new Error('The request does not come from the relay OAuth flow.');
  if (allow && snapshot.mode === 'home' && !grant) throw new Error('A Home approval requires --members FILE and --participant ID.');
  if (allow && snapshot.mode !== 'home' && grant) throw new Error('The running adapter serves a shared upstream.');
  mkdirSync(join(directory, 'approvals'), { recursive: true, mode: 0o700 });
  // A running older generic adapter understands only the original text form.
  if (!request.id && grant) throw new Error('This running adapter does not support Home bindings.');
  const decision = request.id ? JSON.stringify({ pairing: request.id, allow, grant, hostedOnly }) : (allow ? 'allow' : 'deny');
  writePrivate(join(directory, 'approvals', digits), decision + '\n');
  return request;
}
