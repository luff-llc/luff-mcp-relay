import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { sealRequest } from 'marginalia-connect/sealed';
import { DeviceGateway, DeviceState, ReplayGuard, StdioUpstream, leaveDecision } from '../index.mjs';
import { TOOLS } from '../fixtures/fake-upstream.mjs';

const fixture = join(dirname(fileURLToPath(import.meta.url)), '../fixtures/fake-upstream.mjs');
const scratch = mkdtempSync(join(tmpdir(), 'ligature-device-test-'));
const closers = [];
after(() => { for (const close of closers) close(); rmSync(scratch, { recursive: true, force: true }); });

let count = 0;
function device(options = {}) {
  const state = DeviceState.open(join(scratch, `state-${++count}`), { relay: 'https://relay.example' });
  const upstream = new StdioUpstream({ command: process.execPath, args: [fixture], stderr: 'ignore', timeoutMs: options.timeoutMs ?? 5_000 });
  closers.push(() => upstream.close());
  const pairings = [];
  const gateway = new DeviceGateway({ state, upstream, onPairing: pairing => pairings.push(pairing), ...options.gateway });
  return { state, upstream, gateway, pairings };
}

/// Seal a request as a caller would, hand it to the device as the relay would, open the reply.
async function send(gateway, state, { method = 'POST', path = '/mcp', token, headers = {}, body, ts, mutate } = {}) {
  const inner = { ...headers };
  if (token) inner.authorization = `Bearer ${token}`;
  const sealed = sealRequest(state.publicKey, { method, path, headers: inner, body: body === undefined ? '' : JSON.stringify(body), ...(ts === undefined ? {} : { ts }) });
  const wire = mutate ? mutate(sealed.body) : sealed.body;
  const reply = await gateway.handle({ id: 1, method: 'POST', path: '/sealed', headers: {}, body: Buffer.from(wire).toString('base64') });
  const text = reply.body.toString('utf8');
  if (reply.status !== 200) return { outer: reply.status, json: JSON.parse(text), wire };
  const opened = sealed.openReply(text);
  return { outer: 200, status: opened.status, json: opened.body ? JSON.parse(opened.body) : null, wire };
}
const rpc = (id, method, params) => ({ jsonrpc: '2.0', id, method, ...(params === undefined ? {} : { params }) });

test('state is private, the tunnel id follows the contract and keys are stored as hashes', () => {
  const { state } = device();
  for (const file of ['device.json', 'pending.json']) assert.equal(statSync(join(state.directory, file)).mode & 0o777, 0o600, file);
  assert.equal(statSync(state.directory).mode & 0o777, 0o700);
  assert.equal(state.tunnel, createHash('sha256').update(state.secret).digest('hex').slice(0, 32));
  const { token } = state.issueKey('Reader');
  assert.equal(statSync(state.agentsPath).mode & 0o777, 0o600);
  assert.ok(!readFileSync(state.agentsPath, 'utf8').includes(token));
  const again = DeviceState.open(state.directory);
  assert.equal(again.address, state.address);
  assert.equal(again.authenticate(`Bearer ${token}`).name, 'Reader');
  assert.throws(() => DeviceState.open(state.directory, { relay: 'https://other.example' }), /belongs to/);
});

test('only well-formed sealed requests are opened', async () => {
  const { state, gateway } = device();
  const { token } = state.issueKey('Reader');
  const plain = await gateway.handle({ id: 1, method: 'POST', path: '/mcp', headers: { authorization: `Bearer ${token}` }, body: Buffer.from(JSON.stringify(rpc(1, 'tools/list'))).toString('base64') });
  assert.equal(plain.status, 404);
  const edit = change => text => { const outer = JSON.parse(text); change(outer); return JSON.stringify(outer); };
  const cases = [
    ['sealed_version', edit(outer => { outer.v = 2; })],
    ['sealed_invalid', edit(outer => { outer.epk = outer.epk.slice(0, 20); })],
    ['sealed_invalid', edit(outer => { outer.iv = outer.iv + 'AAAA'; })],
    ['sealed_invalid', edit(outer => { outer.ct = (outer.ct[0] === 'A' ? 'B' : 'A') + outer.ct.slice(1); })],
    ['sealed_invalid', edit(outer => { outer.ct = 'AAAA'; })],
    ['sealed_invalid', () => 'not json'],
  ];
  for (const [code, mutate] of cases) {
    const reply = await send(gateway, state, { token, body: rpc(1, 'tools/list'), mutate });
    assert.equal(reply.outer, 400, code);
    assert.equal(reply.json.error.code, code);
  }
});

test('stale and replayed requests are refused, also after a restart', async () => {
  const { state, gateway, upstream } = device();
  const { token } = state.issueKey('Reader');
  const now = Date.now() / 1000;
  for (const ts of [now - 400, now + 400, 'soon']) {
    const reply = await send(gateway, state, { token, body: rpc(1, 'ping'), ts });
    assert.equal(reply.status, 401);
    assert.equal(reply.json.error.code, 'stale_request');
  }
  const first = await send(gateway, state, { token, body: rpc(1, 'ping') });
  assert.deepEqual(first.json, { jsonrpc: '2.0', id: 1, result: {} });
  const envelope = { id: 2, method: 'POST', path: '/sealed', headers: {}, body: Buffer.from(first.wire).toString('base64') };
  // The replayed reply is sealed to the original caller; its size tells the refusal from a result.
  const replayed = await gateway.handle(envelope);
  assert.equal(replayed.status, 200);
  const restarted = new DeviceGateway({ state: DeviceState.open(state.directory), upstream });
  const afterRestart = await restarted.handle(envelope);
  assert.equal(afterRestart.body.length, replayed.body.length);
  const guard = new ReplayGuard({ path: join(state.directory, 'replay.log') });
  assert.equal(guard.seen.size, 1);
  assert.equal(statSync(join(state.directory, 'replay.log')).mode & 0o777, 0o600);
});

test('a replayed request reaches the upstream once', async () => {
  const { state, gateway } = device();
  const { token } = state.issueKey('Reader');
  const sealed = sealRequest(state.publicKey, { method: 'POST', path: '/mcp', headers: { authorization: `Bearer ${token}` }, body: JSON.stringify(rpc(1, 'ping')) });
  const envelope = { id: 1, method: 'POST', path: '/sealed', headers: {}, body: Buffer.from(sealed.body).toString('base64') };
  const first = sealed.openReply((await gateway.handle(envelope)).body.toString());
  const second = sealed.openReply((await gateway.handle(envelope)).body.toString());
  assert.equal(first.status, 200);
  assert.equal(second.status, 409);
  assert.equal(JSON.parse(second.body).error.code, 'replayed_request');
});

test('MCP needs a key this device issued; a revoked key stops working at once', async () => {
  const { state, gateway } = device();
  const { token, agent } = state.issueKey('Reader');
  const other = device();
  const foreign = other.state.issueKey('Elsewhere').token;
  for (const bad of [undefined, 'mrg_' + 'a'.repeat(43), foreign, token.slice(0, -1)]) {
    const reply = await send(gateway, state, { token: bad, body: rpc(1, 'tools/list') });
    assert.equal(reply.status, 401);
    assert.equal(reply.json.error.code, 'unauthorized');
  }
  assert.equal((await send(gateway, state, { token, body: rpc(1, 'tools/list') })).status, 200);
  assert.equal((await send(gateway, state, { token, method: 'GET', path: '/api/v1/items', body: undefined })).status, 404);
  // Revoked through a second handle on the same directory, as `ligature-device revoke` does.
  assert.equal(DeviceState.open(state.directory).revoke(agent.id), 1);
  assert.equal((await send(gateway, state, { token, body: rpc(2, 'tools/list') })).status, 401);
});

test('the upstream\'s tools, results and errors pass through unchanged', async () => {
  const { state, gateway } = device();
  const { token } = state.issueKey('Reader');
  const call = body => send(gateway, state, { token, body });
  const initialized = await call(rpc('init', 'initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'test', version: '0' } }));
  assert.equal(initialized.json.id, 'init');
  assert.deepEqual(initialized.json.result.serverInfo, { name: 'fake-upstream', version: '1.2.3' });
  assert.equal(initialized.json.result.instructions, 'Fixture instructions.');
  const notified = await call({ jsonrpc: '2.0', method: 'notifications/initialized' });
  assert.equal(notified.status, 202);
  assert.equal(notified.json, null);
  const listed = await call(rpc(2, 'tools/list'));
  assert.deepEqual(listed.json, { jsonrpc: '2.0', id: 2, result: { tools: TOOLS } });
  const args = { text: 'héllo', command_id: undefined };
  const echoed = await call(rpc('x-1', 'tools/call', { name: 'add_note', arguments: { text: 'héllo' }, _meta: { progressToken: 5 } }));
  assert.equal(echoed.json.id, 'x-1');
  assert.equal(echoed.json.result.isError, false);
  assert.deepEqual(echoed.json.result.structuredContent, { arguments: { text: args.text } });
  assert.deepEqual(echoed.json.result._meta, { 'example.test/request': { progressToken: 5 } });
  assert.equal(JSON.parse(echoed.json.result.content[0].text).initialized, 1);
  const failed = await call(rpc(3, 'tools/call', { name: 'fail', arguments: {} }));
  assert.deepEqual(failed.json.result, { isError: true, content: [{ type: 'text', text: 'refused: no' }] });
  const unknown = await call(rpc(4, 'resources/list'));
  assert.deepEqual(unknown.json, { jsonrpc: '2.0', id: 4, error: { code: -32601, message: 'Unknown method resources/list', data: { method: 'resources/list' } } });
  for (const bad of [[rpc(1, 'ping')], { id: 1, method: 'ping' }]) assert.equal((await call(bad)).status, 400);
});

test('a result too large for the relay becomes an error the caller can read', async () => {
  const { state, gateway } = device({ gateway: { maxReplyBytes: 10_000 } });
  const { token } = state.issueKey('Reader');
  const big = bytes => send(gateway, state, { token, body: rpc(1, 'tools/call', { name: 'big', arguments: { bytes } }) });
  assert.equal((await big(5_000)).json.result.content[0].text.length, 5_000);
  const refused = await big(20_000);
  assert.equal(refused.json.id, 1);
  assert.match(refused.json.error.message, /too large/);
});

test('one child serves every caller, one request at a time, and is restarted if it dies', async () => {
  const { state, gateway } = device();
  const { token } = state.issueKey('Reader');
  const call = body => send(gateway, state, { token, body });
  const replies = await Promise.all([
    call(rpc(1, 'tools/call', { name: 'slow', arguments: { ms: 80 } })),
    call(rpc(1, 'tools/call', { name: 'slow', arguments: { ms: 10 } })),
    call(rpc(1, 'tools/call', { name: 'echo', arguments: { text: 'a' } })),
    call(rpc(2, 'tools/call', { name: 'echo', arguments: { text: 'b' } })),
  ]);
  assert.deepEqual(replies.map(reply => reply.json.id), [1, 1, 1, 2]);
  const [a, b] = replies.slice(2).map(reply => JSON.parse(reply.json.result.content[0].text));
  assert.equal(a.arguments.text, 'a');
  assert.equal(b.arguments.text, 'b');
  assert.equal(a.pid, b.pid);
  assert.equal(b.peak, 1, 'requests must not overlap in the upstream');
  const crashed = await call(rpc(5, 'tools/call', { name: 'crash', arguments: {} }));
  assert.equal(crashed.json.error.code, -32000);
  const revived = JSON.parse((await call(rpc(6, 'tools/call', { name: 'echo', arguments: { text: 'c' } }))).json.result.content[0].text);
  assert.notEqual(revived.pid, a.pid);
});

test('a slow upstream times out without blocking the next caller', async () => {
  const { state, gateway } = device({ timeoutMs: 100 });
  const { token } = state.issueKey('Reader');
  const slow = await send(gateway, state, { token, body: rpc(1, 'tools/call', { name: 'slow', arguments: { ms: 400 } }) });
  assert.equal(slow.json.error.code, -32000);
  assert.match(slow.json.error.message, /did not answer in time/);
  const next = await send(gateway, state, { token, body: rpc(2, 'ping') });
  assert.deepEqual(next.json, { jsonrpc: '2.0', id: 2, result: {} });
});

test('pairing hands over a key once, and only after a local decision', async () => {
  const { state, gateway, pairings } = device();
  const opened = await send(gateway, state, { path: '/api/v1/pairings', body: { name: 'Claude\u0007 Code', client: 'marginalia-connect', scopes: ['library.read'] } });
  assert.equal(opened.status, 200);
  assert.match(opened.json.code, /^\d{3}-\d{3}$/);
  assert.equal(pairings[0].name, 'Claude Code');
  assert.equal(pairings[0].via, 'sealed bridge');
  assert.equal(pairings[0].secret, undefined);
  const poll = (id = opened.json.id, secret = opened.json.secret) => send(gateway, state, { method: 'GET', path: `/api/v1/pairings/${id}`, headers: { 'x-pairing-secret': secret } });
  assert.deepEqual((await poll()).json, { state: 'pending' });
  assert.equal((await poll(opened.json.id, 'wrong-secret')).status, 404);
  assert.equal(state.agents().length, 0);
  assert.equal(leaveDecision(state.directory, '000-000', true), null);
  assert.equal(leaveDecision(state.directory, opened.json.code, true).name, 'Claude Code');
  const approved = await poll();
  assert.equal(approved.json.state, 'approved');
  assert.equal(approved.json.passthrough, true);
  assert.equal((await poll()).status, 404, 'the key is handed over once');
  assert.equal((await send(gateway, state, { token: approved.json.token, body: rpc(1, 'ping') })).status, 200);
  assert.equal(state.agents()[0].name, 'Claude Code');

  const refused = await send(gateway, state, { path: '/api/v1/pairings', body: { name: 'Other' } });
  assert.equal(gateway.decide(refused.json.code, false).name, 'Other');
  assert.deepEqual((await poll(refused.json.id, refused.json.secret)).json, { state: 'denied' });
  assert.equal(state.agents().length, 1);
});

test('a chat-app pairing must carry the relay\'s proof; waiting requests are bounded and expire', async () => {
  let clock = Date.now();
  const { state, gateway, pairings } = device({ gateway: { now: () => clock } });
  const body = { name: 'Chat app', client: 'Chat app through the relay' };
  const proof = createHmac('sha256', createHash('sha256').update(state.secret).digest())
    .update(`marginalia-oauth-pairing-v1\n${JSON.stringify(body)}`).digest('base64url');
  const forged = await send(gateway, state, { path: '/api/v1/pairings', body, headers: { 'x-marginalia-chat-proof': 'A'.repeat(43) } });
  assert.equal(forged.status, 403);
  const proven = await send(gateway, state, { path: '/api/v1/pairings', body, headers: { 'x-marginalia-chat-proof': proof } });
  assert.equal(proven.status, 200);
  assert.equal(pairings[0].via, 'chat app through the relay');
  for (let index = 0; index < 4; index++) assert.equal((await send(gateway, state, { path: '/api/v1/pairings', body })).status, 200);
  assert.equal((await send(gateway, state, { path: '/api/v1/pairings', body })).status, 429);
  clock += 11 * 60_000;
  assert.equal(gateway.decide(proven.json.code, true), null);
  assert.equal((await send(gateway, state, { path: '/api/v1/pairings', body })).status, 200);
});
