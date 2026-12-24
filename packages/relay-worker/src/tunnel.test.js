import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

// Settings like a deployment that serves Taupe and an older reader app: one origin, two wake topics, Taupe on scoped keys.
globalThis.RELAY_TEST_DEFAULTS = { RELAY_ORIGIN: 'https://relay.example', APNS_TOPICS: 'org.marginalia.reader,org.luff.taupe', APNS_SCOPED_TOPICS: 'org.luff.taupe' };

// Taupe Tunnel: the App Store entitlement and the paywall. Same harness as index.test.js.
globalThis.WebSocketRequestResponsePair = class { constructor(request, response) { this.request = request; this.response = response; } };
const source = await readFile(new URL('./index.ts', import.meta.url), 'utf8');
const moduleSource = ts.transpile(source.replace(
  "import { DurableObject } from 'cloudflare:workers';",
  'class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = new Proxy(env ?? {}, { get: (target, name) => name in target ? target[name] : globalThis.RELAY_TEST_DEFAULTS[name] }); } }',
), { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 });
const loaded = await import(`data:text/javascript;base64,${Buffer.from(moduleSource).toString('base64')}`);
const relay = { ...loaded, default: { fetch: (request, env) => loaded.default.fetch(request, { ...globalThis.RELAY_TEST_DEFAULTS, ...env }) } };
const { Tunnel } = relay;

// Paid access through the shared checker. A fake checker answers by library and kind and
// accepts proofs whose text names the library; the relay verifies nothing itself.
const now = Date.now();
const id = 'b'.repeat(32);
const sent = () => ({ messages: [], send(message) { this.messages.push(JSON.parse(message)); } });
const CHECK = { RELAY_CHECK_URL: 'https://checker.example/api/paid/v1/check', RELAY_CHECK_TOKEN: 'synthetic-check-token' };

function durableState(initial = {}) {
  const store = new Map(Object.entries(initial));
  const ctx = {
    getWebSockets: () => [], setWebSocketAutoResponse: () => {}, blockConcurrencyWhile: body => body(),
    storage: {
      get: async key => store.get(key),
      put: async (key, value) => { store.set(key, value); },
      delete: async keys => { for (const key of [keys].flat()) store.delete(key); },
      list: async ({ prefix = '' } = {}) => new Map([...store].filter(([key]) => key.startsWith(prefix))),
      transaction: async body => body(ctx.storage),
    },
  };
  return { ctx, store };
}
function tunnelWith(env, initial = {}) {
  const { ctx, store } = durableState(initial);
  return { tunnel: new Tunnel(ctx, env), store };
}

/// A fake checker: `covered` maps "library/kind" to an answer; a proof is accepted when its
/// transaction text is `proof-for-<library>`.
function fakeChecker(covered = {}, { down = false } = {}) {
  const calls = [];
  globalThis.fetch = async (url, init) => {
    const body = JSON.parse(init.body);
    calls.push({ url: String(url), headers: init.headers, body });
    if (down) return new Response('nope', { status: 503 });
    const accepted = (body.proofs ?? []).filter(proof => proof.signedTransaction === `proof-for-${body.library}`).length;
    const answer = covered[`${body.library}/${body.kind}`] ?? { covered: false, by: null, until: null };
    return Response.json({ ...answer, accepted });
  };
  return calls;
}

test('the library token matches the apps’ vector', async () => {
  assert.equal(await relay.libraryAccountToken('abc'), '74399513-46f0-12b6-8c2c-4e0119b364ee');
});

test('tool namespaces map to the kind of data a purchase covers', () => {
  assert.equal(relay.kindOfTool('library__status'), null);
  assert.equal(relay.kindOfTool('listening_podcasts__read'), 'podcasts');
  assert.equal(relay.kindOfTool('reading.books__setPlan'), 'books');
  assert.equal(relay.kindOfTool('reading.projects__list'), 'books');
  assert.equal(relay.kindOfTool('reading.saved__list'), 'saved');
  assert.equal(relay.kindOfTool('notes__notes'), 'notes');
  assert.equal(relay.kindOfTool('weather__now'), 'other');
});

test('with the paywall off every kind is open and the checker is never asked', async () => {
  const calls = fakeChecker();
  assert.equal(await tunnelWith(CHECK, { app: 'sepia', library: 'lib-1' }).tunnel.coveredKinds(), null);
  assert.equal(calls.length, 0);
});

test('a library ID alone opens nothing: the checker is asked only after this tunnel’s own proof was accepted', async () => {
  const calls = fakeChecker({ 'lib-1/books': { covered: true, by: 'app', until: now + 86_400_000 } });
  const { tunnel, store } = tunnelWith({ TUNNEL_PAYWALL: 'on', ...CHECK }, { app: 'sepia', library: 'lib-1' });
  assert.deepEqual(await tunnel.coveredKinds(), []);
  assert.equal(await tunnel.paywalled(), true);
  assert.equal(calls.length, 0, 'an unproven claim is never sent to the checker');

  const socket = sent();
  await tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', jws: 'proof-for-lib-2' }));
  assert.equal(socket.messages.at(-1).accepted, 0);
  assert.deepEqual(await tunnel.coveredKinds(), [], 'a proof for another library proves nothing');

  await tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', jws: 'proof-for-lib-1~renewal-1' }));
  assert.deepEqual(socket.messages.at(-1), { type: 'entitlement', active: true, by: 'app', until: now + 86_400_000, accepted: 1 });
  const sentProofs = calls.at(-1);
  assert.equal(sentProofs.headers.authorization, 'Bearer synthetic-check-token');
  assert.deepEqual(sentProofs.body, { library: 'lib-1', kind: 'books', proofs: [{ store: 'appstore', signedTransaction: 'proof-for-lib-1', signedRenewal: 'renewal-1' }] });
  assert.equal(store.get('provenLibrary'), 'lib-1');
  assert.deepEqual(await tunnel.coveredKinds(), ['books']);
  assert.equal(await tunnel.paywalled(), false);
  assert.equal([...store.keys()].some(key => /proof|jws/i.test(JSON.stringify(store.get(key)))), false, 'the relay keeps no proofs');
});

test('a rented home covers every kind; answers are cached, a refusal for five minutes', async () => {
  const calls = fakeChecker({ 'lib-1/*': { covered: true, by: 'home', until: now + 10 * 86_400_000 } });
  const { tunnel, store } = tunnelWith({ TUNNEL_PAYWALL: 'on', ...CHECK }, { app: 'tawny', library: 'lib-1', provenLibrary: 'lib-1' });
  assert.deepEqual(await tunnel.coveredKinds(), ['podcasts', 'books', 'saved', 'notes']);
  const asked = calls.length;
  await tunnel.coveredKinds();
  assert.equal(calls.length, asked, 'cached');
  assert.ok(store.get('check:*').until <= Date.now() + 3600_000, 'a covered answer is kept at most an hour');

  const refused = tunnelWith({ TUNNEL_PAYWALL: 'on', ...CHECK }, { app: 'tawny', library: 'lib-9', provenLibrary: 'lib-9' });
  assert.deepEqual(await refused.tunnel.coveredKinds(), []);
  assert.ok(refused.store.get('check:saved').until <= Date.now() + 5 * 60_000);
});

test('a moved library claim is unproven again', async () => {
  fakeChecker({ 'lib-2/books': { covered: true, by: 'app', until: now + 86_400_000 } });
  const { tunnel } = tunnelWith({ TUNNEL_PAYWALL: 'on', ...CHECK }, { app: 'sepia', library: 'lib-2', provenLibrary: 'lib-1' });
  assert.deepEqual(await tunnel.coveredKinds(), []);
});

test('an unreachable or unconfigured checker fails closed', async () => {
  fakeChecker({}, { down: true });
  const down = tunnelWith({ TUNNEL_PAYWALL: 'on', ...CHECK }, { app: 'taupe', library: 'lib-1', provenLibrary: 'lib-1' });
  assert.deepEqual(await down.tunnel.coveredKinds(), []);
  const socket = sent();
  await down.tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', jws: 'proof-for-lib-1' }));
  assert.equal(socket.messages.at(-1).reason, 'Purchases can’t be checked right now.');
  const unconfigured = tunnelWith({ TUNNEL_PAYWALL: 'on' }, { app: 'taupe', library: 'lib-1', provenLibrary: 'lib-1' });
  assert.deepEqual(await unconfigured.tunnel.coveredKinds(), []);
});

test('several proofs in one frame are sent together; a malformed one refuses the frame', async () => {
  const calls = fakeChecker();
  const { tunnel } = tunnelWith({ TUNNEL_PAYWALL: 'on', ...CHECK }, { app: 'taupe', library: 'lib-1' });
  const socket = sent();
  await tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', jws: 'proof-for-lib-1~r1 other-proof' }));
  assert.deepEqual(calls.at(-1).body.proofs.map(proof => proof.signedTransaction), ['proof-for-lib-1', 'other-proof']);
  assert.equal(calls.at(-1).body.kind, 'podcasts');
  const before = calls.length;
  await tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', jws: 'a~b~c' }));
  assert.equal(socket.messages.at(-1).reason, 'Invalid proof.');
  assert.equal(calls.length, before);
});

test('a device that has not named its library is told so', async () => {
  fakeChecker();
  const { tunnel } = tunnelWith({ TUNNEL_PAYWALL: 'on', ...CHECK }, { app: 'taupe' });
  const socket = sent();
  await tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', jws: 'proof-for-lib-1' }));
  assert.equal(socket.messages.at(-1).reason, 'This device has not named its library.');
});

test('App Store notifications go on to the checker unchanged', async () => {
  const calls = [];
  globalThis.fetch = async (url, init) => { calls.push({ url: String(url), init }); return new Response(null, { status: 200 }); };
  const body = JSON.stringify({ signedPayload: 'a.b.c' });
  const env = { RELAY_NOTIFICATIONS_URL: 'https://checker.example/api/taupe/v1/store/appstore' };
  const response = await relay.default.fetch(new Request('https://relay.example/v1/appstore/notifications', { method: 'POST', headers: { 'content-type': 'application/json' }, body }), env);
  assert.equal(response.status, 200);
  assert.equal(calls[0].url, env.RELAY_NOTIFICATIONS_URL);
  assert.equal(calls[0].init.body, body);
  assert.equal(calls[0].init.headers.authorization, undefined);
  globalThis.fetch = async () => new Response(null, { status: 500 });
  const failed = await relay.default.fetch(new Request('https://relay.example/v1/appstore/notifications', { method: 'POST', body }), env);
  assert.equal(failed.status, 502, 'Apple retries when the checker did not take it');
});

test('a ready Taupe device marks its library as Taupe’s', async () => {
  const { tunnel, store } = tunnelWith({});
  await tunnel.webSocketMessage(sent(), JSON.stringify({ type: 'ready', app: 'taupe' }));
  assert.equal(store.get('app'), 'taupe');
});

test('chat apps are asked for Taupe Tunnel before anything reaches the device', async () => {
  fakeChecker();
  const { tunnel } = tunnelWith({ TUNNEL_PAYWALL: 'on', ...CHECK }, { app: 'taupe', 'client:mcc_1': { name: 'Claude', redirectUris: ['https://claude.ai/cb'], created: now } });
  const authorize = new URL(`https://relay.example/t/${id}/oauth/authorize`);
  for (const [key, value] of Object.entries({ client_id: 'mcc_1', redirect_uri: 'https://claude.ai/cb', response_type: 'code',
    code_challenge_method: 'S256', code_challenge: 'a'.repeat(43) })) authorize.searchParams.set(key, value);
  const response = await tunnel.fetch(new Request(authorize));
  assert.equal(response.status, 402);
  assert.match(await response.text(), /needs Taupe Tunnel/);
});

test('without Taupe Tunnel, plain agent routes are refused and the sealed web view has a daily allowance', async () => {
  fakeChecker();
  const { tunnel, store } = tunnelWith({ TUNNEL_PAYWALL: 'on', ...CHECK }, { app: 'taupe' });
  const plain = await tunnel.fetch(new Request(`https://relay.example/t/${id}/api/v1/items`));
  assert.equal(plain.status, 402);
  const day = `free:${new Date().toISOString().slice(0, 10)}`;
  store.set(day, 500);
  const sealed = await tunnel.fetch(new Request(`https://relay.example/t/${id}/sealed`, { method: 'POST', body: '{}' }));
  assert.equal(sealed.status, 402);
  store.set(day, 3);
  const allowed = await tunnel.fetch(new Request(`https://relay.example/t/${id}/sealed`, { method: 'POST', body: '{}' }));
  assert.equal(allowed.status, 503, 'within the allowance it goes on to the (absent) device');
});

test('a rented home with no purchase proves its library with a member-signed call, which the checker verifies', async () => {
  const calls = [];
  const callHeaders = { 'colophon-signature': 'sig-by-member', 'colophon-key': 'member-key' };
  globalThis.fetch = async (url, init) => {
    const body = JSON.parse(init.body);
    calls.push(body);
    const accepted = body.membership?.headers['colophon-signature'] === 'sig-by-member' && JSON.parse(body.membership.body).tunnel === body.membership.tunnel ? 1 : 0;
    const covered = body.kind === '*';
    return Response.json({ covered, by: covered ? 'home' : null, until: covered ? now + 86_400_000 : null, accepted });
  };
  const { tunnel, store } = tunnelWith({ TUNNEL_PAYWALL: 'on', ...CHECK }, { app: 'sepia', library: 'lib-1', tunnel: id });
  assert.deepEqual(await tunnel.coveredKinds(), []);
  const socket = sent();
  const body = JSON.stringify({ library: 'lib-1', tunnel: id });
  await tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', membership: { headers: callHeaders, body } }));
  assert.deepEqual(calls.at(-1), { library: 'lib-1', kind: 'books', membership: { tunnel: id, headers: callHeaders, body } });
  assert.equal(socket.messages.at(-1).accepted, 1);
  assert.equal(store.get('provenLibrary'), 'lib-1');
  assert.deepEqual(await tunnel.coveredKinds(), ['podcasts', 'books', 'saved', 'notes']);

  // A call naming another tunnel or library never reaches the checker.
  const other = tunnelWith({ TUNNEL_PAYWALL: 'on', ...CHECK }, { app: 'sepia', library: 'lib-1', tunnel: 'c'.repeat(32) });
  const before = calls.length;
  const refused = sent();
  await other.tunnel.webSocketMessage(refused, JSON.stringify({ type: 'entitlement', membership: { headers: callHeaders, body } }));
  await other.tunnel.webSocketMessage(refused, JSON.stringify({ type: 'entitlement', membership: { headers: callHeaders, body: JSON.stringify({ library: 'lib-2', tunnel: 'c'.repeat(32) }) } }));
  assert.equal(calls.length, before);
  assert.equal(refused.messages.at(-1).reason, 'This membership proof is not for this tunnel and library.');
  assert.equal(other.store.get('provenLibrary'), undefined);
});

test('an Android Play purchase goes to the checker as a play proof, and only its token and product', async () => {
  const calls = [];
  globalThis.fetch = async (url, init) => {
    const body = JSON.parse(init.body);
    calls.push(body);
    const ok = body.proofs?.[0]?.store === 'play';
    return Response.json({ covered: ok && body.kind === 'podcasts', by: ok ? 'app' : null, until: ok ? now + 86_400_000 : null, accepted: ok ? 1 : 0 });
  };
  const { tunnel, store } = tunnelWith({ TUNNEL_PAYWALL: 'on', ...CHECK }, { app: 'taupe', library: 'lib-1', tunnel: id });
  const socket = sent();
  await tunnel.webSocketMessage(socket, JSON.stringify({
    type: 'entitlement', store: 'googlePlay', packageName: 'org.luff.taupe', productId: 'org.luff.taupe.tunnel.yearly',
    purchaseToken: 'play-token.abc_123', orderId: 'GPA.1', signedData: '{}', signature: 'device-signature',
  }));
  const sentProofs = calls.find((c) => c.proofs)?.proofs;
  assert.deepEqual(sentProofs, [{ store: 'play', productId: 'org.luff.taupe.tunnel.yearly', purchaseToken: 'play-token.abc_123' }]);
  assert.equal(socket.messages.at(-1).accepted, 1);
  assert.equal(store.get('provenLibrary'), 'lib-1');

  const before = calls.length;
  const bad = sent();
  await tunnel.webSocketMessage(bad, JSON.stringify({ type: 'entitlement', store: 'googlePlay', productId: 'X Y', purchaseToken: 'tok' }));
  await tunnel.webSocketMessage(bad, JSON.stringify({ type: 'entitlement', store: 'googlePlay', productId: 'org.luff.taupe.tunnel.yearly' }));
  assert.equal(calls.length, before);
  assert.equal(bad.messages.at(-1).reason, 'Invalid proof.');
});
