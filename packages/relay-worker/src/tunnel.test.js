import assert from 'node:assert/strict';
import test from 'node:test';
import ts from 'typescript';
import { workerSource } from './worker-source.mjs';

// Settings like a deployment that serves Taupe and an older reader app: one origin, two wake topics, Taupe on scoped keys.
globalThis.RELAY_TEST_DEFAULTS = { RELAY_ORIGIN: 'https://relay.example', RELAY_FREE: 'development', APNS_TOPICS: 'org.marginalia.reader,org.luff.taupe', APNS_SCOPED_TOPICS: 'org.luff.taupe' };

// Taupe Tunnel: the App Store entitlement and the paywall. Same harness as index.test.js.
globalThis.WebSocketRequestResponsePair = class { constructor(request, response) { this.request = request; this.response = response; } };
const source = await workerSource();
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
  // The same sections, spelled for a chat app that refuses a dot.
  assert.equal(relay.kindOfTool('reading_books__setPlan'), 'books');
  assert.equal(relay.kindOfTool('reading_saved__agent_look'), 'saved');
  assert.equal(relay.kindOfTool('reading_savedly__list'), 'other');
  assert.equal(relay.kindOfTool('notes__notes'), 'notes');
  assert.equal(relay.kindOfTool('kitchen__list'), 'kitchen');
  assert.equal(relay.kindOfTool('weather__now'), 'other');
});

test('free only as the development setting: every kind is open and the checker is never asked', async () => {
  const calls = fakeChecker();
  const { tunnel } = tunnelWith({ RELAY_FREE: 'development', ...CHECK }, { app: 'sepia', library: 'lib-1' });
  assert.equal(await tunnel.coveredKinds(), null);
  assert.equal((await tunnel.accessStatus()).code, 'free');
  assert.equal(calls.length, 0);
  for (const setting of [undefined, 'yes', 'off', 'production']) {
    const charged = tunnelWith({ RELAY_FREE: setting, ...CHECK }, { app: 'sepia', library: 'lib-1' });
    assert.equal(await charged.tunnel.paywalled(), true, `RELAY_FREE=${setting} still charges`);
  }
});

test('the CLI’s tunnel names no app and is charged too: a membership proof asks about the whole library', async () => {
  const calls = fakeChecker({ 'lib-1/books': { covered: true, by: 'app', until: now + 86_400_000 } });
  const { tunnel } = tunnelWith({ RELAY_FREE: undefined, ...CHECK }, { library: 'lib-1', tunnel: id });
  assert.equal(await tunnel.paywalled(), true);
  const socket = sent();
  await tunnel.webSocketMessage(socket, JSON.stringify({ type: 'ready' }));
  assert.deepEqual(socket.messages.at(-1), { type: 'entitlement', active: false, code: 'notCovered', by: null, until: null, kinds: [], signIn: 1, checker: 'https://checker.example' });
  await tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', jws: 'proof-for-lib-1' }));
  assert.equal(calls.find(call => call.body.proofs).body.kind, '*');
  assert.equal(socket.messages.at(-1).code, 'covered', 'one covered kind serves the CLI');
  assert.deepEqual(socket.messages.at(-1).kinds, ['books']);
});

test('a Sepia library paid only for another kind is told so', async () => {
  fakeChecker({ 'lib-1/podcasts': { covered: true, by: 'app', until: now + 86_400_000 } });
  const { tunnel } = tunnelWith({ RELAY_FREE: undefined, ...CHECK }, { app: 'sepia', library: 'lib-1', provenLibrary: 'lib-1' });
  const status = await tunnel.accessStatus();
  assert.equal(status.code, 'otherKind');
  assert.deepEqual(status.kinds, ['podcasts']);
  assert.match(relay.accessNeeded(relay.appGateway('sepia'), status), /podcasts/);
});

test('a library ID alone opens nothing: the checker is asked only after this tunnel’s own proof was accepted', async () => {
  const calls = fakeChecker({ 'lib-1/books': { covered: true, by: 'app', until: now + 86_400_000 } });
  const { tunnel, store } = tunnelWith({ RELAY_FREE: undefined, ...CHECK }, { app: 'sepia', library: 'lib-1' });
  assert.deepEqual((await tunnel.coveredKinds()).kinds, []);
  assert.equal(await tunnel.paywalled(), true);
  assert.equal(calls.length, 0, 'an unproven claim is never sent to the checker');

  const socket = sent();
  await tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', jws: 'proof-for-lib-2' }));
  assert.equal(socket.messages.at(-1).code, 'notCovered');
  assert.deepEqual((await tunnel.coveredKinds()).kinds, [], 'a proof for another library proves nothing');

  await tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', jws: 'proof-for-lib-1~renewal-1' }));
  assert.deepEqual(socket.messages.at(-1), { type: 'entitlement', active: true, code: 'covered', by: 'app', until: now + 86_400_000, kinds: ['books'], signIn: 1 });
  const sentProofs = calls.filter(call => call.body.proofs).at(-1);
  assert.equal(sentProofs.headers.authorization, 'Bearer synthetic-check-token');
  assert.deepEqual(sentProofs.body, { library: 'lib-1', kind: 'books', proofs: [{ store: 'appstore', signedTransaction: 'proof-for-lib-1', signedRenewal: 'renewal-1' }] });
  assert.equal(store.get('provenLibrary'), 'lib-1');
  assert.deepEqual((await tunnel.coveredKinds()).kinds, ['books']);
  assert.equal(await tunnel.paywalled(), false);
  assert.equal([...store.keys()].some(key => /proof|jws/i.test(JSON.stringify(store.get(key)))), false, 'the relay keeps no proofs');
});

test('a rented home covers every kind; answers are cached, a refusal for five minutes', async () => {
  const calls = fakeChecker({ 'lib-1/*': { covered: true, by: 'home', until: now + 10 * 86_400_000 } });
  const { tunnel, store } = tunnelWith({ RELAY_FREE: undefined, ...CHECK }, { app: 'tawny', library: 'lib-1', provenLibrary: 'lib-1' });
  assert.deepEqual((await tunnel.coveredKinds()).kinds, ['podcasts', 'books', 'saved', 'notes', 'kitchen', 'other']);
  const asked = calls.length;
  await tunnel.coveredKinds();
  assert.equal(calls.length, asked, 'cached');
  const apart = fakeChecker({});
  await tunnelWith({ RELAY_FREE: undefined, ...CHECK }, { app: 'tawny', library: 'lib-1', provenLibrary: 'lib-1' }).tunnel.coveredKinds();
  assert.deepEqual(apart.map(call => call.body.kind), ['*', 'podcasts', 'books', 'saved', 'notes'], 'a kind the checker does not know yet is never asked about');
  assert.ok(store.get('check:*').until <= Date.now() + 3600_000, 'a covered answer is kept at most an hour');

  const refused = tunnelWith({ RELAY_FREE: undefined, ...CHECK }, { app: 'tawny', library: 'lib-9', provenLibrary: 'lib-9' });
  assert.deepEqual((await refused.tunnel.coveredKinds()).kinds, []);
  assert.ok(refused.store.get('check:saved').until <= Date.now() + 5 * 60_000);
});

test('a moved library claim is unproven again', async () => {
  fakeChecker({ 'lib-2/books': { covered: true, by: 'app', until: now + 86_400_000 } });
  const { tunnel } = tunnelWith({ RELAY_FREE: undefined, ...CHECK }, { app: 'sepia', library: 'lib-2', provenLibrary: 'lib-1' });
  assert.deepEqual((await tunnel.coveredKinds()).kinds, []);
});

test('an unreachable or unconfigured checker fails closed', async () => {
  fakeChecker({}, { down: true });
  const down = tunnelWith({ RELAY_FREE: undefined, ...CHECK }, { app: 'taupe', library: 'lib-1', provenLibrary: 'lib-1' });
  assert.deepEqual((await down.tunnel.coveredKinds()).kinds, []);
  assert.equal((await down.tunnel.accessStatus()).code, 'unchecked');
  const socket = sent();
  await down.tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', jws: 'proof-for-lib-1' }));
  assert.equal(socket.messages.at(-1).code, 'unchecked');
  assert.equal(socket.messages.at(-1).active, false);
  const unconfigured = tunnelWith({ RELAY_FREE: undefined }, { app: 'taupe', library: 'lib-1', provenLibrary: 'lib-1' });
  assert.deepEqual((await unconfigured.tunnel.coveredKinds()).kinds, []);
  assert.equal(await unconfigured.tunnel.paywalled(), true);
});

test('several proofs in one frame are sent together; a malformed one refuses the frame', async () => {
  const calls = fakeChecker();
  const { tunnel } = tunnelWith({ RELAY_FREE: undefined, ...CHECK }, { app: 'taupe', library: 'lib-1' });
  const socket = sent();
  await tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', jws: 'proof-for-lib-1~r1 other-proof' }));
  const withProofs = calls.find(call => call.body.proofs);
  assert.deepEqual(withProofs.body.proofs.map(proof => proof.signedTransaction), ['proof-for-lib-1', 'other-proof']);
  assert.equal(withProofs.body.kind, 'podcasts');
  const before = calls.length;
  await tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', jws: 'a~b~c' }));
  assert.equal(socket.messages.at(-1).code, 'badProof');
  assert.equal(calls.length, before);
});

test('Play proofs go to the checker typed, and at most four proofs are sent', async () => {
  const calls = fakeChecker();
  const { tunnel } = tunnelWith({ RELAY_FREE: undefined, ...CHECK }, { app: 'tawny', library: 'lib-1' });
  const socket = sent();
  const play = { store: 'play', packageName: 'org.example.app', productId: 'chat', purchaseToken: 'token-1' };
  const proofs = [play, ...Array.from({ length: 5 }, (_, n) => ({ store: 'appstore', signedTransaction: `t${n}` }))];
  await tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', proofs }));
  const asked = calls.find(call => call.body.proofs);
  assert.equal(asked.body.proofs.length, 4);
  assert.deepEqual(asked.body.proofs[0], { store: 'play', productId: 'chat', purchaseToken: 'token-1' });
  await tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', proofs: [{ store: 'play', productId: 'chat' }] }));
  assert.equal(socket.messages.at(-1).code, 'badProof');
});

test('a device that has not named its library is told so', async () => {
  fakeChecker();
  const { tunnel } = tunnelWith({ RELAY_FREE: undefined, ...CHECK }, { app: 'taupe' });
  const socket = sent();
  await tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', jws: 'proof-for-lib-1' }));
  assert.equal(socket.messages.at(-1).code, 'unnamed');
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

test('chat apps are told the library needs paid access before anything reaches the device', async () => {
  fakeChecker();
  const { tunnel } = tunnelWith({ RELAY_FREE: undefined, ...CHECK }, { app: 'taupe', 'client:mcc_1': { name: 'Claude', redirectUris: ['https://claude.ai/cb'], created: now } });
  const authorize = new URL(`https://relay.example/t/${id}/oauth/authorize`);
  for (const [key, value] of Object.entries({ client_id: 'mcc_1', redirect_uri: 'https://claude.ai/cb', response_type: 'code',
    code_challenge_method: 'S256', code_challenge: 'a'.repeat(43) })) authorize.searchParams.set(key, value);
  const response = await tunnel.fetch(new Request(authorize));
  assert.equal(response.status, 402);
  assert.match(await response.text(), /paid access/);
});

test('without paid access, hosted paths are refused: plain routes and the sealed web view', async () => {
  fakeChecker();
  const { tunnel } = tunnelWith({ RELAY_FREE: undefined, ...CHECK }, { app: 'taupe', library: 'lib-1' });
  for (const [path, init] of [['/api/v1/items', {}], ['/sealed', { method: 'POST', body: '{}' }]]) {
    const response = await tunnel.fetch(new Request(`https://relay.example/t/${id}${path}`, init));
    assert.equal(response.status, 402, path);
  }
  const free = tunnelWith({ RELAY_FREE: 'development', ...CHECK }, { app: 'taupe', library: 'lib-1' });
  const sealed = await free.tunnel.fetch(new Request(`https://relay.example/t/${id}/sealed`, { method: 'POST', body: '{}' }));
  assert.equal(sealed.status, 503, 'free for development, it goes on to the (absent) device');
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
  const { tunnel, store } = tunnelWith({ RELAY_FREE: undefined, ...CHECK }, { app: 'sepia', library: 'lib-1', tunnel: id });
  assert.deepEqual((await tunnel.coveredKinds()).kinds, []);
  const socket = sent();
  const body = JSON.stringify({ library: 'lib-1', tunnel: id });
  await tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', membership: { headers: callHeaders, body } }));
  assert.deepEqual(calls.find(call => call.membership), { library: 'lib-1', kind: 'books', membership: { tunnel: id, headers: callHeaders, body } });
  assert.equal(socket.messages.at(-1).code, 'covered');
  assert.equal(socket.messages.at(-1).by, 'home');
  assert.equal(store.get('provenLibrary'), 'lib-1');
  assert.deepEqual((await tunnel.coveredKinds()).kinds, ['podcasts', 'books', 'saved', 'notes', 'kitchen', 'other']);

  // A call naming another tunnel or library never reaches the checker.
  const other = tunnelWith({ RELAY_FREE: undefined, ...CHECK }, { app: 'sepia', library: 'lib-1', tunnel: 'c'.repeat(32) });
  const before = calls.length;
  const refused = sent();
  await other.tunnel.webSocketMessage(refused, JSON.stringify({ type: 'entitlement', membership: { headers: callHeaders, body } }));
  await other.tunnel.webSocketMessage(refused, JSON.stringify({ type: 'entitlement', membership: { headers: callHeaders, body: JSON.stringify({ library: 'lib-2', tunnel: 'c'.repeat(32) }) } }));
  assert.equal(calls.length, before);
  assert.equal(refused.messages.at(-1).code, 'badProof');
  assert.equal(other.store.get('provenLibrary'), undefined);
});

test('an Android Play purchase goes to the checker as a play proof, and only its token and product', async () => {
  const calls = [];
  let bought = false;
  globalThis.fetch = async (url, init) => {
    const body = JSON.parse(init.body);
    calls.push(body);
    const accepted = body.proofs?.[0]?.store === 'play' ? 1 : 0;
    // The checker keeps an accepted purchase, so the later questions carry no proof.
    bought ||= accepted === 1;
    const ok = bought && body.kind === 'podcasts';
    return Response.json({ covered: ok, by: ok ? 'app' : null, until: ok ? now + 86_400_000 : null, accepted });
  };
  const { tunnel, store } = tunnelWith({ RELAY_FREE: undefined, ...CHECK }, { app: 'taupe', library: 'lib-1', tunnel: id });
  const socket = sent();
  await tunnel.webSocketMessage(socket, JSON.stringify({
    type: 'entitlement', store: 'googlePlay', packageName: 'org.luff.taupe', productId: 'org.luff.taupe.tunnel.yearly',
    purchaseToken: 'play-token.abc_123', orderId: 'GPA.1', signedData: '{}', signature: 'device-signature',
  }));
  const sentProofs = calls.find((c) => c.proofs)?.proofs;
  assert.deepEqual(sentProofs, [{ store: 'play', productId: 'org.luff.taupe.tunnel.yearly', purchaseToken: 'play-token.abc_123' }]);
  assert.equal(socket.messages.at(-1).active, true);
  assert.equal(store.get('provenLibrary'), 'lib-1');

  const before = calls.length;
  const bad = sent();
  await tunnel.webSocketMessage(bad, JSON.stringify({ type: 'entitlement', store: 'googlePlay', productId: 'X Y', purchaseToken: 'tok' }));
  await tunnel.webSocketMessage(bad, JSON.stringify({ type: 'entitlement', store: 'googlePlay', productId: 'org.luff.taupe.tunnel.yearly' }));
  assert.equal(calls.length, before);
  assert.equal(bad.messages.at(-1).code, 'badProof');
});

test('the Worker exports nothing the runtime refuses to start with', () => {
  // workerd takes only functions, classes and handler objects as a Worker's exports.
  const refused = Object.entries(loaded).filter(([, value]) => !['function', 'object'].includes(typeof value) || value === null);
  assert.deepEqual(refused.map(([name]) => name), []);
});
