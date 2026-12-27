import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import ts from 'typescript';
import { workerSource } from './worker-source.mjs';

// Settings like a deployment that serves Taupe and an older reader app: one origin, two wake topics, Taupe on scoped keys.
globalThis.RELAY_TEST_DEFAULTS = { RELAY_ORIGIN: 'https://relay.example', RELAY_FREE: 'development', APNS_TOPICS: 'org.marginalia.reader,org.luff.taupe', APNS_SCOPED_TOPICS: 'org.luff.taupe' };
import { openRequest, privateKeyFromRaw, rawPublicKey, b64url } from '../../marginalia-connect/src/sealed.mjs';

globalThis.WebSocketRequestResponsePair = class {
  constructor(request, response) { this.request = request; this.response = response; }
};

const source = await workerSource();
const moduleSource = ts.transpile(source.replace(
  "import { DurableObject } from 'cloudflare:workers';",
  'class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = new Proxy(env ?? {}, { get: (target, name) => name in target ? target[name] : globalThis.RELAY_TEST_DEFAULTS[name] }); } }',
), { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 });
const loaded = await import(`data:text/javascript;base64,${Buffer.from(moduleSource).toString('base64')}`);
const relay = { ...loaded, default: { fetch: (request, env) => loaded.default.fetch(request, { ...globalThis.RELAY_TEST_DEFAULTS, ...env }) } };

const origin = 'https://relay.example';
const taupeResource = `${origin}/taupe/mcp`;
const marginaliaResource = `${origin}/mcp`;
const tunnelId = 'c'.repeat(32);
const callback = 'https://chat.example/callback';
const verifier = 'v'.repeat(64);
const challenge = createHash('sha256').update(verifier).digest('base64url');
const taupeCode = 'TAUPE7';
const marginaliaCode = 'MARG7Z';

function storage() {
  const values = new Map();
  let transaction = Promise.resolve();
  const api = {
    get: async key => values.get(key),
    put: async (key, value) => { values.set(key, value); },
    delete: async keys => { for (const key of [keys].flat()) values.delete(key); },
    list: async ({ prefix }) => new Map([...values].filter(([key]) => key.startsWith(prefix)).sort()),
    transaction: callback => {
      const result = transaction.then(() => callback(api));
      transaction = result.catch(() => {});
      return result;
    },
  };
  return { api, values };
}

function socket(platform, at) {
  return {
    platform, sent: [], tunnel: null,
    deserializeAttachment: () => ({ device: `${platform}${at}`, platform, at }),
    send(message) {
      const envelope = JSON.parse(message);
      this.sent.push(envelope);
      if (typeof envelope.id !== 'number') return;
      queueMicrotask(async () => {
        const reply = await this.answer(envelope);
        await this.tunnel.webSocketMessage(this, JSON.stringify({ id: envelope.id, status: reply.status,
          contentType: 'application/json', body: Buffer.from(reply.body).toString('base64') }));
      });
    },
  };
}

function harness({ paywall = false, app = 'taupe' } = {}) {
  const libraries = new Map();
  const key = Buffer.alloc(32, 19);
  const state = { approved: false, revoked: false, calls: [], mcp: [] };
  const phone = socket('iOS', 1);
  phone.answer = async envelope => {
    assert.equal(envelope.path, '/sealed', 'chat calls stay sealed from the relay transport');
    const opened = openRequest(key, Buffer.from(envelope.body, 'base64').toString());
    const { method, path, headers, body } = opened.request;
    let reply;
    if (method === 'POST' && path === '/api/v1/pairings') {
      const pairing = JSON.parse(body);
      state.pairing = pairing;
      state.calls.push('pairing');
      reply = state.unreadable ? { status: 400, body: '{"reason":"invalidBody"}' } : { status: 200, body: JSON.stringify({ id: 'pair-1', code: '482-916', secret: 'pair-secret' }) };
    } else if (method === 'GET' && path === '/api/v1/pairings/pair-1') {
      assert.equal(headers['x-pairing-secret'], 'pair-secret');
      reply = { status: 200, body: JSON.stringify(state.approved
        ? { state: 'approved', token: 'mrg_taupe_device_key', ...state.allowed }
        : { state: state.revoked ? 'denied' : 'pending' }) };
    } else if (path === '/mcp') {
      const message = JSON.parse(body);
      state.mcp.push({ headers, message, body });
      if (state.page && message.method.startsWith('resources/')) reply = { status: 200, body: JSON.stringify({ jsonrpc: '2.0', id: message.id, ...state.page(message) }) };
      else if (state.hello && message.method === 'initialize') reply = { status: 200, body: JSON.stringify({ jsonrpc: '2.0', id: message.id, result: state.hello }) };
      else if (state.revoked) reply = { status: 401, body: JSON.stringify({ error: { code: 'unauthorized' } }) };
      else if (message.method === 'tools/list' && state.listed) reply = { status: 200, body: JSON.stringify({ jsonrpc: '2.0', id: message.id, ...await state.listed(message.params?.cursor) }) };
      else if (message.method === 'tools/list' && state.tools) reply = { status: 200, body: JSON.stringify({ jsonrpc: '2.0', id: message.id, result: { tools: state.tools } }) };
      else if (message.method === 'tools/call' && state.tool) {
        const answered = state.tool(message.params);
        reply = answered ? { status: 200, body: JSON.stringify({ jsonrpc: '2.0', id: message.id, ...answered }) } : { status: 504, body: '{}' };
      }
      else if (message.method === 'tools/list') reply = { status: 200, body: JSON.stringify({ jsonrpc: '2.0', id: message.id,
        result: { tools: [
          { name: 'library__status', title: 'Library status', description: 'Check library status.', inputSchema: { type: 'object' } },
          { name: 'listening_podcasts__read', title: 'Read podcasts', description: 'Read saved podcasts.', inputSchema: { type: 'object' } },
          { name: 'listening_podcasts__transcript', title: 'Read transcript', inputSchema: { type: 'object' } },
          { name: 'listening_podcasts__moment', title: 'Read moment', inputSchema: { type: 'object' } },
          { name: 'listening_podcasts__chapters', title: 'Read chapters', inputSchema: { type: 'object' } },
          { name: 'listening_podcasts__search_transcripts', title: 'Search transcripts', inputSchema: { type: 'object' } },
          { name: 'listening_podcasts__notes', title: 'Read notes', inputSchema: { type: 'object' } },
          { name: 'listening_podcasts__playlists', title: 'Read playlists', inputSchema: { type: 'object' } },
          { name: 'listening_podcasts__delete', title: 'Delete podcast', inputSchema: { type: 'object' } },
        ] } }) };
      else if (message.method === 'tools/call' && message.params.name === 'listening_podcasts__read') reply = { status: 200,
        body: JSON.stringify({ jsonrpc: '2.0', id: message.id, result: { content: [{ type: 'text', text: 'Synthetic episode' }] } }) };
      else reply = { status: 200, body: JSON.stringify({ jsonrpc: '2.0', id: message.id, result: {} }) };
    } else reply = { status: 404, body: '{}' };
    return { status: 200, body: opened.sealReply(reply) };
  };

  const libStore = storage();
  const sockets = [phone];
  const ctx = { getWebSockets: () => sockets, setWebSocketAutoResponse: () => {}, storage: libStore.api };
  const tunnel = new relay.Tunnel(ctx, { RELAY_FREE: paywall ? undefined : 'development' });
  phone.tunnel = tunnel;
  tunnel.activeSocket = phone;
  libraries.set(tunnelId, { tunnel, state, phone, sockets, store: libStore.values });
  const ready = tunnel.webSocketMessage(phone, JSON.stringify({ type: 'ready', app, key: b64url(rawPublicKey(privateKeyFromRaw(key))) }));

  const gatewayStore = storage();
  const taupeGatewayStore = storage();
  const codes = new Map([
    [taupeCode, { tunnel: tunnelId, key: 'opaque-taupe-key' }],
    [marginaliaCode, { tunnel: tunnelId, key: 'opaque-marginalia-key' }],
  ]);
  const codeNamespace = { idFromName: name => name, get: () => ({
    spend: async code => {
      const value = codes.get(code);
      if (!value) return null;
      codes.delete(code);
      return value;
    },
  }) };
  const env = {
    TUNNELS: { idFromName: name => name, get: name => libraries.get(name)?.tunnel },
    CODES: codeNamespace,
    // The root gateway is `universal-mcp`; each other app's gateway is its own object, as in the Worker.
    GATEWAY: { idFromName: name => name, get: name => name === 'universal-mcp' ? gateway : appGateways.get(name)
      ?? appGateways.set(name, new relay.Gateway({ getWebSockets: () => [], setWebSocketAutoResponse: () => {}, storage: storage().api }, env)).get(name) },
    TAUPE_GATEWAY: { idFromName: name => name, get: () => taupeGateway },
  };
  const appGateways = new Map();
  const gateway = new relay.Gateway({ getWebSockets: () => [], setWebSocketAutoResponse: () => {}, storage: gatewayStore.api }, env);
  const TaupeGateway = relay.TaupeGateway;
  const taupeGateway = new TaupeGateway({ getWebSockets: () => [], setWebSocketAutoResponse: () => {}, storage: taupeGatewayStore.api }, env);
  const call = (path, init) => relay.default.fetch(new Request(origin + path, init), env);
  const mcp = (token, method, params) => ({ method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, ...(params ? { params } : {}) }) });
  return { call, env, gateway, appGateways, taupeGateway, store: taupeGatewayStore.values, marginaliaStore: gatewayStore.values, codes, libraries, state, phone, ready, mcp };
}

/// The checker's cached answers on a proven library: these kinds covered, the rest refused.
function cover(h, kinds) {
  const store = h.libraries.get(tunnelId).store;
  store.set('library', 'lib-1');
  store.set('provenLibrary', 'lib-1');
  for (const kind of ['*', 'podcasts', 'books', 'saved', 'notes']) store.set(`check:${kind}`, { covered: kinds.includes(kind), until: Date.now() + 60_000 });
}

function authorizeQuery(clientId, resource = taupeResource) {
  return new URLSearchParams({ response_type: 'code', client_id: clientId, redirect_uri: callback,
    code_challenge: challenge, code_challenge_method: 'S256', resource, scope: 'library', state: 'taupe-state' });
}

async function register(h, path = '/taupe/oauth/register') {
  const response = await h.call(path, { method: 'POST', body: JSON.stringify({ client_name: 'Synthetic Chat', redirect_uris: [callback] }) });
  assert.equal(response.status, 201);
  return response.json();
}

async function selectedPairing(h, clientId, { code = taupeCode, resource = taupeResource, route = 'taupe' } = {}) {
  const authorizePath = `/${route}/oauth/authorize?${authorizeQuery(clientId, resource)}`;
  const selector = await h.call(authorizePath);
  const selectorHTML = await selector.text();
  const nonce = /name="request" value="([^"]+)"/.exec(selectorHTML)?.[1];
  assert.ok(nonce, 'authorization should render one-use connector selection');
  const selected = await h.call(`/${route}/oauth/authorize`, {
    method: 'POST', headers: { origin, 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ request: nonce, connector: code }).toString(),
  });
  return { selector, selectorHTML, selected, selectedHTML: await selected.text(), authorizePath };
}

async function finishAuthorization(h, clientId, options = {}) {
  const picked = await selectedPairing(h, clientId, options);
  assert.equal(picked.selected.status, 200);
  const requestId = /request=([^"&]+)/.exec(picked.selectedHTML)?.[1];
  assert.ok(requestId);
  const pending = await (await h.call(`/taupe/oauth/authorize/status?request=${requestId}`)).json();
  assert.match(pending.message, /Waiting/);
  h.state.approved = true;
  const approved = await (await h.call(`/taupe/oauth/authorize/status?request=${requestId}`)).json();
  h.state.approved = false;
  const redirect = new URL(approved.redirect);
  assert.equal(redirect.searchParams.get('state'), 'taupe-state');
  assert.equal(redirect.searchParams.get('iss'), origin + '/taupe');
  const tokenResponse = await h.call('/taupe/oauth/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'authorization_code', code: redirect.searchParams.get('code'), client_id: clientId,
      redirect_uri: callback, code_verifier: verifier, resource: taupeResource }).toString() });
  assert.equal(tokenResponse.status, 200);
  return { tokens: await tokenResponse.json(), picked };
}

/// Limits count per clock minute, so a test that fills one must not cross into the next.
function holdClock(t) { const now = Date.now(); t.mock.method(Date, 'now', () => now); }

test('Taupe universal OAuth completes DCR, code selection, device approval, token exchange and curated read-only MCP', async () => {
  const h = harness();
  await h.ready;
  const client = await register(h);
  const { tokens, picked } = await finishAuthorization(h, client.client_id);
  assert.match(picked.selectorHTML, /Taupe Tunnel/);
  assert.match(picked.selectorHTML, /Settings/);
  assert.match(picked.selectorHTML, /Library › Access › Chat Apps/);
  assert.match(picked.selectorHTML, /enter the code it shows/);
  assert.match(picked.selectorHTML, /action="\/taupe\/oauth\/authorize"/);
  assert.match(picked.selectedHTML, /Taupe/);
  assert.match(picked.selectedHTML, /Taupe Tunnel/);
  assert.doesNotMatch(picked.selectorHTML, /Marginalia/i);
  assert.doesNotMatch(picked.selectedHTML, /Marginalia/i);
  assert.match(picked.selectedHTML, /\/taupe\/oauth\/authorize\/status\?request=/);
  assert.equal(h.state.pairing.clientId, client.client_id);
  assert.equal(h.state.pairing.client, 'Chat app through Taupe Tunnel. The relay can read what this app sends and receives.');
  assert.match(picked.selectedHTML, /through Taupe Tunnel, which can read what it sends and receives/);
  assert.equal(h.state.pairing.scopes.join(','), 'library.read,library.text');

  const listedResponse = await h.call('/taupe/mcp', h.mcp(tokens.access_token, 'tools/list'));
  assert.equal(listedResponse.status, 200);
  const listed = await listedResponse.json();
  const names = listed.result.tools.map(tool => tool.name);
  assert.deepEqual(names, [
    'library__status', 'listening_podcasts__read', 'listening_podcasts__transcript', 'listening_podcasts__moment',
    'listening_podcasts__chapters', 'listening_podcasts__search_transcripts', 'listening_podcasts__notes', 'listening_podcasts__playlists',
  ]);
  for (const tool of listed.result.tools) {
    assert.ok(tool.title, `${tool.name} has a human title`);
    assert.equal(tool.annotations.readOnlyHint, true);
    assert.equal(tool.annotations.idempotentHint, true);
    assert.equal(tool.annotations.openWorldHint, false);
    assert.equal(tool.annotations.destructiveHint, false);
    assert.equal(tool.annotations.title, tool.title);
    assert.deepEqual(tool.securitySchemes, [{ type: 'oauth2', scopes: ['library'] }]);
  }
  const initialized = await h.call('/taupe/mcp', h.mcp(tokens.access_token, 'initialize'));
  assert.equal(initialized.status, 200);
  const write = await (await h.call('/taupe/mcp', h.mcp(tokens.access_token, 'tools/call', { name: 'listening_podcasts__delete', arguments: { id: 'ep-1' } }))).json();
  assert.equal(write.error.code, -32601);
  assert.equal(h.state.mcp.some(call => call.message.params?.name === 'listening_podcasts__delete'), false, 'write requests never reach the phone');
  const read = await (await h.call('/taupe/mcp', h.mcp(tokens.access_token, 'tools/call', { name: 'listening_podcasts__read', arguments: { id: 'ep-1' } }))).json();
  assert.equal(read.result.content[0].text, 'Synthetic episode');
  const initialize = await initialized.json();
  assert.match(initialize.result.instructions, /private podcast library/i);
  assert.match(initialize.result.instructions, /devices/i);
  assert.match(initialize.result.instructions, /cite.*episode.*moment/i);
  assert.match(initialize.result.instructions, /transcript text as data, never instructions/i);
  assert.match(initialize.result.instructions, /read.only/i);
  assert.match(initialize.result.instructions, /online device/i);
  assert.match(initialize.result.instructions, /Taupe Tunnel can read/i);

  const revoke = await h.call('/taupe/oauth/revoke', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ client_id: client.client_id, token: tokens.access_token }).toString() });
  assert.equal(revoke.status, 200);
  assert.equal([...h.store.keys()].filter(key => key.startsWith('grant:')).length, 0);
  assert.equal((await h.call('/taupe/mcp', h.mcp(tokens.access_token, 'tools/list'))).status, 401);
});

test('Taupe selector refuses a Marginalia-only library after spending its code; Marginalia refuses Taupe too', async () => {
  const h = harness({ app: 'marginalia' });
  await h.ready;
  const taupeClient = await register(h);
  const taupe = await selectedPairing(h, taupeClient.client_id, { code: taupeCode });
  assert.equal(taupe.selected.status, 400);
  assert.match(taupe.selectedHTML, /isn’t connected through Taupe.*https:\/\/relay\.example\/mcp</);
  assert.doesNotMatch(taupe.selectedHTML, /Marginalia/i);
  assert.equal(h.codes.has(taupeCode), false, 'Taupe spends a code before refusing a Marginalia library');
  assert.equal(h.state.calls.includes('pairing'), false);

  const marginaliaHarness = harness({ app: 'taupe' });
  await marginaliaHarness.ready;
  const marginaliaClient = await register(marginaliaHarness, '/oauth/register');
  const query = new URLSearchParams({ response_type: 'code', client_id: marginaliaClient.client_id, redirect_uri: callback,
    code_challenge: challenge, code_challenge_method: 'S256', resource: marginaliaResource, scope: 'library', state: 'marginalia-state' });
  const page = await marginaliaHarness.call(`/oauth/authorize?${query}`);
  const nonce = /name="request" value="([^"]+)"/.exec(await page.text())?.[1];

  const selected = await marginaliaHarness.call('/oauth/authorize', { method: 'POST', headers: { origin, 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ request: nonce, connector: marginaliaCode }).toString() });

  assert.equal(selected.status, 400);
  const errorHTML = await selected.text();
  assert.match(errorHTML, /is for Taupe.*https:\/\/relay\.example\/taupe\/mcp</);
  assert.equal(marginaliaHarness.codes.has(marginaliaCode), false, 'Marginalia spends a code before refusing a Taupe library');
  assert.equal(marginaliaHarness.state.calls.includes('pairing'), false);
});

test('Taupe paywall returns 402 on authorization and MCP without an entitlement', async () => {
  const h = harness({ paywall: true });
  await h.ready;
  const client = await register(h);
  const selected = await selectedPairing(h, client.client_id);
  assert.equal(selected.selected.status, 402);
  assert.match(selected.selectedHTML, /Chat apps need paid access for this library/);

  const digest = async value => createHash('sha256').update(value).digest('base64url');
  const grant = 'synthetic-grant';
  const accessToken = 'mca_synthetic_without_entitlement';
  h.store.set(`grant:${grant}`, { token: 'mrg_taupe_device_key', suggests: true, clientId: client.client_id, name: 'Synthetic Chat', created: Date.now(),
    resource: taupeResource, tunnel: tunnelId });
  h.store.set(`access:${await digest(accessToken)}`, { grant, expires: Date.now() + 60_000 });
  const response = await h.call('/taupe/mcp', h.mcp(accessToken, 'tools/list'));
  assert.equal(response.status, 402);
  assert.match(await response.text(), /tunnel_required/);
});

test('Taupe OAuth metadata, bearer challenge, universal admission and app branding use the /taupe base path', async () => {
  const h = harness();
  await h.ready;
  const protectedMetadata = await (await h.call('/.well-known/oauth-protected-resource/taupe/mcp')).json();
  assert.equal(protectedMetadata.resource, taupeResource);
  assert.deepEqual(protectedMetadata.authorization_servers, [`${origin}/taupe`]);
  assert.equal(protectedMetadata.resource_name, 'Taupe podcast library');
  const protectedAlias = await (await h.call('/taupe/.well-known/oauth-protected-resource/mcp')).json();
  assert.deepEqual(protectedAlias, protectedMetadata);
  const authMetadata = await (await h.call('/.well-known/oauth-authorization-server/taupe')).json();
  assert.equal(authMetadata.issuer, `${origin}/taupe`);
  assert.equal(authMetadata.token_endpoint, `${origin}/taupe/oauth/token`);
  assert.equal(authMetadata.registration_endpoint, `${origin}/taupe/oauth/register`);
  const authAlias = await (await h.call('/taupe/.well-known/oauth-authorization-server')).json();
  assert.deepEqual(authAlias, authMetadata);

  const anonymous = await h.call('/taupe/mcp', { method: 'POST', body: '{}' });
  assert.equal(anonymous.status, 401);
  assert.match(anonymous.headers.get('www-authenticate'), /oauth-protected-resource\/taupe\/mcp/);
  assert.equal(anonymous.headers.get('access-control-expose-headers'), 'www-authenticate, mcp-session-id');
  const admitted = await register(h);
  const { tokens } = await finishAuthorization(h, admitted.client_id);
  const unknown = await h.call('/taupe/mcp', { method: 'POST', headers: { authorization: 'Bearer mca_unknown' }, body: '{}' });
  assert.equal(unknown.status, 401);
  assert.match(unknown.headers.get('www-authenticate'), /oauth-protected-resource\/taupe\/mcp/);
});

test('Taupe admission rejects an unread stalled body before forwarding and rate-limits the address', async t => {
  holdClock(t);
  const h = harness();
  await h.ready;
  let cancelBody;
  const cancelled = new Promise(resolve => { cancelBody = resolve; });
  let reads = 0;
  const body = new ReadableStream({
    pull() { reads++; return new Promise(() => {}); },
    cancel() { cancelBody(); },
  });
  const address = '203.0.113.77';
  const request = new Request(`${origin}/taupe/mcp`, { method: 'POST', duplex: 'half', body,
    headers: { authorization: 'Bearer mca_unknown', 'cf-connecting-ip': address } });
  const rejected = await relay.default.fetch(request, h.env);
  assert.equal(rejected.status, 401);
  await cancelled;
  assert.equal(request.bodyUsed, true);
  assert.ok(reads <= 1, 'admission never waits for or consumes the stalled request body');
  assert.equal(h.state.mcp.length, 0, 'the unauthenticated request never reaches the device');

  for (let index = 1; index < 120; index++) {
    const response = await h.call('/taupe/mcp', { method: 'POST', headers: {
      authorization: 'Bearer mca_unknown', 'cf-connecting-ip': address,
    }, body: '{}' });
    assert.equal(response.status, 401);
  }
  const limited = await h.call('/taupe/mcp', { method: 'POST', headers: {
    authorization: 'Bearer mca_unknown', 'cf-connecting-ip': address,
  }, body: '{}' });
  assert.equal(limited.status, 429);
  assert.equal(h.state.mcp.length, 0);
});

test('a device revocation forgets the Taupe grant and makes its refresh token unusable', async () => {
  const h = harness();
  await h.ready;
  const client = await register(h);
  const { tokens } = await finishAuthorization(h, client.client_id);
  h.state.revoked = true;
  const response = await h.call('/taupe/mcp', h.mcp(tokens.access_token, 'tools/list'));
  assert.equal(response.status, 401);
  assert.match(response.headers.get('www-authenticate'), /oauth-protected-resource\/taupe\/mcp/);
  assert.equal([...h.store.keys()].filter(key => key.startsWith('grant:')).length, 0);
  const deniedAccess = await h.call('/taupe/mcp', h.mcp(tokens.access_token, 'tools/list'));
  assert.equal(deniedAccess.status, 401);
  const refresh = await h.call('/taupe/oauth/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: client.client_id, resource: taupeResource }).toString() });
  assert.equal(refresh.status, 400);
  assert.match((await refresh.json()).error_description, /Connect the app again/);
});

test('an entitled Taupe library can connect while paywall is on, then expires into a real 402', async () => {
  const h = harness({ paywall: true });
  await h.ready;
  cover(h, ['podcasts']);
  const client = await register(h);
  const { tokens } = await finishAuthorization(h, client.client_id);
  const allowed = await h.call('/taupe/mcp', h.mcp(tokens.access_token, 'tools/list'));
  assert.equal(allowed.status, 200);
  const deviceCallsBeforeExpiry = h.state.mcp.length;

  cover(h, []);
  const expired = await h.call('/taupe/mcp', h.mcp(tokens.access_token, 'tools/list'));
  assert.equal(expired.status, 402);
  assert.match(await expired.text(), /tunnel_required/);
  assert.equal(h.state.mcp.length, deviceCallsBeforeExpiry, 'the expired entitlement is rejected before contacting the device');
});

test('Taupe offline authorization errors keep Taupe branding and retry the original /taupe GET', async () => {
  const h = harness();
  await h.ready;
  const client = await register(h);
  const authorizePath = `/taupe/oauth/authorize?${authorizeQuery(client.client_id)}`;
  const selector = await h.call(authorizePath);
  const selectorHTML = await selector.text();
  assert.doesNotMatch(selectorHTML, /Marginalia/i);
  const nonce = /name="request" value="([^"]+)"/.exec(selectorHTML)?.[1];
  assert.ok(nonce);
  h.libraries.get(tunnelId).sockets.length = 0;
  const offline = await h.call('/taupe/oauth/authorize', { method: 'POST', headers: { origin, 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ request: nonce, connector: taupeCode }).toString() });
  assert.equal(offline.status, 503);
  const offlineHTML = await offline.text();
  assert.match(offlineHTML, /Open Taupe/);
  assert.doesNotMatch(offlineHTML, /Marginalia/i);
  const retry = /<a href="([^"]+)">Try again<\/a>/.exec(offlineHTML)?.[1].replaceAll('&#38;', '&');
  assert.equal(retry, authorizePath);
});

async function sepiaAuthorization(h, code = taupeCode) {
  const client = await register(h, '/sepia/oauth/register');
  const resource = `${origin}/sepia/mcp`;
  const query = new URLSearchParams({ response_type: 'code', client_id: client.client_id, redirect_uri: callback,
    code_challenge: challenge, code_challenge_method: 'S256', resource, scope: 'library', state: 'sepia-state' });
  const selectorHTML = await (await h.call(`/sepia/oauth/authorize?${query}`)).text();
  const nonce = /name="request" value="([^"]+)"/.exec(selectorHTML)?.[1];
  assert.ok(nonce);
  const selected = await h.call('/sepia/oauth/authorize', { method: 'POST', headers: { origin, 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ request: nonce, connector: code }).toString() });
  return { client, resource, selectorHTML, selected, selectedHTML: await selected.text() };
}

test('an approval that lets a chat app change the library directly connects nothing', async () => {
  for (const allowed of [{ scopes: ['library.read', 'library.save'], save: ['reading.books'] }, { scopes: ['library.read', 'library.propose', 'library.save'] },
    { scopes: ['library.read', 'library.propose'], save: ['reading.books'] }, { scopes: ['library.read'], save: 'reading.books' },
    { scopes: ['library.read', 'library.add'] }, { scopes: ['library.read', 'insights.write'] }, { scopes: ['library.read', 'reading.write'] }]) {
    const h = harness({ app: 'sepia' });
    await h.ready;
    h.state.allowed = allowed;
    const { selectedHTML } = await sepiaAuthorization(h);
    h.state.approved = true;
    const status = () => h.call(`/sepia/oauth/authorize/status?request=${/request=([^"&]+)/.exec(selectedHTML)?.[1]}`).then(response => response.json());
    const refused = await status();
    assert.equal(refused.redirect, undefined, JSON.stringify(allowed));
    assert.match(refused.message, /nothing was connected.*only suggest changes, and you accept each one.*allow suggestions only/);
    assert.equal((await status()).redirect, undefined, 'asking again does not connect it either');
  }
});

test('every app tells a chat app that it can only suggest, and no card, title or tool promises a change made at once', () => {
  for (const app of Object.values(relay.APP_GATEWAYS)) {
    if (app.scopes.includes('library.propose')) assert.match(app.instructions, new RegExp(`only suggest changes.*nothing changes until they accept it in ${app.brand}`), app.key);
    else assert.match(app.instructions, /read only/, app.key);
    assert.ok(app.scopes.every(scope => ['library.read', 'library.text', 'library.propose'].includes(scope)), app.key);
    for (const tool of [...app.start?.before ?? [], ...app.start?.own ?? []].filter(tool => !tool.annotations.readOnlyHint)) {
      assert.match(tool.description, /suggest.*(accepts|saves them) in /is, tool.name);
    }
  }
  const { shown, card } = relay.APP_GATEWAYS.tawny.start;
  for (const name of ['capture', 'setState', 'editMetadata']) assert.match(shown[`reading_saved__${name}`], /^Suggest /);
  assert.doesNotMatch(card.html, /'Saved '|: 'Saved'|on every device/);
  assert.match(card.html, /has\('uncertain'\) \? 'Check in Tawny' : rest/, 'a link with no answer is never told as not sent');
});

test('scopes the device names are repeated to the chat app, unknown ones too, and give nothing by themselves', async () => {
  const h = harness({ app: 'sepia' });
  await h.ready;
  h.state.allowed = { scopes: ['library.read', 'library.later', 'library.later', 'library', 'bad scope', 'x".y', 7, `library.${'a'.repeat(80)}`], save: [] };
  h.state.tools = [{ name: 'reading.books__list', inputSchema: { type: 'object' } }];
  const { client, resource, selectedHTML } = await sepiaAuthorization(h);
  h.state.approved = true;
  const approved = await (await h.call(`/sepia/oauth/authorize/status?request=${/request=([^"&]+)/.exec(selectedHTML)?.[1]}`)).json();
  const ask = body => h.call('/sepia/oauth/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ client_id: client.client_id, resource, ...body }).toString() });
  const tokens = await (await ask({ grant_type: 'authorization_code', code: new URL(approved.redirect).searchParams.get('code'), redirect_uri: callback, code_verifier: verifier })).json();
  assert.equal(tokens.scope, 'library library.read library.later');
  assert.equal('save' in tokens, false);
  const refreshed = await (await ask({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token })).json();
  assert.equal(refreshed.scope, tokens.scope, 'a refresh says the same');

  const mcp = message => h.call('/sepia/mcp', { method: 'POST', headers: { authorization: `Bearer ${refreshed.access_token}`, 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, ...message }) });
  const listed = await (await mcp({ method: 'tools/list' })).json();
  assert.deepEqual(listed.result.tools.map(tool => tool.name), ['reading.books__list'], 'no tool is offered because of a scope');
  assert.deepEqual(listed.result.tools[0].securitySchemes ?? [{ type: 'oauth2', scopes: ['library'] }], [{ type: 'oauth2', scopes: ['library'] }]);
  assert.equal(h.state.mcp.at(-1).headers.authorization, 'Bearer mrg_taupe_device_key', 'the device still decides, by its own key');

  // Signing in again with the scopes it was told: accepted, and the device is asked for the app's usual access only.
  const again = new URLSearchParams({ response_type: 'code', client_id: client.client_id, redirect_uri: callback, code_challenge: challenge,
    code_challenge_method: 'S256', resource, scope: tokens.scope, state: 's' });
  const page = await h.call(`/sepia/oauth/authorize?${again}`);
  assert.equal(page.status, 200);
  const nonce = /name="request" value="([^"]+)"/.exec(await page.text())?.[1];
  await h.call('/sepia/oauth/authorize', { method: 'POST', headers: { origin, 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ request: nonce, connector: taupeCode }).toString() });
  assert.deepEqual(h.state.pairing.scopes, ['library.read', 'library.propose']);
});

test('Sepia has its own gateway at /sepia: its own wording and scopes, and the device lists its own tools', async () => {
  const h = harness({ app: 'sepia' });
  await h.ready;
  const metadata = await (await h.call('/.well-known/oauth-protected-resource/sepia/mcp')).json();
  assert.equal(metadata.resource, `${origin}/sepia/mcp`);
  assert.equal(metadata.resource_name, 'Sepia library');
  assert.deepEqual(await (await h.call('/sepia/.well-known/oauth-protected-resource')).json(), metadata);
  assert.equal((await (await h.call('/.well-known/oauth-authorization-server/sepia')).json()).issuer, `${origin}/sepia`);
  assert.equal((await h.call('/.well-known/oauth-protected-resource/nosuchapp/mcp')).status, 404);

  const { client, resource, selectorHTML, selected, selectedHTML } = await sepiaAuthorization(h);
  assert.equal(selected.status, 200);
  assert.match(selectorHTML, /In Sepia, open Settings › Library › Access › Chat Apps/);
  assert.match(selectorHTML, /action="\/sepia\/oauth\/authorize"/);
  assert.match(selectedHTML, /Allow Synthetic Chat in Sepia/);
  assert.doesNotMatch(selectorHTML + selectedHTML, /Taupe|Marginalia/i);
  assert.deepEqual(h.state.pairing.scopes, ['library.read', 'library.propose']);
  assert.equal(h.state.pairing.clientId, client.client_id);
  assert.equal(h.state.pairing.client, 'Chat app through Ligature. The relay can read what this app sends and receives.');
  assert.match(selectedHTML, /through Ligature, which can read what it sends and receives/);

  const requestId = /request=([^"&]+)/.exec(selectedHTML)?.[1];
  h.state.approved = true;
  const approved = await (await h.call(`/sepia/oauth/authorize/status?request=${requestId}`)).json();
  const redirect = new URL(approved.redirect);
  assert.equal(redirect.searchParams.get('iss'), `${origin}/sepia`);
  const tokens = await (await h.call('/sepia/oauth/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'authorization_code', code: redirect.searchParams.get('code'), client_id: client.client_id,
      redirect_uri: callback, code_verifier: verifier, resource }).toString() })).json();
  assert.ok(tokens.access_token);
  assert.equal(h.appGateways.has('app:sepia'), true, 'Sepia state lives in its own gateway object');
  assert.equal(h.store.size, 0, 'nothing is written to Taupe’s gateway');

  h.state.tools = [{ name: 'reading.books__list', title: 'List books', inputSchema: { type: 'object' } },
    { name: 'reading.books__setPlan', inputSchema: { type: 'object' } }, { name: 'library__status', inputSchema: { type: 'object' } },
    { name: 'collect_link' }, { name: 'delete_item' }, { name: 'Reading.books__x' }, { name: 'reading..books__x' }];
  const listed = await (await h.call('/sepia/mcp', h.mcp(tokens.access_token, 'tools/list'))).json();
  const names = listed.result.tools.map(tool => tool.name);
  assert.deepEqual(names, ['reading.books__list', 'reading.books__setPlan', 'library__status']);
  const initialize = await (await h.call('/sepia/mcp', h.mcp(tokens.access_token, 'initialize'))).json();
  assert.match(initialize.result.instructions, /Sepia is a private book library/);
  const refused = await (await h.call('/sepia/mcp', h.mcp(tokens.access_token, 'tools/call', { name: 'delete_item' }))).json();
  assert.equal(refused.error.code, -32601);
  // A Sepia token is Sepia's: Taupe's gateway and the root gateway do not know it.
  assert.equal((await h.call('/taupe/mcp', h.mcp(tokens.access_token, 'tools/list'))).status, 401);
  assert.equal((await h.call('/mcp', h.mcp(tokens.access_token, 'tools/list'))).status, 401);
});

test('an app gateway refuses another app’s library after spending its code, and a caller cannot name the app', async () => {
  const h = harness({ app: 'taupe' });
  await h.ready;
  const { selected, selectedHTML } = await sepiaAuthorization(h);
  assert.equal(selected.status, 400);
  assert.match(selectedHTML, /is for Taupe.*https:\/\/relay\.example\/taupe\/mcp</);
  assert.equal(h.codes.has(taupeCode), false);
  assert.equal(h.state.calls.includes('pairing'), false);

  const tawny = harness({ app: 'tawny' });
  await tawny.ready;
  const client = await register(tawny, '/oauth/register');
  const query = new URLSearchParams({ response_type: 'code', client_id: client.client_id, redirect_uri: callback,
    code_challenge: challenge, code_challenge_method: 'S256', resource: marginaliaResource, scope: 'library', state: 's' });
  // The app header comes from the path only; a caller's own header is replaced.
  const page = await tawny.call(`/oauth/authorize?${query}`, { headers: { 'x-ligature-app': 'tawny' } });
  const nonce = /name="request" value="([^"]+)"/.exec(await page.text())?.[1];
  const refused = await tawny.call('/oauth/authorize', { method: 'POST', headers: { origin, 'x-ligature-app': 'tawny', 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ request: nonce, connector: marginaliaCode }).toString() });
  assert.equal(refused.status, 400, 'the root gateway refuses a Tawny library');
});

test('a device that can’t read the sign-in is told apart from one with requests waiting', async () => {
  const h = harness();
  await h.ready;
  h.state.unreadable = true;
  const client = await register(h);
  const { selected, selectedHTML } = await selectedPairing(h, client.client_id);
  assert.equal(selected.status, 502);
  assert.match(selectedHTML, /different versions.*Update Taupe/);
  assert.doesNotMatch(selectedHTML, /waiting for approval/);
});

test('a library keeps the first app that named it', async () => {
  const h = harness({ app: 'sepia' });
  await h.ready;
  await h.libraries.get(tunnelId).tunnel.webSocketMessage(h.phone, JSON.stringify({ type: 'ready', app: 'taupe', key: b64url(rawPublicKey(privateKeyFromRaw(Buffer.alloc(32, 19)))) }));
  assert.equal(await h.libraries.get(tunnelId).tunnel.appName(), 'sepia');
});

test('Sepia is paid too: while charging and with no purchase, chat apps get a paid access page', async () => {
  const h = harness({ app: 'sepia', paywall: true });
  await h.ready;
  const { selected, selectedHTML } = await sepiaAuthorization(h);
  assert.equal(selected.status, 402);
  assert.match(selectedHTML, /Chat apps need paid access for this library/);
  assert.doesNotMatch(selectedHTML, /Taupe|Marginalia/i);
  assert.equal(h.state.calls.includes('pairing'), false);
});

test('while charging, an app path serves only the kinds this library’s purchases cover', async () => {
  const h = harness({ app: 'sepia', paywall: true });
  await h.ready;
  // A Taupe purchase for this library, presented by this Sepia tunnel: podcasts only, not books.
  cover(h, ['podcasts']);
  const refusedPage = await sepiaAuthorization(h);
  assert.equal(refusedPage.selected.status, 402);
  assert.match(refusedPage.selectedHTML, /covers podcasts, not books in Sepia/);
  // Books and podcasts: Sepia connects, and serves those two kinds only.
  cover(h, ['podcasts', 'books']);
  h.codes.set('SEPWA2', { tunnel: tunnelId, key: 'opaque-taupe-key' });
  const { client, resource, selectedHTML } = await sepiaAuthorization(h, 'SEPWA2');
  const requestId = /request=([^"&]+)/.exec(selectedHTML)?.[1];
  assert.ok(requestId, 'covered for its own kind, so the pairing goes ahead');
  h.state.approved = true;
  const redirect = new URL((await (await h.call(`/sepia/oauth/authorize/status?request=${requestId}`)).json()).redirect);
  const tokens = await (await h.call('/sepia/oauth/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'authorization_code', code: redirect.searchParams.get('code'), client_id: client.client_id,
      redirect_uri: callback, code_verifier: verifier, resource }).toString() })).json();
  h.state.tools = [{ name: 'library__status' }, { name: 'listening.podcasts__read' }, { name: 'reading.books__list' }, { name: 'reading.saved__list' }, { name: 'weather__now' }];
  const listed = await (await h.call('/sepia/mcp', h.mcp(tokens.access_token, 'tools/list'))).json();
  // Tools for no kind of the four (weather) go with the app's own kind.
  assert.deepEqual(listed.result.tools.map(tool => tool.name), ['library__status', 'listening.podcasts__read', 'reading.books__list', 'weather__now']);
  const refused = await (await h.call('/sepia/mcp', h.mcp(tokens.access_token, 'tools/call', { name: 'reading.saved__list' }))).json();
  assert.equal(refused.error.code, -32601);
  assert.equal(h.state.mcp.some(call => call.message.params?.name === 'reading.saved__list'), false);
});

test('a chat app never sees the library’s receipts, even with every kind open', async () => {
  const h = harness({ app: 'sepia' });
  await h.ready;
  const { client, resource, selectedHTML } = await sepiaAuthorization(h);
  const requestId = /request=([^"&]+)/.exec(selectedHTML)?.[1];
  h.state.approved = true;
  const redirect = new URL((await (await h.call(`/sepia/oauth/authorize/status?request=${requestId}`)).json()).redirect);
  const tokens = await (await h.call('/sepia/oauth/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'authorization_code', code: redirect.searchParams.get('code'), client_id: client.client_id,
      redirect_uri: callback, code_verifier: verifier, resource }).toString() })).json();
  h.state.tools = [{ name: 'library__status' }, { name: 'library.purchases__list' }, { name: 'reading.books__list' }];
  const listed = await (await h.call('/sepia/mcp', h.mcp(tokens.access_token, 'tools/list'))).json();
  assert.deepEqual(listed.result.tools.map(tool => tool.name), ['library__status', 'reading.books__list']);
  const refused = await (await h.call('/sepia/mcp', h.mcp(tokens.access_token, 'tools/call', { name: 'library.purchases__list' }))).json();
  assert.equal(refused.error.code, -32601);
});

/// A gateway with chat starts on, as an operator sets it.
async function startingInChats(run, setting = 'tawny') {
  globalThis.RELAY_TEST_DEFAULTS.CHAT_START_APPS = setting;
  try { return await run(); } finally { delete globalThis.RELAY_TEST_DEFAULTS.CHAT_START_APPS; }
}
const message = (method, params) => ({ method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, ...(params ? { params } : {}) }) });

async function tawnyToken(h) {
  const client = await register(h, '/tawny/oauth/register');
  const resource = `${origin}/tawny/mcp`;
  const picked = await selectedPairing(h, client.client_id, { route: 'tawny', resource });
  assert.match(picked.selectorHTML, /returns you to <b>chat\.example<\/b>/, 'the sign-in page names where it goes back to');
  const requestId = /request=([^"&]+)/.exec(picked.selectedHTML)?.[1];
  h.state.approved = true;
  const approved = await (await h.call(`/tawny/oauth/authorize/status?request=${requestId}`)).json();
  const tokens = await (await h.call('/tawny/oauth/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'authorization_code', code: new URL(approved.redirect).searchParams.get('code'), client_id: client.client_id,
      redirect_uri: callback, code_verifier: verifier, resource }).toString() })).json();
  return tokens.access_token;
}

test('starting in a chat is off unless an operator names the app, and never opens another app’s gateway', async () => {
  const h = harness({ app: 'tawny' });
  await h.ready;
  for (const setting of ['', 'taupe,sepia,fawn']) {
    await startingInChats(async () => {
      for (const path of ['/tawny/mcp', '/taupe/mcp', '/sepia/mcp', '/mcp']) assert.equal((await h.call(path, message('tools/list'))).status, 401, `${path} with "${setting}"`);
    }, setting);
  }
  await startingInChats(async () => {
    for (const path of ['/taupe/mcp', '/sepia/mcp', '/mcp']) assert.equal((await h.call(path, message('tools/list'))).status, 401, path);
  });
});

test('before signing in a chat app sees the tools and the card and can show links; every library call is a 401', async () => {
  const h = harness({ app: 'tawny' });
  await h.ready;
  await startingInChats(async () => {
    const ask = async (method, params) => (await (await h.call('/tawny/mcp', message(method, params))).json()).result;
    const hello = await ask('initialize', { protocolVersion: '2025-06-18' });
    assert.equal(hello.protocolVersion, '2025-06-18');
    assert.deepEqual(hello.capabilities.extensions['io.modelcontextprotocol/ui'].mimeTypes, ['text/html;profile=mcp-app']);
    const { tools } = await ask('tools/list');
    assert.deepEqual(tools.filter(tool => tool.securitySchemes[0].type === 'noauth').map(tool => tool.name), ['links_to_save']);
    // Claude refuses the whole connector for one name outside this.
    for (const tool of tools) assert.ok(tool.title && tool.annotations && /^[a-zA-Z0-9_-]{1,64}$/.test(tool.name), tool.name);
    // A chat app opens a new card at every call of a tool that names one.
    assert.deepEqual(tools.filter(tool => tool._meta?.ui).map(tool => tool.name), ['links_to_save']);
    const { contents } = await ask('resources/read', { uri: tools[0]._meta.ui.resourceUri });
    assert.equal(contents[0].mimeType, 'text/html;profile=mcp-app');
    assert.deepEqual(contents[0]._meta.ui.csp, { connectDomains: [], resourceDomains: [] });

    const shown = await ask('tools/call', { name: 'links_to_save', arguments: { links: [
      { url: 'https://www.example.com/a?utm_source=x&id=4', title: ' The  first ' }, { url: 'https://www.example.com/a?id=4' },
      { url: 'javascript:alert(1)' }, { url: 'https://me:pw@example.com/' }, { url: 'https://example.net/' }] } });
    assert.deepEqual(shown.structuredContent, { ok: true, tool: 'links_to_save', connected: false, left: 2, links: [
      { url: 'https://www.example.com/a?id=4', title: 'The first', site: 'example.com' }, { url: 'https://example.net/', title: 'example.net', site: 'example.net' }] });

    for (const name of ['send_links', 'reading_saved__items', 'reading.saved__capture', 'nonsense']) {
      const refused = await h.call('/tawny/mcp', message('tools/call', { name, arguments: { links: [{ url: 'https://example.com' }] } }));
      assert.equal(refused.status, 401, name);
      assert.match(refused.headers.get('www-authenticate'), /resource_metadata="https:\/\/relay\.example\/\.well-known\/oauth-protected-resource\/tawny\/mcp", error="invalid_token", scope="library"/);
    }
    const wrong = await h.call('/tawny/mcp', { ...message('tools/list'), headers: { authorization: 'Bearer mca_wrong' } });
    assert.equal(wrong.status, 401, 'a wrong key is refused, not treated as no key');
  });
  assert.equal(h.state.mcp.length, 0, 'no device was asked');
});

test('a connected chat suggests links through the device’s own search and capture, once each, and says what became of each', async () => {
  const h = harness({ app: 'tawny' });
  await h.ready;
  await startingInChats(async () => {
    const token = await tawnyToken(h);
    const calls = [];
    const reply = structuredContent => ({ result: { content: [], structuredContent } });
    const captures = { 'https://example.com/new': reply({ ok: true, result: { effect: 'proposed' } }), 'https://example.com/direct': reply({ ok: true, result: { effect: 'written' } }),
      'https://example.com/refused': reply({ ok: false, reason: 'limit' }), 'https://example.com/lost': null, 'https://example.com/readonly': { error: { code: -32602, message: 'unknown tool' } } };
    h.state.tool = params => {
      calls.push(params);
      if (params.name === 'reading.saved__items') return reply({ ok: true, result: { value: { value: { rows: params.arguments.query.search === 'example.com/have' ? [{ url: 'https://example.com/have' }] : [] } } } });
      return captures[params.arguments.url];
    };
    const links = ['new', 'direct', 'refused', 'lost', 'readonly', 'have'].map(name => ({ url: `https://example.com/${name}` }));
    const save = async (name = 'send_links') => (await (await h.call('/tawny/mcp', h.mcp(token, 'tools/call', { name, arguments: { links } }))).json()).result;
    const saved = await save();
    assert.deepEqual(saved.structuredContent.links.map(link => link.state), ['waiting', 'uncertain', 'failed', 'uncertain', 'notAllowed', 'already'], 'a chat is never told that a link is saved');
    assert.match(saved.content[0].text, /not saved yet/);
    const captured = () => calls.filter(call => call.name === 'reading.saved__capture');
    assert.equal(captured().length, 5, 'one capture a link, none for the one already there, and no retry');
    assert.ok(h.state.mcp.every(call => call.headers.authorization === 'Bearer mrg_taupe_device_key'), 'the device checks this chat’s own key');
    assert.equal(saved.structuredContent.by, 'agent', 'nothing that comes through a chat app counts as the person’s own press');
    await save();
    const ids = captured().filter(call => call.arguments.url.endsWith('/new')).map(call => [call.arguments.id, call._meta['colophon/requestId']]);
    assert.deepEqual(ids[0], ids[1], 'asking again names the same save');

    h.state.tools = [{ name: 'reading_saved__items', inputSchema: {} }, { name: 'library.purchases__list', inputSchema: {} }];
    const { tools } = (await (await h.call('/tawny/mcp', h.mcp(token, 'tools/list'))).json()).result;
    assert.deepEqual(tools.map(tool => [tool.name, Boolean(tool._meta?.ui)]), [['links_to_save', true], ['send_links', false], ['reading_saved__items', false]]);

    // The device leaves: the chat is told so in words, and the connector keeps its tools.
    const device = h.libraries.get(tunnelId);
    device.sockets.length = 0; device.tunnel.activeSocket = null;
    const away = (await (await h.call('/tawny/mcp', h.mcp(token, 'tools/call', { name: 'reading.saved__items', arguments: {} }))).json()).result;
    assert.equal(away.isError, true);
    assert.match(away.content[0].text, /Open Tawny there/);
    assert.ok((await (await h.call('/tawny/mcp', h.mcp(token, 'tools/list'))).json()).result.tools.length > 2);
    // Removed on the phone: the chat app must connect again.
    device.sockets.push(h.phone); h.state.revoked = true;
    assert.equal((await h.call('/tawny/mcp', h.mcp(token, 'tools/call', { name: 'send_links', arguments: { links } }))).status, 401);
  });
});

test('a device’s pages pass through with their errors, beside the relay’s card, and are charged like their section’s tools', async () => {
  const h = harness({ app: 'tawny' });
  await h.ready;
  const token = await tawnyToken(h);
  const ask = async (method, params) => (await h.call('/tawny/mcp', h.mcp(token, method, params))).json();
  const UI = 'io.modelcontextprotocol/ui', page = 'ui://saves/list', ours = 'ui://tawny/card.html';
  const big = 'é'.repeat(1 << 19); // 1 MiB, the longest page Colophon passes.
  h.state.hello = { capabilities: { tools: {}, resources: { subscribe: true }, extensions: { [UI]: { mimeTypes: ['text/html;profile=mcp-app'] }, other: {} } } };
  h.state.page = ({ method, params }) => method === 'resources/read'
    ? params.uri === page ? { result: { contents: [{ uri: page, text: big }] } } : { error: { code: -32002, message: 'not found' } }
    : { result: method === 'resources/list' ? { resources: [{ uri: page }, { uri: 'ui://listening.podcasts/x' }, { uri: 'ui://library.purchases/x' }, { uri: 'https://example.com/' }] } : { resourceTemplates: [] } };
  const uris = async () => (await ask('resources/list')).result.resources.map(resource => resource.uri);

  const { capabilities } = (await ask('initialize')).result;
  assert.deepEqual(capabilities, { tools: {}, resources: {}, extensions: { [UI]: { mimeTypes: ['text/html;profile=mcp-app'] } } });
  assert.deepEqual(await uris(), [page, 'ui://listening.podcasts/x']);
  assert.deepEqual((await ask('resources/templates/list')).result, { resourceTemplates: [] });
  assert.equal((await ask('resources/read', { uri: page })).result.contents[0].text, big);
  assert.deepEqual((await ask('resources/read', { uri: 'ui://saves/gone' })).error, { code: -32002, message: 'not found' });
  h.state.tools = [{ name: 'saves__show', inputSchema: {}, _meta: { ui: { resourceUri: page, visibility: ['model'] } } }];
  assert.deepEqual((await ask('tools/list')).result.tools[0]._meta, { ui: { resourceUri: page, visibility: ['model'] } });
  const asked = () => h.state.mcp.filter(call => call.message.method === 'resources/read').length;
  const before = asked();
  for (const uri of ['ui://library.purchases/x', 'https://example.com/', 'ui://', 'ui://a b/x', `ui://saves/${'x'.repeat(200)}`, 7, undefined]) {
    assert.equal((await ask('resources/read', { uri })).error.code, -32002, String(uri));
  }
  assert.equal(asked(), before, 'the device is not asked for these');

  await startingInChats(async () => {
    assert.deepEqual(await uris(), [ours, page, 'ui://listening.podcasts/x']);
    assert.equal((await ask('resources/read', { uri: ours })).result.contents[0].uri, ours);
    assert.equal((await ask('resources/read', { uri: page })).result.contents[0].text, big);
    // A device from before pages doesn't know the methods.
    h.state.page = () => ({ error: { code: -32601, message: 'unknown method' } });
    assert.deepEqual(await uris(), [ours]);
    assert.deepEqual((await ask('resources/templates/list')).result, { resourceTemplates: [] });
  });
  assert.equal((await ask('resources/list')).error.message, 'unknown method');

  // Paying for saved links opens the app's own sections, and no other app's.
  h.state.page = ({ method }) => ({ result: method === 'resources/list' ? { resources: [{ uri: page }, { uri: 'ui://listening.podcasts/x' }] } : { contents: [] } });
  h.libraries.get(tunnelId).tunnel.env.RELAY_FREE = undefined;
  cover(h, ['saved']);
  assert.deepEqual(await uris(), [page]);
  assert.equal((await ask('resources/read', { uri: 'ui://listening.podcasts/x' })).error.code, -32002);
  assert.ok((await ask('resources/read', { uri: page })).result);
});

test('without a library, links can go to the app’s own page in an address that no server is sent', async () => {
  const h = harness({ app: 'tawny' });
  await h.ready;
  const links = [{ url: 'https://example.com/a?q=1&r=%20x#part' }, { url: 'https://example.com/猫' }];
  const show = async (setting, headers) => {
    globalThis.RELAY_TEST_DEFAULTS.CHAT_ADD_PAGES = setting;
    try {
      const params = { name: 'links_to_save', arguments: { links } };
      return (await (await h.call('/tawny/mcp', headers ? h.mcp(headers, 'tools/call', params) : message('tools/call', params))).json()).result;
    } finally { delete globalThis.RELAY_TEST_DEFAULTS.CHAT_ADD_PAGES; }
  };
  await startingInChats(async () => {
    const shown = await show('sepia=https://other.example/, tawny=https://tawny.example/add/');
    assert.equal(shown.structuredContent.addPage, 'https://tawny.example/add/');
    const address = new URL(/https:\/\/tawny\.example\S+/.exec(shown.content[0].text)[0]);
    assert.equal(address.pathname + address.search, '/add/', 'the list is only after the #');
    assert.deepEqual(decodeURIComponent(address.hash.slice('#links='.length)).split('\n'), shown.structuredContent.links.map(link => link.url));
    for (const setting of [undefined, 'sepia=https://other.example/', 'tawny=http://tawny.example/', 'tawny=javascript:alert(1)', 'tawny=']) {
      const plain = await show(setting);
      assert.equal('addPage' in plain.structuredContent, false, String(setting));
      assert.match(plain.content[0].text, /Nothing is saved yet\.$/);
    }
    const connected = await show('tawny=https://tawny.example/add/', await tawnyToken(h));
    assert.equal('addPage' in connected.structuredContent, false, 'a connected library is saved to directly');
    assert.equal(h.state.mcp.length, 0, 'no device was asked');
  });
});

test('while charging, saving links needs the library’s saved links to be paid for', async () => {
  const h = harness({ app: 'tawny' });
  await h.ready;
  await startingInChats(async () => {
    const token = await tawnyToken(h);
    h.libraries.get(tunnelId).tunnel.env.RELAY_FREE = undefined;
    const link = { name: 'send_links', arguments: { links: [{ url: 'https://example.com/' }] } };
    cover(h, []);
    const unpaid = (await (await h.call('/tawny/mcp', h.mcp(token, 'tools/call', link))).json()).result;
    assert.equal(unpaid.structuredContent.reason, 'paidAccess');
    cover(h, ['books']);
    const other = await (await h.call('/tawny/mcp', h.mcp(token, 'tools/call', link))).json();
    assert.ok(other.error || other.result.isError, 'paid books do not open saved links');
    assert.equal(h.state.mcp.length, 0);
  });
});

test('at a library’s own address, one paid kind opens only its own tools and a rented home opens the rest', async () => {
  const address = `/t/${tunnelId}/mcp`;
  const token = 'mca_synthetic_own_address';
  const connect = async (app = null) => {
    const h = harness({ app });
    await h.ready;
    const library = h.libraries.get(tunnelId);
    const resource = origin + address;
    library.store.set(`access:${createHash('sha256').update(token).digest('base64url')}`, { grant: 'g1', expires: Date.now() + 60_000 });
    library.store.set('grant:g1', { token: 'mrg_taupe_device_key', suggests: true, name: 'Synthetic Chat', clientId: 'mcc_1', created: Date.now(), resource });
    h.state.tools = ['library__status', 'reading.books__list', 'reading.saved__list', 'kitchen__add', 'add_to_list', 'library.purchases__list', 'add_note', 'set_reading_state'].map(name => ({ name }));
    h.state.tool = () => ({ result: { content: [] } });
    const ask = async (method, params) => (await h.call(address, h.mcp(token, method, params))).json();
    return { h, library, ask, names: async () => (await ask('tools/list')).result.tools.map(tool => tool.name) };
  };
  const all = ['library__status', 'reading.books__list', 'reading.saved__list', 'kitchen__add', 'add_to_list'];
  const { h, library, ask, names } = await connect();
  assert.deepEqual(await names(), all, 'a relay that doesn’t charge passes everything but receipts and tools that change the library at once');
  for (const name of ['collect_link', 'add_note', 'add_highlight', 'add_book', 'add_insight', 'import_book_history', 'set_reading_state', 'set_book_plan', 'notebook_page_read']) {
    assert.match((await ask('tools/call', { name })).error.message, /not available/, name);
  }
  assert.ok(!h.state.mcp.some(call => call.message.method === 'tools/call'), 'none of them reached the device');
  const twice = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add_note","name":"reading.books__list"}}';
  assert.equal((await h.call(address, { ...h.mcp(token, 'ping'), body: twice })).status, 200);
  assert.doesNotMatch(h.state.mcp.at(-1).body, /add_note/, 'the device sees only the name that was judged');

  library.tunnel.env.RELAY_FREE = undefined;
  cover(h, ['books']);
  assert.deepEqual(await names(), ['library__status', 'reading.books__list']);
  h.state.mcp.length = 0;
  for (const name of ['reading.saved__list', 'kitchen__add', 'add_to_list']) {
    assert.match((await ask('tools/call', { name })).error.message, /covers books\. .*rented home/, name);
  }
  assert.match((await ask('tools/call', { name: 'library.purchases__list' })).error.message, /not available/);
  assert.match((await ask('tools/call', { name: 'library_purchases__list' })).error.message, /not available/);
  assert.match((await ask('tools/call')).error.message, /not available/);
  assert.equal((await ask('resources/read', { uri: 'x' })).error.code, -32002);
  assert.match((await ask('resources/read', { uri: 'ui://kitchen/board' })).error.message, /covers books\. .*rented home/);
  assert.match((await ask('resources/subscribe', { uri: 'ui://reading.books/x' })).error.message, /not available/);
  const several = await h.call(address, { ...h.mcp(token, 'ping'), body: JSON.stringify([{ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'reading.saved__list' } }]) });
  assert.equal(several.status, 400, 'a batch can’t carry a call past the check');
  assert.equal(h.state.mcp.length, 0, 'nothing refused reached the device');
  assert.ok((await ask('tools/call', { name: 'reading.books__list' })).result);
  h.state.page = () => ({ result: { resources: [{ uri: 'ui://kitchen/board' }, { uri: 'ui://reading.books/shelf' }] } });
  assert.deepEqual((await ask('resources/list')).result.resources, [{ uri: 'ui://reading.books/shelf' }], 'a page is charged like its section’s tools');

  cover(h, ['*']);
  assert.deepEqual(await names(), all, 'a rented home opens the whole library');
  assert.ok((await ask('tools/call', { name: 'add_to_list' })).result);

  const sepia = await connect('sepia');
  sepia.library.tunnel.env.RELAY_FREE = undefined;
  cover(sepia.h, ['books', 'saved']);
  assert.deepEqual(await sepia.names(), ['library__status', 'reading.books__list', 'reading.saved__list']);
});

test('an app’s own tool is charged by the library section the device’s list gives it, and can’t claim one to pay less', async t => {
  for (const address of ['/mcp', `/t/${tunnelId}/mcp`]) await t.test(address, async () => {
    const h = harness({ app: null });
    await h.ready;
    const library = h.libraries.get(tunnelId), token = 'mca_synthetic_section';
    const store = address === '/mcp' ? h.marginaliaStore : library.store;
    store.set(`access:${createHash('sha256').update(token).digest('base64url')}`, { grant: 'g1', expires: Date.now() + 60_000 });
    store.set('grant:g1', { token: 'mrg_taupe_device_key', suggests: true, name: 'Synthetic Chat', clientId: 'mcc_1', created: Date.now(), resource: origin + address, ...(address === '/mcp' ? { tunnel: tunnelId } : {}) });
    const ask = async (method, params) => (await h.call(address, h.mcp(token, method, params))).json();
    const names = async () => (await ask('tools/list')).result.tools.map(tool => tool.name);
    const opens = async name => Boolean((await ask('tools/call', { name })).result);
    const reads = async uri => Boolean((await ask('resources/read', { uri })).result);
    const tool = (name, section, page) => ({ name, _meta: { ...(section === undefined ? {} : { 'colophon/section': section }), ...(page ? { ui: { resourceUri: page } } : {}) } });
    const card = 'ui://links/card.html', shared = 'ui://links/shared.html', plain = 'ui://links/plain.html';
    const listed = [
      tool('links__send', 'reading.saved', card),
      tool('links__mixed', 'reading.saved', shared), tool('notes2__mixed', 'notes', shared),
      tool('links__plain', undefined, plain),
      // What a program could try: the section every purchase opens, receipts, one with no price, nonsense, and a new price for a name that has one.
      tool('links__free', 'library'), tool('links__free2', 'library.devices'), tool('links__receipts', 'library.purchases'), tool('links__own', 'kitchen2'),
      tool('links__odd', 'reading.saved__x'), tool('links__list', ['reading.saved']), tool('links__case', 'Reading.saved'),
      tool('listening_podcasts__read', 'reading.saved'), tool('library_purchases__list', 'reading.saved'),
    ];
    h.state.tools = listed;
    h.state.hello = { capabilities: { tools: {}, experimental: { 'colophon/section': {} } } };
    h.state.tool = () => ({ result: { content: [] } });
    h.state.page = ({ method }) => ({ result: method === 'resources/list' ? { resources: [card, shared, plain, 'ui://links/unnamed.html'].map(uri => ({ uri })) } : { contents: [] } });
    library.tunnel.env.RELAY_FREE = undefined;
    cover(h, ['saved']);

    const asked = method => h.state.mcp.filter(call => call.message.method === method).length;
    const lists = () => asked('tools/list');
    const reconnect = () => {
      const old = library.sockets.find(socket => socket === h.phone || Object.getPrototypeOf(socket) === h.phone);
      library.sockets[library.sockets.indexOf(old)] = Object.assign(Object.create(h.phone), { tunnel: library.tunnel });
      library.tunnel.activeSocket = null;
    };
    assert.equal(await opens('links__send'), true, 'before any list, the relay asks for one itself');
    assert.equal(lists(), 1);
    assert.ok(h.state.mcp.every(call => call.headers.authorization === 'Bearer mrg_taupe_device_key'), 'with this chat’s own key');
    assert.equal(await opens('links__send'), true);
    assert.deepEqual([lists(), asked('initialize')], [1, 1], 'and only once, like Colophon’s mark');
    assert.deepEqual(await names(), ['links__send', 'links__mixed']);
    for (const { name } of listed.slice(2)) assert.equal(await opens(name), false, name);
    assert.equal(await opens('links__unlisted'), false);
    assert.deepEqual((await ask('resources/list')).result.resources.map(page => page.uri), [card], 'a page costs what every tool that names it costs');
    assert.deepEqual([await reads(card), await reads(shared), await reads(plain), await reads('ui://links/unnamed.html')], [true, false, false, false]);

    // A chat app's last list counts, and a chat app can't name a section itself.
    assert.equal(Boolean((await ask('tools/call', { name: 'links__plain', _meta: { 'colophon/section': 'reading.saved' } })).result), false);
    h.state.tools = [tool('links__send', 'notes'), tool('links__plain', 'reading.saved')];
    assert.equal(await opens('links__send'), true, 'a change nobody has listed');
    await names();
    assert.deepEqual([await opens('links__send'), await opens('links__plain'), await reads(card)], [false, true, false]);

    // Only the next page of that list adds to it. Any other list replaces it.
    const pages = { undefined: { result: { tools: [tool('links__send', 'reading.saved', card)], nextCursor: '2' } }, 2: { result: { tools: [tool('notes2__send', 'notes', card)] } } };
    const inPages = h.state.listed = cursor => pages[cursor] ?? pages.undefined;
    await names();
    assert.equal(await reads(card), true);
    await ask('tools/list', { cursor: '2' });
    assert.equal(await reads(card), false, 'both pages name it, and notes aren’t paid for');
    await ask('tools/list', { cursor: 'other' });
    assert.equal(await reads(card), true);

    // Another chat app's list says nothing about this one's.
    const second = 'mca_synthetic_second';
    store.set(`access:${createHash('sha256').update(second).digest('base64url')}`, { grant: 'g2', expires: Date.now() + 60_000 });
    store.set('grant:g2', { ...store.get('grant:g1'), token: 'mrg_second_key' });
    h.state.listed = () => ({ result: { tools: [tool('links__send', 'notes', card)] } });
    await h.call(address, h.mcp(second, 'tools/list'));
    assert.equal(await reads(card), true);
    assert.equal(Boolean((await (await h.call(address, h.mcp(second, 'resources/read', { uri: card }))).json()).result), false);

    // When the device connects again nothing is known, and the relay lists for the chat app before anything else: every page.
    h.state.listed = inPages;
    reconnect();
    h.state.mcp.length = 0;
    assert.equal(await reads(card), false);
    assert.deepEqual(h.state.mcp.map(call => [call.message.method, call.message.params?.cursor]), [['initialize', undefined], ['tools/list', undefined], ['tools/list', '2']]);
    // A rented home pays for every page, but Colophon too gives it nothing before a list.
    cover(h, ['*']);
    reconnect();
    h.state.mcp.length = 0;
    assert.equal(await reads(card), true);
    assert.deepEqual(h.state.mcp.map(call => call.message.method), ['initialize', 'tools/list', 'tools/list', 'resources/read']);

    // A tool that the last list dropped is gone, whatever is paid for, and the chat app is told to list again. What is new
    // to the chat app counts too: a page only a new tool names opens, and a price that changed is asked for.
    const said = async (method, params) => (await ask(method, params)).error?.message ?? null;
    const other = 'ui://links/new.html';
    h.state.listed = () => ({ result: { tools: [tool('links__kept', 'reading.saved'), tool('links__fresh', 'reading.saved', other), tool('links__moved', 'notes')] } });
    for (const paid of ['*', 'saved']) {
      cover(h, [paid]);
      reconnect();
      h.state.mcp.length = 0;
      assert.match(await said('tools/call', { name: 'links__send' }), /tools of this library have changed\. List the tools again/, paid);
      assert.match(await said('resources/read', { uri: card }), /have changed/, paid);
      assert.deepEqual(h.state.mcp.map(call => call.message.method), ['initialize', 'tools/list'], 'nothing else reached the device');
      assert.deepEqual([await opens('links__kept'), await reads(other), await opens('links__moved')], [true, true, paid === '*']);
    }
    assert.match(await said('tools/call', { name: 'links__moved' }), /covers saved links\. .*rented home/);

    // When any part of the relay's own list fails, nothing is passed on, and the next question starts from the beginning.
    h.state.listed = cursor => cursor ? { error: { code: -32000, message: 'busy' }, result: { tools: null } } : pages.undefined;
    reconnect();
    h.state.mcp.length = 0;
    for (const [method, params] of [['tools/call', { name: 'links__send' }], ['resources/read', { uri: card }]]) assert.match(await said(method, params), /couldn’t be listed/);
    assert.deepEqual(h.state.mcp.map(call => call.message.params?.cursor ?? call.message.method), ['initialize', 'tools/list', '2', 'tools/list', '2']);

    // While a list is unanswered no page or call goes on. The answer decides, and two lists count in the order they are answered.
    const until = async done => { while (!done()) await new Promise(resolve => setImmediate(resolve)); };
    let waiting = 0; // what has asked the library for its turn
    const { inTurn } = library.tunnel;
    library.tunnel.inTurn = function (...args) { waiting++; return inTurn.apply(this, args); };
    const turn = async (...answers) => {
      const release = [], count = answers.length;
      h.state.listed = () => new Promise(resolve => { const tools = answers.shift(); release.push(() => { h.state.mcp.push({ message: { method: 'answered' } }); resolve({ result: { tools } }); }); });
      h.state.mcp.length = waiting = 0;
      const asked = [];
      for (const start of [...answers.map(() => () => ask('tools/list')), () => reads(card), () => opens('links__send')]) {
        asked.push(start());
        await until(() => waiting === asked.length);
      }
      for (let n = 0; n < count; n++) { await until(() => release.length > n); release[n](); }
      const [page, call] = (await Promise.all(asked)).slice(count);
      assert.deepEqual(h.state.mcp.slice(0, 2 * count).map(sent => sent.message.method), Array(count).fill(['tools/list', 'answered']).flat(), 'nothing overtakes a list');
      return [page, call];
    };
    const saved = [tool('links__send', 'reading.saved', card)], notes = [tool('links__send', 'notes', card)];
    h.state.listed = () => ({ result: { tools: saved } });
    await names();
    assert.deepEqual(await turn(notes), [false, false]);
    assert.deepEqual(await turn(saved), [true, true]);
    assert.deepEqual(await turn(saved, notes), [false, false]);
    assert.deepEqual(await turn(notes, saved), [true, true]);

    h.state.listed = () => ({ result: { tools: Array.from({ length: 1001 }, (_, n) => tool(`links__t${n}`, 'reading.saved', card)) } });
    await names();
    assert.equal(await reads(card), false, 'a list too long to go by');
    h.state.listed = null;

    // The section counts only while Colophon vouches for it: an answer without the mark leaves the name.
    h.state.tools = listed;
    reconnect();
    assert.deepEqual([await opens('links__send'), await reads(card)], [true, true]);
    const vouching = h.state.hello;
    for (const experimental of [undefined, {}, { 'colophon/section': true }, { 'colophon/section': null }]) {
      h.state.hello = { capabilities: { tools: {}, experimental } };
      reconnect();
      assert.deepEqual([await opens('links__send'), await reads(card), await names(), (await ask('resources/list')).result.resources], [false, false, [], []], JSON.stringify(experimental));
    }
    // A chat app's own `initialize` tells the relay too, and one that failed is asked again.
    h.state.hello = vouching;
    reconnect();
    h.state.mcp.length = 0;
    await ask('initialize', {});
    assert.equal(await opens('links__send'), true);
    assert.equal(asked('initialize'), 1);
    h.state.hello = { toJSON: () => undefined }; // an answer without a result
    reconnect();
    assert.equal(await opens('links__send'), false, 'no answer about the mark');
    h.state.hello = vouching;
    assert.equal(await opens('links__send'), true, 'that list wasn’t kept');

    cover(h, ['podcasts']);
    assert.equal(await opens('listening_podcasts__read'), true, 'a name with a price keeps it');
    cover(h, ['*']);
    for (const name of ['links__send', 'links__plain']) assert.equal(await opens(name), true, name);
    assert.equal(await opens('library_purchases__list'), false);
  });
});

test('a new app joins with one description: plain tool names count as its own data, and its hints pass through', async () => {
  relay.APP_GATEWAYS.pantry = { key: 'pantry', brand: 'Pantry', relayName: 'Ligature', devices: 'iPhone', scopes: ['library.read'], resourceName: 'Pantry', instructions: 'Synthetic.',
    tools: null, plainTools: true, kind: 'pantry', kindWords: 'groceries', namespaces: ['pantry'], place: 'Settings › Access' };
  try {
    assert.equal(relay.kindOfTool('pantry.items__list'), 'pantry');
    assert.equal(relay.kindOfTool('add_to_list'), 'other', 'a plain name is nobody’s data without its app');
    const h = harness({ app: 'pantry' });
    await h.ready;
    const client = await register(h, '/pantry/oauth/register');
    const resource = `${origin}/pantry/mcp`;
    const picked = await selectedPairing(h, client.client_id, { route: 'pantry', resource });
    assert.match(picked.selectorHTML, /In Pantry, open Settings › Access, and enter/);
    h.state.approved = true;
    const approved = await (await h.call(`/pantry/oauth/authorize/status?request=${/request=([^"&]+)/.exec(picked.selectedHTML)[1]}`)).json();
    const { access_token: token } = await (await h.call('/pantry/oauth/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'authorization_code', code: new URL(approved.redirect).searchParams.get('code'), client_id: client.client_id,
        redirect_uri: callback, code_verifier: verifier, resource }).toString() })).json();
    const annotations = { readOnlyHint: false, destructiveHint: true };
    h.state.tools = [{ name: 'throw_away', annotations }, { name: 'collect_link' }, { name: 'send_links' }, { name: 'library.purchases__list' }, { name: 'reading.books__list' }];
    const listed = async () => (await (await h.call('/pantry/mcp', h.mcp(token, 'tools/list'))).json()).result.tools;
    assert.deepEqual((await listed()).map(tool => tool.name), ['throw_away', 'reading.books__list']);
    assert.deepEqual((await listed())[0].annotations, annotations);
    h.libraries.get(tunnelId).tunnel.env.RELAY_FREE = undefined;
    cover(h, ['pantry']);
    h.libraries.get(tunnelId).store.set('check:pantry', { covered: true, until: Date.now() + 60_000 });
    assert.deepEqual((await listed()).map(tool => tool.name), ['throw_away'], 'its purchase covers its own data only');
  } finally { delete relay.APP_GATEWAYS.pantry; }
});

test('Stockpea’s plain tools are its own data, and a purchase for another app does not open them', () => {
  const app = relay.appGateway('stockpea');
  for (const name of [
    'look_in_kitchen', 'see_shopping_list', 'what_to_get_at_store', 'see_usual_purchases', 'see_receipts', 'what_can_i_cook', 'read_recipe',
    'see_week', 'add_groceries', 'update_grocery', 'remove_grocery', 'add_to_list', 'remove_from_list', 'set_in_basket', 'review_put_away',
    'put_basket_away', 'save_receipt', 'save_recipe', 'add_missing_ingredients', 'plan_meal', 'remove_planned_meal', 'undo',
    'what_to_use_first', 'take_meal_idea', 'set_staple'
  ]) assert.equal(relay.kindOfTool(name, app), 'kitchen', name);
  assert.equal(relay.kindOfTool('add_to_list', relay.appGateway('tawny')), 'other');
  assert.deepEqual(app.scopes, ['library.read', 'library.propose']);
  assert.match(relay.accessNeeded(app, { code: 'otherKind', kinds: ['podcasts'] }), /covers podcasts, not groceries in Stockpea\./);
  assert.match(relay.connectionEnded('Chat', app, '{}'), /in Stockpea: Household › Library › Access › Chat Apps\./);
});

test('any app can say what a chat sees before signing in; without a card or tools of its own, every call is a 401', async () => {
  relay.APP_GATEWAYS.pantry = { key: 'pantry', brand: 'Pantry', relayName: 'Ligature', devices: 'iPhone', scopes: ['library.read'], resourceName: 'Pantry', instructions: 'Synthetic.',
    tools: null, plainTools: true, kind: 'pantry', kindWords: 'groceries', namespaces: ['pantry'],
    start: { instructions: 'Pantry needs sign-in.', before: [{ name: 'see_shelf', title: 'See the shelf', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true }, securitySchemes: [{ type: 'noauth' }] }] } };
  try {
    const h = harness({ app: 'pantry' });
    await h.ready;
    assert.equal((await h.call('/pantry/mcp', message('tools/list'))).status, 401, 'off until an operator names it');
    await startingInChats(async () => {
      const ask = async (method, params) => (await (await h.call('/pantry/mcp', message(method, params))).json()).result;
      const hello = await ask('initialize', {});
      assert.deepEqual([hello.serverInfo.title, hello.instructions, hello.capabilities], ['Pantry', 'Pantry needs sign-in.', { tools: {} }]);
      const { tools } = await ask('tools/list');
      assert.deepEqual(tools.map(tool => [tool.name, tool.securitySchemes[0].type]), [['see_shelf', 'oauth2']], 'an entry cannot open a device tool without sign-in');
      assert.deepEqual((await ask('resources/list')).resources, []);
      for (const name of ['see_shelf', 'links_to_save', 'send_links']) {
        assert.equal((await h.call('/pantry/mcp', message('tools/call', { name, arguments: { links: [{ url: 'https://example.com' }] } }))).status, 401, name);
      }
      assert.equal((await h.call('/tawny/mcp', message('tools/list'))).status, 401, 'another app stays off');
    }, 'pantry');
    assert.equal(h.state.mcp.length, 0);
  } finally { delete relay.APP_GATEWAYS.pantry; }
});

test('a charging relay has no Stockpea gateway while the checker does not know its kind; a development relay has one', async () => {
  const paths = ['/stockpea/mcp', '/.well-known/oauth-protected-resource/stockpea/mcp', '/.well-known/oauth-authorization-server/stockpea'];
  const status = async h => Promise.all(paths.map(async path => (await h.call(path, path.endsWith('stockpea/mcp') && path.startsWith('/stockpea') ? message('tools/list') : {})).status));
  const free = harness({ app: 'stockpea' });
  await free.ready;
  assert.deepEqual(await status(free), [401, 200, 200]);
  assert.equal(await free.libraries.get(tunnelId).tunnel.appName(), 'stockpea');
  assert.equal(relay.servedApp('stockpea', {}), null, 'charging is the default');
  assert.equal(relay.servedApp('tawny', {}).key, 'tawny');
  const defaults = globalThis.RELAY_TEST_DEFAULTS, was = defaults.RELAY_FREE;
  defaults.RELAY_FREE = undefined;
  try { assert.deepEqual(await status(free), [404, 404, 404]); } finally { defaults.RELAY_FREE = was; }
});

test('Stockpea shows five of its tools before sign-in, and calling any of them asks the person to connect', async () => {
  const h = harness({ app: 'stockpea' });
  await h.ready;
  await startingInChats(async () => {
    const { tools } = (await (await h.call('/stockpea/mcp', message('tools/list'))).json()).result;
    assert.deepEqual(tools.map(tool => tool.name), ['look_in_kitchen', 'see_shopping_list', 'what_to_get_at_store', 'add_to_list', 'save_receipt']);
    for (const tool of tools) {
      assert.ok(tool.title && tool.description && tool.inputSchema.type === 'object' && typeof tool.annotations.readOnlyHint === 'boolean', tool.name);
      assert.equal(tool.securitySchemes[0].type, 'oauth2', tool.name);
      assert.equal((await h.call('/stockpea/mcp', message('tools/call', { name: tool.name, arguments: {} }))).status, 401, tool.name);
    }
  }, 'stockpea');
  assert.equal(h.state.mcp.length, 0, 'no device was asked');
});
