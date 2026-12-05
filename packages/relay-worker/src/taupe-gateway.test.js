import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

// Settings like a deployment that serves Taupe and an older reader app: one origin, two wake topics, Taupe on scoped keys.
globalThis.RELAY_TEST_DEFAULTS = { RELAY_ORIGIN: 'https://relay.example', APNS_TOPICS: 'org.marginalia.reader,org.luff.taupe', APNS_SCOPED_TOPICS: 'org.luff.taupe' };
import { openRequest, privateKeyFromRaw, rawPublicKey, b64url } from '../../marginalia-connect/src/sealed.mjs';

globalThis.WebSocketRequestResponsePair = class {
  constructor(request, response) { this.request = request; this.response = response; }
};

const source = await readFile(new URL('./index.ts', import.meta.url), 'utf8');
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
      reply = { status: 200, body: JSON.stringify({ id: 'pair-1', code: '482-916', secret: 'pair-secret' }) };
    } else if (method === 'GET' && path === '/api/v1/pairings/pair-1') {
      assert.equal(headers['x-pairing-secret'], 'pair-secret');
      reply = { status: 200, body: JSON.stringify(state.approved
        ? { state: 'approved', token: 'mrg_taupe_device_key' }
        : { state: state.revoked ? 'denied' : 'pending' }) };
    } else if (path === '/mcp') {
      const message = JSON.parse(body);
      state.mcp.push({ headers, message });
      if (state.revoked) reply = { status: 401, body: JSON.stringify({ error: { code: 'unauthorized' } }) };
      else if (message.method === 'tools/list' && state.tools) reply = { status: 200, body: JSON.stringify({ jsonrpc: '2.0', id: message.id, result: { tools: state.tools } }) };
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
  const tunnel = new relay.Tunnel(ctx, { TUNNEL_PAYWALL: paywall ? 'on' : undefined });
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

test('Taupe universal OAuth completes DCR, code selection, device approval, token exchange and curated read-only MCP', async () => {
  const h = harness();
  await h.ready;
  const client = await register(h);
  const { tokens, picked } = await finishAuthorization(h, client.client_id);
  assert.match(picked.selectorHTML, /Taupe Tunnel/);
  assert.match(picked.selectorHTML, /Settings/);
  assert.match(picked.selectorHTML, /Agents/);
  assert.match(picked.selectorHTML, /Connect a Chat App/);
  assert.match(picked.selectorHTML, /action="\/taupe\/oauth\/authorize"/);
  assert.match(picked.selectedHTML, /Taupe/);
  assert.match(picked.selectedHTML, /Taupe Tunnel/);
  assert.doesNotMatch(picked.selectorHTML, /Marginalia/i);
  assert.doesNotMatch(picked.selectedHTML, /Marginalia/i);
  assert.match(picked.selectedHTML, /\/taupe\/oauth\/authorize\/status\?request=/);
  assert.equal(h.state.pairing.client.includes('Taupe Tunnel'), true);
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
  assert.match(taupe.selectedHTML, /That code is for another app/);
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
  assert.match(errorHTML, /That code is for another app/);
  assert.equal(marginaliaHarness.codes.has(marginaliaCode), false, 'Marginalia spends a code before refusing a Taupe library');
  assert.equal(marginaliaHarness.state.calls.includes('pairing'), false);
});

test('Taupe paywall returns 402 on authorization and MCP without an entitlement', async () => {
  const h = harness({ paywall: true });
  await h.ready;
  const client = await register(h);
  const selected = await selectedPairing(h, client.client_id);
  assert.equal(selected.selected.status, 402);
  assert.match(selected.selectedHTML, /This library needs Taupe Tunnel/);

  const digest = async value => createHash('sha256').update(value).digest('base64url');
  const grant = 'synthetic-grant';
  const accessToken = 'mca_synthetic_without_entitlement';
  h.store.set(`grant:${grant}`, { token: 'mrg_taupe_device_key', clientId: client.client_id, name: 'Synthetic Chat', created: Date.now(),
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

test('Taupe admission rejects an unread stalled body before forwarding and rate-limits the address', async () => {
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
  h.libraries.get(tunnelId).store.set('entitlement', { expires: Date.now() + 60_000 });
  const client = await register(h);
  const { tokens } = await finishAuthorization(h, client.client_id);
  const allowed = await h.call('/taupe/mcp', h.mcp(tokens.access_token, 'tools/list'));
  assert.equal(allowed.status, 200);
  const deviceCallsBeforeExpiry = h.state.mcp.length;

  h.libraries.get(tunnelId).store.set('entitlement', { expires: Date.now() - 1 });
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
  assert.match(selectorHTML, /In Sepia, open Settings › Access › Chat Apps/);
  assert.match(selectorHTML, /action="\/sepia\/oauth\/authorize"/);
  assert.match(selectedHTML, /Allow Synthetic Chat in Sepia/);
  assert.doesNotMatch(selectorHTML + selectedHTML, /Taupe|Marginalia/i);
  assert.deepEqual(h.state.pairing.scopes, ['library.read', 'library.propose']);
  assert.match(h.state.pairing.client, /Ligature/);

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
  assert.match(selectedHTML, /That code is for another app/);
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

test('a library keeps the first app that named it', async () => {
  const h = harness({ app: 'sepia' });
  await h.ready;
  await h.libraries.get(tunnelId).tunnel.webSocketMessage(h.phone, JSON.stringify({ type: 'ready', app: 'taupe', key: b64url(rawPublicKey(privateKeyFromRaw(Buffer.alloc(32, 19)))) }));
  assert.equal(await h.libraries.get(tunnelId).tunnel.appName(), 'sepia');
});

test('Sepia is paid too: with the paywall on and no purchase, chat apps get a Sepia subscription page', async () => {
  const h = harness({ app: 'sepia', paywall: true });
  await h.ready;
  const { selected, selectedHTML } = await sepiaAuthorization(h);
  assert.equal(selected.status, 402);
  assert.match(selectedHTML, /This library needs a Sepia subscription/);
  assert.doesNotMatch(selectedHTML, /Taupe|Marginalia/i);
  assert.equal(h.state.calls.includes('pairing'), false);
});

test('purchase rules: Taupe built in, other apps only once the operator names their purchases', () => {
  assert.equal(relay.purchaseRules({}, 'taupe').bundleId, 'org.luff.taupe');
  assert.equal(relay.purchaseRules({}, 'sepia'), null);
  const settings = { APP_PURCHASES: JSON.stringify({ sepia: { bundleId: 'org.example.sepia', products: ['org.example.sepia.pro.'] } }) };
  assert.deepEqual(relay.purchaseRules(settings, 'sepia').products, ['org.example.sepia.pro.']);
  assert.equal(relay.purchaseRules({ APP_PURCHASES: '{bad' }, 'sepia'), null);
  const payload = { bundleId: 'org.example.sepia', productId: 'org.example.sepia.pro.yearly', expiresDate: Date.now() + 60_000,
    originalTransactionId: 'o1', transactionId: 't1', purchaseDate: Date.now(), environment: 'Sandbox' };
  const rules = relay.purchaseRules(settings, 'sepia');
  const granted = relay.tunnelEntitlement(payload, Date.now(), undefined, { ...rules, subscription: rules.app.subscription });
  assert.equal(granted.product, 'org.example.sepia.pro.yearly');
  assert.match(relay.tunnelEntitlement(payload).reason, /another app/);
});

test('while charging, an app path serves only the kinds this library’s purchases cover', async () => {
  const h = harness({ app: 'sepia', paywall: true });
  await h.ready;
  // A Taupe purchase for this library, presented by this Sepia tunnel: podcasts only.
  h.libraries.get(tunnelId).store.set('coverage', { podcasts: { expires: Date.now() + 60_000, product: 'org.luff.taupe.tunnel.yearly' } });
  const { client, resource, selectedHTML } = await sepiaAuthorization(h);
  const requestId = /request=([^"&]+)/.exec(selectedHTML)?.[1];
  assert.ok(requestId, 'covered for one kind, so the pairing goes ahead');
  h.state.approved = true;
  const redirect = new URL((await (await h.call(`/sepia/oauth/authorize/status?request=${requestId}`)).json()).redirect);
  const tokens = await (await h.call('/sepia/oauth/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'authorization_code', code: redirect.searchParams.get('code'), client_id: client.client_id,
      redirect_uri: callback, code_verifier: verifier, resource }).toString() })).json();
  h.state.tools = [{ name: 'library__status' }, { name: 'listening.podcasts__read' }, { name: 'reading.books__list' }, { name: 'weather__now' }];
  const listed = await (await h.call('/sepia/mcp', h.mcp(tokens.access_token, 'tools/list'))).json();
  assert.deepEqual(listed.result.tools.map(tool => tool.name), ['library__status', 'listening.podcasts__read']);
  const refused = await (await h.call('/sepia/mcp', h.mcp(tokens.access_token, 'tools/call', { name: 'reading.books__list' }))).json();
  assert.equal(refused.error.code, -32601);
  assert.equal(h.state.mcp.some(call => call.message.params?.name === 'reading.books__list'), false);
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
