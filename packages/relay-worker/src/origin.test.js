import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

// Settings like a deployment that serves Taupe and an older reader app: one origin, two wake topics, Taupe on scoped keys.
globalThis.RELAY_TEST_DEFAULTS = { RELAY_ORIGIN: 'https://relay.example', RELAY_FREE: 'development', APNS_TOPICS: 'org.marginalia.reader,org.luff.taupe', APNS_SCOPED_TOPICS: 'org.luff.taupe' };

globalThis.WebSocketRequestResponsePair = class {};
const source = await readFile(new URL('./index.ts', import.meta.url), 'utf8');
const moduleSource = ts.transpile(source.replace(
  "import { DurableObject } from 'cloudflare:workers';",
  'class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = new Proxy(env ?? {}, { get: (target, name) => name in target ? target[name] : globalThis.RELAY_TEST_DEFAULTS[name] }); } }',
), { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 });
const loaded = await import(`data:text/javascript;base64,${Buffer.from(moduleSource).toString('base64')}`);
const relay = { ...loaded, default: { fetch: (request, env) => loaded.default.fetch(request, { ...globalThis.RELAY_TEST_DEFAULTS, ...env }) } };
const origin = 'https://relay-staging.example';
const production = 'https://relay.example';
const tunnelId = 'd'.repeat(32);
const callback = 'https://chat.example/callback';
const verifier = 'v'.repeat(64);
const challenge = createHash('sha256').update(verifier).digest('base64url');

function context() {
  const values = new Map();
  const storage = {
    get: async key => values.get(key),
    put: async (key, value) => { values.set(key, value); },
    delete: async keys => { for (const key of [keys].flat()) values.delete(key); },
    list: async ({ prefix }) => new Map([...values].filter(([key]) => key.startsWith(prefix))),
    transaction: async action => action(storage),
  };
  return { storage, getWebSockets: () => [], setWebSocketAutoResponse() {} };
}

function harness(app = null) {
  const env = { RELAY_ORIGIN: origin };
  const tunnel = new relay.Tunnel(context(), env);
  const gateway = new relay.Gateway(context(), env);
  const taupeGateway = new relay.TaupeGateway(context(), env);
  Object.assign(env, {
    TUNNELS: { idFromName: name => name, get: () => tunnel },
    GATEWAY: { idFromName: name => name, get: () => gateway },
    TAUPE_GATEWAY: { idFromName: name => name, get: () => taupeGateway },
    CODES: { idFromName: name => name, get: () => ({ spend: async () => ({ tunnel: tunnelId, key: 'opaque-key' }) }) },
  });
  tunnel.appName = async () => app;
  for (const object of [tunnel, gateway, taupeGateway]) {
    object.chatAvailable = async () => true;
    object.chatPaywalled = async () => false;
    object.sealedCall = async method => ({ status: 200, body: JSON.stringify(method === 'POST'
      ? { id: 'pair-1', code: '123-456', secret: 'pair-secret' }
      : { state: 'approved', token: 'mrg_device-key' }) });
  }
  const call = (path, init) => relay.default.fetch(new Request(origin + path, init), env);
  return { env, tunnel, gateway, taupeGateway, call };
}

test('staging discovery, pages and pairing-code addresses use configured origin', async () => {
  const h = harness();
  for (const [tunnel, base] of [[undefined, ''], [undefined, '/taupe'], [tunnelId, '']]) {
    const suffix = tunnel ? `/t/${tunnel}` : base;
    const issuer = origin + suffix;
    const auth = relay.authorizationServerMetadata(origin, tunnel, base);
    assert.equal(auth.issuer, issuer);
    for (const [field, path] of [['authorization_endpoint', 'authorize'], ['token_endpoint', 'token'],
      ['registration_endpoint', 'register'], ['revocation_endpoint', 'revoke']]) {
      assert.equal(auth[field], `${issuer}/oauth/${path}`);
    }
    const resource = relay.protectedResourceMetadata(origin, tunnel, base);
    assert.equal(resource.resource, issuer + '/mcp');
    assert.deepEqual(resource.authorization_servers, [issuer]);
    const authResponse = await h.call(`/.well-known/oauth-authorization-server${suffix}`);
    assert.equal(authResponse.status, 200);
    assert.deepEqual(await authResponse.json(), auth);
    const resourceResponse = await h.call(`/.well-known/oauth-protected-resource${suffix}/mcp`);
    assert.equal(resourceResponse.status, 200);
    assert.deepEqual(await resourceResponse.json(), resource);
  }
  const page = await (await h.call('/marginalia')).text();
  assert.ok(page.includes(origin + '/mcp'));
  assert.ok(!page.includes(production));
  const pairing = await (await h.call('/v1/codes/ABC234', { method: 'POST' })).json();
  assert.equal(pairing.address, `${origin}/t/${tunnelId}#k=opaque-key`);
});

test('edge and Durable Object bearer challenges advertise staging metadata for every MCP surface', async () => {
  const h = harness();
  for (const [path, object] of [['/mcp', h.gateway], ['/taupe/mcp', h.taupeGateway], [`/t/${tunnelId}/mcp`, h.tunnel]]) {
    for (const response of [await h.call(path, { method: 'POST', body: '{}' }),
      await object.fetch(new Request(origin + path, { method: 'POST', body: '{}' }))]) {
      assert.equal(response.status, 401);
      assert.ok(response.headers.get('www-authenticate').includes(`${origin}/.well-known/oauth-protected-resource${path}`));
      assert.ok(!response.headers.get('www-authenticate').includes(production));
    }
  }
});

for (const base of ['', '/taupe']) {
  test(`staging ${base || 'root'} OAuth enforces selector origin and resource, then returns staging issuer`, async () => {
    const h = harness(base ? 'taupe' : null);
    const registration = await h.call(base + '/oauth/register', { method: 'POST',
      body: JSON.stringify({ client_name: 'Synthetic Chat', redirect_uris: [callback] }) });
    assert.equal(registration.status, 201);
    const { client_id: clientId } = await registration.json();
    const query = new URLSearchParams({ response_type: 'code', client_id: clientId, redirect_uri: callback,
      code_challenge: challenge, code_challenge_method: 'S256', resource: origin + base + '/mcp', state: 'staging-state' });
    const wrongResource = new URLSearchParams(query);
    wrongResource.set('resource', production + base + '/mcp');
    const rejected = await h.call(`${base}/oauth/authorize?${wrongResource}`);
    assert.equal(rejected.status, 302);
    assert.equal(new URL(rejected.headers.get('location')).searchParams.get('error'), 'invalid_target');
    const selector = await h.call(`${base}/oauth/authorize?${query}`);
    const nonce = /name="request" value="([^"]+)"/.exec(await selector.text())?.[1];
    assert.ok(nonce);
    const select = (requestOrigin, connector) => h.call(base + '/oauth/authorize', { method: 'POST',
      headers: { origin: requestOrigin, 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ request: nonce, connector }).toString() });
    assert.equal((await select(production, `${origin}/t/${tunnelId}/mcp`)).status, 403);
    assert.equal((await select(origin, `${production}/t/${tunnelId}/mcp`)).status, 400);
    const selected = await select(origin, `${origin}/t/${tunnelId}/mcp`);
    assert.equal(selected.status, 200);
    const requestId = /request=([^"&]+)/.exec(await selected.text())?.[1];
    assert.ok(requestId);
    const approved = await (await h.call(`${base}/oauth/authorize/status?request=${requestId}`)).json();
    const redirect = new URL(approved.redirect);
    assert.equal(redirect.searchParams.get('iss'), origin + base);
    assert.equal(redirect.searchParams.get('state'), 'staging-state');
    const exchange = resource => h.call(base + '/oauth/token', { method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'authorization_code', code: redirect.searchParams.get('code'),
        client_id: clientId, redirect_uri: callback, code_verifier: verifier, resource }).toString() });
    assert.equal((await exchange(production + base + '/mcp')).status, 400);
    const tokens = await exchange(origin + base + '/mcp');
    assert.equal(tokens.status, 200);
    assert.ok((await tokens.json()).access_token);
  });
}
