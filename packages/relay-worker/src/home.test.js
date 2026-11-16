import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

globalThis.WebSocketRequestResponsePair = class {
  constructor(request, response) { this.request = request; this.response = response; }
};

// Same harness as door.test.js: the real module, with only its Durable Object base substituted.
const source = await readFile(new URL('./index.ts', import.meta.url), 'utf8');
const moduleSource = ts.transpile(source.replace(
  "import { DurableObject } from 'cloudflare:workers';",
  'class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }',
), { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 });
const relay = await import(`data:text/javascript;base64,${Buffer.from(moduleSource).toString('base64')}`);

const ORIGIN = 'https://relay.example';
const HOME = 'https://home.example';
const SLOT = 'abcd1234wxyz';
const UNKNOWN = '{"error":{"code":"not_found","message":"Unknown route."}}';

/// A Gateway whose storage records any touch at all, so tests can prove the home route never stores.
function makeRig(extraEnv = {}, { home = true } = {}) {
  const touched = [];
  const names = [];
  const instances = {};
  const ctx = {
    getWebSockets: () => [],
    setWebSocketAutoResponse: () => {},
    storage: new Proxy({}, { get: (_, name) => { touched.push(name); return async () => undefined; } }),
  };
  const env = { RELAY_ORIGIN: ORIGIN, ...(home ? { HOME_UPSTREAM: HOME } : {}), ...extraEnv };
  env.GATEWAY = {
    idFromName: name => { names.push(name); return name; },
    get: id => (instances[id] ??= new relay.Gateway(ctx, env)),
  };
  const calls = [];
  const state = { reply: () => new Response('ok', { status: 200, headers: { 'content-type': 'text/plain' } }) };
  const fetchImpl = async (url, init) => { calls.push({ url, init }); return state.reply(url, init); };
  return { env, touched, names, calls, state, seams: { fetchImpl } };
}

const config = (rig) => relay.homeConfig(rig.env, ORIGIN);
const send = (rig, path, init = {}) => relay.handleHome(new Request(`${ORIGIN}${path}`, init), rig.env, config(rig), rig.seams);
/// A request whose url is exactly as given, for text a real Request would already have cleaned up.
const raw = (url, method = 'GET', headers = {}) => ({ url, method, headers: new Headers(headers), body: null });
const sendRaw = (rig, url, method) => relay.handleHome(raw(url, method), rig.env, config(rig), rig.seams);
const route = (env, path, init) => relay.default.fetch(new Request(`${ORIGIN}${path}`, init), env);
const target = async (path, init) => { const rig = makeRig(); const reply = await send(rig, path, init); return { rig, reply, url: rig.calls[0]?.url }; };
const ours = reply => { assert.equal(reply.headers.get('x-ligature'), '1'); assert.equal(reply.headers.get('cache-control'), 'no-store'); };

// MARK: off

test('home off: /home/... answers exactly the unknown-route response', async () => {
  const { env } = makeRig({}, { home: false });
  const unknown = await route(env, '/nowhere', { method: 'POST', body: '{}' });
  assert.equal(unknown.status, 404);
  const expected = { status: 404, headers: [...unknown.headers], body: await unknown.text() };
  assert.equal(expected.body, UNKNOWN);
  for (const [path, method] of [[`/home/${SLOT}`, 'GET'], [`/home/${SLOT}/a/b?c=1`, 'POST'], ['/home/x', 'GET'], ['/home/', 'GET']]) {
    const reply = await route(env, path, { method, body: method === 'POST' ? '{}' : undefined });
    assert.deepEqual({ status: reply.status, headers: [...reply.headers], body: await reply.text() }, expected, `${method} ${path}`);
  }
  assert.equal((await route(env, `/home/${SLOT}`, { method: 'OPTIONS' })).status, 204);
});

const offCases = {
  unset: { HOME_UPSTREAM: undefined },
  'not a url': { HOME_UPSTREAM: 'home' },
  empty: { HOME_UPSTREAM: '' },
  'plain http': { HOME_UPSTREAM: 'http://home.example' },
  'with a query': { HOME_UPSTREAM: `${HOME}/x?a=1` },
  'with an empty query': { HOME_UPSTREAM: `${HOME}/x?` },
  'with a fragment': { HOME_UPSTREAM: `${HOME}/x#y` },
  'with credentials': { HOME_UPSTREAM: 'https://u:p@home.example' },
  'with a user only': { HOME_UPSTREAM: 'https://u@home.example' },
  'same origin': { HOME_UPSTREAM: `${ORIGIN}/other` },
  'a number': { HOME_UPSTREAM: 5 },
  'an array': { HOME_UPSTREAM: [HOME] },
  'an object': { HOME_UPSTREAM: { href: HOME } },
  'a boolean': { HOME_UPSTREAM: true },
  'another scheme': { HOME_UPSTREAM: 'ftp://home.example' },
};
for (const [name, change] of Object.entries(offCases)) {
  test(`home off: ${name}`, async () => {
    const rig = makeRig(change);
    assert.equal(config(rig), null);
    const reply = await route(rig.env, `/home/${SLOT}/a`, { method: 'GET' });
    assert.equal(reply.status, 404);
    assert.equal(await reply.text(), UNKNOWN);
    assert.equal(rig.calls.length, 0);
  });
}

test('home on: config shape, path allowed, trailing slash stripped, door independent', () => {
  const on = value => relay.homeConfig({ HOME_UPSTREAM: value }, ORIGIN);
  assert.deepEqual(on(HOME), { upstream: HOME, perMinute: 3000 });
  assert.deepEqual(on(`${HOME}/`), { upstream: HOME, perMinute: 3000 });
  assert.deepEqual(on(`${HOME}/v1/`), { upstream: `${HOME}/v1`, perMinute: 3000 });
  assert.deepEqual(on(`${HOME}/v1`), { upstream: `${HOME}/v1`, perMinute: 3000 });
  assert.equal(relay.doorConfig({ HOME_UPSTREAM: HOME }, ORIGIN), null);
});

// MARK: methods

for (const method of ['GET', 'HEAD', 'PUT', 'POST', 'DELETE']) {
  test(`${method} is forwarded`, async () => {
    const rig = makeRig();
    const reply = await send(rig, `/home/${SLOT}/x`, { method, body: ['PUT', 'POST'].includes(method) ? 'hello' : undefined });
    assert.equal(reply.status, 200);
    assert.equal(rig.calls.length, 1);
    assert.equal(rig.calls[0].init.method, method);
    assert.equal(rig.calls[0].url, `${HOME}/${SLOT}/x`);
    assert.equal(reply.headers.get('x-ligature'), null);
  });
}

test('other methods answer 405 with allow, through default.fetch too', async () => {
  const rig = makeRig();
  for (const method of ['PATCH', 'TRACE', 'PROPFIND']) {
    const reply = method === 'TRACE' ? await sendRaw(rig, `${ORIGIN}/home/${SLOT}`, method) : await route(rig.env, `/home/${SLOT}`, { method });
    assert.equal(reply.status, 405, method);
    assert.equal(reply.headers.get('allow'), 'GET, HEAD, PUT, POST, DELETE');
    ours(reply);
  }
  assert.equal(rig.calls.length, 0);
});

// MARK: slot

for (const [name, slot] of [['too short', 'abcd123'], ['too long', 'a'.repeat(65)], ['uppercase', 'abcd1234WXYZ'], ['punctuation', 'abcd-1234'], ['underscore', 'abcd_1234'], ['encoded', 'abcd%311234'], ['dot', 'abcd.1234']]) {
  test(`slot ${name} answers 404 and forwards nothing`, async () => {
    const rig = makeRig();
    const reply = await send(rig, `/home/${slot}/x`);
    assert.equal(reply.status, 404);
    assert.equal(await reply.text(), UNKNOWN);
    ours(reply);
    assert.equal(rig.calls.length, 0);
  });
}

test('slot bounds 8 and 64 are accepted', async () => {
  for (const slot of ['a1b2c3d4', 'z'.repeat(64), '12345678']) {
    const { reply, url } = await target(`/home/${slot}`);
    assert.equal(reply.status, 200);
    assert.equal(url, `${HOME}/${slot}`);
  }
});

// MARK: target

const urlCases = [
  [`/home/${SLOT}`, `${HOME}/${SLOT}`],
  [`/home/${SLOT}?a=1`, `${HOME}/${SLOT}?a=1`],
  [`/home/${SLOT}?`, `${HOME}/${SLOT}?`],
  [`/home/${SLOT}/`, `${HOME}/${SLOT}/`],
  [`/home/${SLOT}/?x=%20`, `${HOME}/${SLOT}/?x=%20`],
  [`/home/${SLOT}/a/b/c`, `${HOME}/${SLOT}/a/b/c`],
  [`/home/${SLOT}/a/b/`, `${HOME}/${SLOT}/a/b/`],
  [`/home/${SLOT}/a%20b/%41%e2%82%ac/%25`, `${HOME}/${SLOT}/a%20b/%41%e2%82%ac/%25`],
  [`/home/${SLOT}/a+b/c%2bd`, `${HOME}/${SLOT}/a+b/c%2bd`],
  [`/home/${SLOT}/x?a=b+c&a=%2B&&=&z&%7a=1`, `${HOME}/${SLOT}/x?a=b+c&a=%2B&&=&z&%7a=1`],
  [`/home/${SLOT}/x?q=a/../b&s=%5c&t=%2f`, `${HOME}/${SLOT}/x?q=a/../b&s=%5c&t=%2f`],
  [`/home/${SLOT}/x?a=1?b=2`, `${HOME}/${SLOT}/x?a=1?b=2`],
  [`/home/${SLOT}/..hidden/.dotfile/a.b`, `${HOME}/${SLOT}/..hidden/.dotfile/a.b`],
  [`/home/${SLOT}/%2e%2ex`, `${HOME}/${SLOT}/%2e%2ex`],
];
for (const [path, expected] of urlCases) {
  test(`upstream url for ${path}`, async () => {
    const { reply, url } = await target(path);
    assert.equal(reply.status, 200);
    assert.equal(url, expected);
  });
}

test('upstream with a path gets the slot after it', async () => {
  const rig = makeRig({ HOME_UPSTREAM: `${HOME}/base/` });
  await send(rig, `/home/${SLOT}/a?b=1`);
  assert.equal(rig.calls[0].url, `${HOME}/base/${SLOT}/a?b=1`);
});

test('the url is built from request.url text as given', async () => {
  const rig = makeRig();
  const reply = await sendRaw(rig, `${ORIGIN}/home/${SLOT}/%E2%82%AC/Caf%c3%A9?x=%7e`, 'GET');
  assert.equal(reply.status, 200);
  assert.equal(rig.calls[0].url, `${HOME}/${SLOT}/%E2%82%AC/Caf%c3%A9?x=%7e`);
});

// MARK: refusals

const refusals = [
  ['dot segment', '/./x'], ['double dot', '/../x'], ['dots in the middle', '/a/./b'], ['double dots in the middle', '/a/../b'],
  ['ending in a dot', '/a/.'], ['ending in double dots', '/a/..'], ['only a dot', '/.'], ['only double dots', '/..'],
  ['encoded dot', '/%2e/x'], ['encoded double dot', '/%2E%2e/x'], ['mixed dot', '/.%2e/x'], ['mixed dot, other order', '/%2E./x'],
  ['encoded dot at the end', '/a/%2E'], ['encoded double dot at the end', '/a/%2e%2E'],
  ['empty segment', '//x'], ['empty segment in the middle', '/a//b'], ['empty segment at the end', '/a//'], ['backslash', '/a\\b'],
  ['encoded backslash', '/a%5Cb'], ['lower-case encoded backslash', '/a%5cb'], ['fragment', '/a#b'], ['fragment after the query', '/a?b=1#c'],
  ['fragment right after the slot', '#x'],
];
for (const [name, tail] of refusals) {
  test(`refused with 400, nothing forwarded: ${name}`, async () => {
    const rig = makeRig();
    const reply = await sendRaw(rig, `${ORIGIN}/home/${SLOT}${tail}`, 'GET');
    assert.equal(reply.status, 400);
    ours(reply);
    assert.equal(rig.calls.length, 0);
    assert.deepEqual(rig.names, []);
  });
}

test('a real Request with a dot segment never reaches the home as one', async () => {
  const rig = makeRig();
  await send(rig, `/home/${SLOT}/a/../b`);
  // Request resolves the dots before the Worker sees them; what is forwarded is the resolved path.
  assert.equal(rig.calls.length, 1);
  assert.equal(rig.calls[0].url, `${HOME}/${SLOT}/b`);
});

const PLAIN = "-._~!$&()*+,;=:@";
const refusedChars = ["'", '"', '<', '>', '`', '{', '}', '|', '^', ' ', '[', ']', '\x01', '\x1f', '\x7f', 'é', '€'];

test('allowed characters are forwarded exactly and fetch would not re-encode them', async () => {
  const allowedPaths = [`/a${PLAIN}b`, '/AZaz09', '/%41%7e%2E%2e%e2%82%ac%25%20x', '/a/b/c/', `/${PLAIN}`];
  const allowedQueries = ['', '?', `?${PLAIN}`, `?a=${PLAIN}/?x`, '?%41=%7e&b=%2F%00', '?k=v?w', '?/?/'];
  for (const path of allowedPaths) {
    for (const query of allowedQueries) {
      if (path === '/%41%7e%2E%2e%e2%82%ac%25%20x' && query === '') continue;
      const rig = makeRig();
      const reply = await sendRaw(rig, `${ORIGIN}/home/${SLOT}${path}${query}`, 'GET');
      assert.equal(reply.status, 200, `${path}${query}`);
      const forwarded = rig.calls[0].url;
      assert.equal(forwarded, `${HOME}/${SLOT}${path}${query}`);
      assert.equal(new URL(forwarded).href, forwarded, `${path}${query}`);
    }
  }
});

for (const char of refusedChars) {
  for (const place of ['path', 'query']) {
    test(`refused with 400: ${JSON.stringify(char)} in the ${place}`, async () => {
      const rig = makeRig();
      const tail = place === 'path' ? `/a${char}b` : `/a?x=1${char}2`;
      const reply = await sendRaw(rig, `${ORIGIN}/home/${SLOT}${tail}`, 'GET');
      assert.equal(reply.status, 400);
      ours(reply);
      assert.equal(rig.calls.length, 0);
    });
  }
}

for (const bad of ['%', '%a', '%4', '%zz', '%g1', 'ab%', '%%41', '%a%41']) {
  for (const place of ['path', 'query']) {
    test(`refused with 400: bad escape ${bad} in the ${place}`, async () => {
      const rig = makeRig();
      const reply = await sendRaw(rig, `${ORIGIN}/home/${SLOT}${place === 'path' ? `/a${bad}` : `/a?x=${bad}`}`, 'GET');
      assert.equal(reply.status, 400);
      assert.equal(rig.calls.length, 0);
    });
  }
}

for (const bad of ['%2f', '%2F', '%00', '/a%2Fb', '/a%00b']) {
  test(`refused with 400: ${bad} in the path`, async () => {
    const rig = makeRig();
    const reply = await sendRaw(rig, `${ORIGIN}/home/${SLOT}${bad.startsWith('/') ? bad : `/a${bad}`}`, 'GET');
    assert.equal(reply.status, 400);
    ours(reply);
    assert.equal(rig.calls.length, 0);
  });
}

test('a refusal cancels the request body', async () => {
  for (const tail of ['/a//b', '/a b']) {
    const rig = makeRig();
    let cancelled = false;
    const body = new ReadableStream({ pull(controller) { controller.enqueue(new Uint8Array(4)); }, cancel() { cancelled = true; } });
    const request = { url: `${ORIGIN}/home/${SLOT}${tail}`, method: 'POST', headers: new Headers(), body };
    const reply = await relay.handleHome(request, rig.env, config(rig), rig.seams);
    assert.equal(reply.status, 400);
    await new Promise(resolve => setTimeout(resolve, 10));
    assert.equal(cancelled, true, tail);
    assert.equal(rig.calls.length, 0);
  }
});

test('a raw url that does not start with /home/ is Ligature\'s own 404, whatever URL.pathname says', async () => {
  const rig = makeRig();
  const reply = await sendRaw(rig, `${ORIGIN}/x/%2e%2e/home/${SLOT}/y`, 'GET');
  assert.equal(reply.status, 404);
  assert.equal(await reply.text(), UNKNOWN);
  ours(reply);
  assert.equal(new URL(`${ORIGIN}/x/%2e%2e/home/${SLOT}/y`).pathname.startsWith('/home/'), true);
  assert.equal(rig.calls.length, 0);
});

for (const status of [199, 600, 0, 1000]) {
  test(`upstream status ${status} answers 502 from Ligature and cancels its body`, async () => {
    const rig = makeRig();
    let cancelled = false;
    rig.state.reply = () => ({ status, headers: new Headers(), body: { cancel: async () => { cancelled = true; } } });
    const reply = await send(rig, `/home/${SLOT}/x`);
    assert.equal(reply.status, 502);
    assert.equal(await reply.text(), '{"error":"home_unreachable"}');
    ours(reply);
    assert.equal(cancelled, true);
  });
}

test('home and door limiter counts are separate', async () => {
  const rig = makeRig({ HOME_PER_MINUTE: '1' });
  const realNow = Date.now;
  Date.now = () => Math.floor(realNow() / 60_000) * 60_000 + 1_000;
  try {
    const key = 'address:203.0.113.5';
    const headers = { 'cf-connecting-ip': '203.0.113.5' };
    assert.equal((await send(rig, `/home/${SLOT}`, { headers })).status, 200);
    assert.equal((await send(rig, `/home/${SLOT}`, { headers })).status, 429);
    const doorLimiter = rig.env.GATEWAY.get('door');
    assert.equal(await doorLimiter.admitDoor(key, 1), true);
    assert.equal(await doorLimiter.admitDoor(key, 1), false);
    const other = makeRig({ HOME_PER_MINUTE: '1' });
    const otherDoor = other.env.GATEWAY.get('door');
    assert.equal(await otherDoor.admitDoor(key, 1), true);
    assert.equal(await otherDoor.admitDoor(key, 1), false);
    assert.equal((await send(other, `/home/${SLOT}`, { headers })).status, 200);
  } finally { Date.now = realNow; }
});

// MARK: request headers and body

test('only five request headers go on', async () => {
  const rig = makeRig();
  const wanted = { authorization: 'Bearer t', 'content-type': 'application/json', 'if-match': '"a"', 'if-none-match': '"b"', accept: 'text/plain' };
  await send(rig, `/home/${SLOT}/x`, {
    method: 'POST', body: '{}',
    headers: { ...wanted, cookie: 'a=b', 'x-forwarded-for': '1.2.3.4', 'cf-connecting-ip': '5.6.7.8', 'mcp-session-id': 's', origin: 'https://o.example', 'x-ligature': 'z' },
  });
  const sent = rig.calls[0].init.headers;
  assert.deepEqual([...sent.keys()].sort(), Object.keys(wanted).sort());
  for (const [name, value] of Object.entries(wanted)) assert.equal(sent.get(name), value);
});

test('no headers are invented when none are sent', async () => {
  const rig = makeRig();
  await send(rig, `/home/${SLOT}`, { method: 'GET' });
  assert.deepEqual([...rig.calls[0].init.headers.keys()], []);
});

test('redirect is manual, no signal, no body for GET and HEAD', async () => {
  const rig = makeRig();
  for (const method of ['GET', 'HEAD']) await send(rig, `/home/${SLOT}`, { method });
  for (const { init } of rig.calls) {
    assert.equal(init.redirect, 'manual');
    assert.equal(init.signal, undefined);
    assert.equal(init.body, undefined);
  }
});

test('binary body arrives byte for byte, as the same stream', async () => {
  const rig = makeRig();
  const bytes = new Uint8Array(400_000);
  for (let i = 0; i < bytes.length; i++) bytes[i] = i % 3 === 0 ? 0xff : (i * 7) & 0xff;
  bytes.set([0xc0, 0xc1, 0xf5, 0x80, 0x00, 0xfe], 0);
  let received;
  rig.state.reply = async (_url, init) => { received = new Uint8Array(await new Response(init.body).arrayBuffer()); return new Response(null, { status: 204 }); };
  const request = new Request(`${ORIGIN}/home/${SLOT}/up`, { method: 'PUT', body: bytes, headers: { 'content-type': 'application/octet-stream' } });
  const reply = await relay.handleHome(request, rig.env, config(rig), rig.seams);
  assert.equal(reply.status, 204);
  assert.equal(rig.calls[0].init.body, request.body);
  assert.equal(rig.calls[0].init.duplex, 'half');
  assert.ok(Buffer.from(received).equals(Buffer.from(bytes)));
});

test('a streamed body works through a real fetch in Node', async () => {
  const bytes = new Uint8Array(300_000).map((_, i) => (i * 13 + 0x80) & 0xff);
  let seen;
  const { createServer } = await import('node:http');
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', chunk => chunks.push(chunk));
    req.on('end', () => { seen = { body: Buffer.concat(chunks), url: req.url, headers: req.headers }; res.writeHead(201, { 'content-type': 'application/octet-stream', location: '/elsewhere' }); res.end(Buffer.from([0xff, 0xfe, 0x00])); });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const rig = makeRig();
    const real = { fetchImpl: (url, init) => fetch(String(url).replace(HOME, `http://127.0.0.1:${server.address().port}`), init) };
    const request = new Request(`${ORIGIN}/home/${SLOT}/a%20b?x=1`, { method: 'POST', body: bytes, headers: { 'content-type': 'application/octet-stream', cookie: 'no' } });
    const reply = await relay.handleHome(request, rig.env, config(rig), real);
    assert.equal(reply.status, 201);
    assert.deepEqual([...new Uint8Array(await reply.arrayBuffer())], [0xff, 0xfe, 0x00]);
    assert.equal(reply.headers.get('location'), null);
    assert.equal(seen.url, `/${SLOT}/a%20b?x=1`);
    assert.ok(seen.body.equals(Buffer.from(bytes)));
    assert.equal(seen.headers.cookie, undefined);
  } finally { await new Promise(resolve => server.close(resolve)); }
});

// MARK: responses

const answers = [
  [200, 'body', { 'content-type': 'text/plain', etag: '"e"', 'cache-control': 'max-age=5' }],
  [204, null, {}],
  [304, null, { etag: '"e"' }],
  [401, '{"error":"no"}', { 'content-type': 'application/json', 'www-authenticate': 'Bearer realm="home"' }],
  [403, 'nope', {}],
  [404, 'missing', { 'content-type': 'text/plain' }],
  [409, 'conflict', {}],
  [412, 'precondition', { etag: '"x"' }],
  [421, 'misdirected', {}],
  [422, 'unprocessable', {}],
  [429, 'slow down', { 'retry-after': '17' }],
  [503, 'later', { 'retry-after': '3', 'content-type': 'text/plain' }],
];
for (const [status, body, headers] of answers) {
  test(`upstream ${status} passes through`, async () => {
    const rig = makeRig();
    rig.state.reply = () => new Response(body, { status, headers });
    const reply = await send(rig, `/home/${SLOT}/x`);
    assert.equal(reply.status, status);
    assert.equal(await reply.text(), body ?? '');
    for (const [name, value] of Object.entries(headers)) assert.equal(reply.headers.get(name), value, name);
    assert.equal(reply.headers.get('x-ligature'), null);
  });
}

test('only the listed upstream headers come back', async () => {
  const rig = makeRig();
  rig.state.reply = () => new Response('abc', { status: 200, headers: {
    'content-type': 'text/plain', 'www-authenticate': 'Bearer', 'retry-after': '1', etag: '"e"', 'cache-control': 'private', 'content-length': '3',
    location: 'https://evil.example', 'set-cookie': 'a=b', 'access-control-allow-origin': '*', 'x-ligature': '1', 'x-other': 'y', 'content-disposition': 'attachment',
  } });
  const reply = await send(rig, `/home/${SLOT}/x`);
  assert.deepEqual([...reply.headers.keys()].sort(), ['cache-control', 'content-length', 'content-type', 'etag', 'retry-after', 'www-authenticate']);
  assert.equal(await reply.text(), 'abc');
});

test('a 3xx is passed back, not followed, without location', async () => {
  for (const status of [301, 302, 307, 308]) {
    const rig = makeRig();
    rig.state.reply = () => new Response(null, { status, headers: { location: 'https://elsewhere.example/', 'cache-control': 'no-cache' } });
    const reply = await send(rig, `/home/${SLOT}/x`);
    assert.equal(reply.status, status);
    assert.equal(reply.headers.get('location'), null);
    assert.equal(reply.headers.get('cache-control'), 'no-cache');
    assert.equal(rig.calls.length, 1);
  }
});

test('the upstream body is passed as a stream, binary intact', async () => {
  const rig = makeRig();
  const bytes = new Uint8Array(200_000).map((_, i) => (i * 31) & 0xff);
  const stream = new Response(bytes).body;
  rig.state.reply = () => new Response(stream, { status: 200 });
  const reply = await send(rig, `/home/${SLOT}`);
  assert.notEqual(reply.body, null);
  const received = Buffer.from(await reply.arrayBuffer());
  assert.equal(received.length, bytes.length);
  assert.ok(received.equals(Buffer.from(bytes)));
});

test('HEAD returns no body', async () => {
  const rig = makeRig();
  rig.state.reply = () => new Response('hello', { status: 200, headers: { 'content-type': 'text/plain', etag: '"e"' } });
  const reply = await send(rig, `/home/${SLOT}`, { method: 'HEAD' });
  assert.equal(reply.status, 200);
  assert.equal(reply.body, null);
  assert.equal(reply.headers.get('etag'), '"e"');
});

test('an unreachable upstream answers 502 from Ligature', async () => {
  const rig = makeRig();
  rig.state.reply = () => { throw new TypeError('fetch failed'); };
  const reply = await send(rig, `/home/${SLOT}/x`, { method: 'POST', body: 'a' });
  assert.equal(reply.status, 502);
  assert.equal(await reply.text(), '{"error":"home_unreachable"}');
  ours(reply);
  assert.equal(reply.headers.get('content-type'), 'application/json');
});

test('every answer of its own carries x-ligature and no-store', async () => {
  const rig = makeRig();
  for (const reply of [
    await send(rig, `/home/${SLOT}`, { method: 'PATCH' }),
    await send(rig, '/home/short/x'),
    await sendRaw(rig, `${ORIGIN}/home/${SLOT}/a//b`, 'GET'),
  ]) { ours(reply); assert.equal(reply.headers.get('access-control-allow-origin'), null); }
});

// MARK: rate limit

async function overLimit(rig, count, ip = i => `198.51.100.${i % 2 ? 7 : 7}`) {
  const realNow = Date.now;
  Date.now = () => Math.floor(realNow() / 60_000) * 60_000 + 1_000;
  try {
    const call = addr => send(rig, `/home/${SLOT}`, { headers: { 'cf-connecting-ip': addr } });
    for (let i = 0; i < count; i++) assert.equal((await call(ip(i))).status, 200, `request ${i + 1}`);
    return { over: await call(ip(count)), call };
  } finally { Date.now = realNow; }
}

test('limit: default is 3000; the 3001st in a minute answers 429 with retry-after; another /64 is unaffected', async () => {
  const rig = makeRig();
  assert.equal(config(rig).perMinute, 3000);
  const { over, call } = await overLimit(rig, 3000, i => `2001:db8:1:2::${(i % 200).toString(16)}`);
  assert.equal(over.status, 429);
  assert.equal(over.headers.get('retry-after'), '60');
  ours(over);
  assert.equal(rig.calls.length, 3000);
  const realNow = Date.now;
  Date.now = () => Math.floor(realNow() / 60_000) * 60_000 + 1_000;
  try {
    assert.equal((await call('2001:db8:1:3::1')).status, 200);
    assert.equal((await call('192.0.2.1')).status, 200);
  } finally { Date.now = realNow; }
});

test('limit: a custom HOME_PER_MINUTE is honoured, and IPv4 addresses count one by one', async () => {
  const rig = makeRig({ HOME_PER_MINUTE: '5' });
  assert.equal(config(rig).perMinute, 5);
  const { over, call } = await overLimit(rig, 5);
  assert.equal(over.status, 429);
  const realNow = Date.now;
  Date.now = () => Math.floor(realNow() / 60_000) * 60_000 + 1_000;
  try { assert.equal((await call('198.51.100.8')).status, 200); } finally { Date.now = realNow; }
  for (const [value, perMinute] of [['1', 1], ['100000', 100000], ['0042', 42]]) assert.equal(config(makeRig({ HOME_PER_MINUTE: value })).perMinute, perMinute);
});

for (const [name, value] of [['a number', 5], ['zero', '0'], ['letters', 'abc'], ['exponent', '1e3'], ['negative', '-5'], ['too big', '100001'], ['empty', ''], ['decimal', '1.5'], ['spaces', ' 5'], ['null', null]]) {
  test(`home off: HOME_PER_MINUTE ${name}`, async () => {
    const rig = makeRig({ HOME_PER_MINUTE: value });
    assert.equal(config(rig), null);
    const reply = await route(rig.env, `/home/${SLOT}`);
    assert.equal(reply.status, 404);
    assert.equal(await reply.text(), UNKNOWN);
    assert.equal(rig.calls.length, 0);
  });
}

test('the real-shaped upstream with a path prefix', async () => {
  const prefix = 'https://home.example/v1/libraries';
  for (const upstream of [prefix, `${prefix}/`]) {
    const rig = makeRig({ HOME_UPSTREAM: upstream });
    await send(rig, `/home/${SLOT}`);
    await send(rig, `/home/${SLOT}?a=b`);
    await send(rig, `/home/${SLOT}/items/1?a=b`);
    assert.deepEqual(rig.calls.map(call => call.url), [`${prefix}/${SLOT}`, `${prefix}/${SLOT}?a=b`, `${prefix}/${SLOT}/items/1?a=b`]);
  }
});

test('limiter failure lets the request through', async () => {
  const rig = makeRig();
  rig.env.GATEWAY = { idFromName: () => 'home', get: () => ({ admitDoor: async () => { throw new Error('down'); } }) };
  const reply = await send(rig, `/home/${SLOT}/x`, { method: 'POST', body: 'a' });
  assert.equal(reply.status, 200);
  assert.equal(rig.calls.length, 1);
  rig.env.GATEWAY = { idFromName: () => { throw new Error('down'); }, get: () => { throw new Error('down'); } };
  assert.equal((await send(rig, `/home/${SLOT}/x`)).status, 200);
  assert.equal(rig.calls.length, 2);
});

test('the limiter instance is named home, never door', async () => {
  const rig = makeRig();
  await send(rig, `/home/${SLOT}`);
  await route(rig.env, `/home/${SLOT}/y`);
  assert.deepEqual(rig.names, ['home', 'home']);
});

// MARK: quiet

test('no storage writes and no console output', async () => {
  const rig = makeRig();
  const seen = [];
  const saved = {};
  for (const name of ['log', 'info', 'warn', 'error', 'debug', 'trace']) { saved[name] = console[name]; console[name] = (...args) => seen.push([name, args]); }
  try {
    await send(rig, `/home/${SLOT}/x`, { method: 'POST', body: 'a' });
    rig.state.reply = () => { throw new Error('boom'); };
    await send(rig, `/home/${SLOT}/x`);
    await send(rig, '/home/bad/x');
    await send(rig, `/home/${SLOT}`, { method: 'PATCH' });
  } finally { Object.assign(console, saved); }
  assert.deepEqual(seen, []);
  assert.deepEqual(rig.touched, []);
});

// MARK: other routes

test('the door and /mcp behave the same with the home on', async () => {
  const doorVars = { DOOR_ISSUER: 'https://id.example', DOOR_JWKS_URL: 'https://id.example/oauth/jwks', DOOR_UPSTREAM_MCP: 'https://galley.example/mcp' };
  const shape = async reply => ({ status: reply.status, headers: [...reply.headers], body: await reply.text() });
  for (const [path, init] of [
    ['/door/mcp', { method: 'GET' }], ['/door/mcp', { method: 'POST', body: '{}', headers: { 'content-type': 'application/json' } }],
    ['/.well-known/oauth-protected-resource/door/mcp', { method: 'GET' }], ['/mcp', { method: 'POST', body: '{}' }], ['/nowhere', { method: 'GET' }], ['/home', { method: 'GET' }], ['/health', { method: 'GET' }],
  ]) {
    for (const extra of [{}, doorVars]) {
      const withHome = makeRig(extra), without = makeRig(extra, { home: false });
      assert.deepEqual(await shape(await route(withHome.env, path, init)), await shape(await route(without.env, path, init)), `${path} ${JSON.stringify(Object.keys(extra))}`);
      assert.equal(withHome.calls.length, 0);
    }
  }
});
