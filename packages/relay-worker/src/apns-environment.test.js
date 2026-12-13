import assert from 'node:assert/strict';
import { generateKeyPairSync, verify, webcrypto } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';

// Settings like a deployment that serves Taupe and an older reader app: one origin, two wake topics, Taupe on scoped keys.
globalThis.RELAY_TEST_DEFAULTS = { RELAY_ORIGIN: 'https://relay.example', RELAY_FREE: 'development', APNS_TOPICS: 'org.marginalia.reader,org.luff.taupe', APNS_SCOPED_TOPICS: 'org.luff.taupe' };
import test from 'node:test';
globalThis.crypto ??= webcrypto;
const source = await readFile(new URL('./index.ts', import.meta.url), 'utf8');
const compiled = ts.transpile(source.replace("import { DurableObject } from 'cloudflare:workers';", 'class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = new Proxy(env ?? {}, { get: (target, name) => name in target ? target[name] : globalThis.RELAY_TEST_DEFAULTS[name] }); } }'), { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 });
const loaded = await import(`data:text/javascript;base64,${Buffer.from(compiled).toString('base64')}`);
const relay = { ...loaded, default: { fetch: (request, env) => loaded.default.fetch(request, { ...globalThis.RELAY_TEST_DEFAULTS, ...env }) } };
const key = () => generateKeyPairSync('ec', { namedCurve: 'P-256' });
const prod = key(), sandbox = key(), readerKey = key(), rotated = key();
const pem = k => k.privateKey.export({ format: 'pem', type: 'pkcs8' });
const settings = { APNS_TEAM_ID: 'SYNTHETIC_TEAM', APNS_PRODUCTION_KEY_ID: 'SYNTH_PROD', APNS_PRODUCTION_KEY_P8: pem(prod), APNS_SANDBOX_KEY_ID: 'SYNTH_SANDBOX', APNS_SANDBOX_KEY_P8: pem(sandbox) };
async function push(config, environment, topic = 'org.luff.taupe') {
  let sent;
  await relay.sendBackgroundPush({ ...globalThis.RELAY_TEST_DEFAULTS, ...config }, { token: 'ab'.repeat(32), environment, ...(topic ? { topic } : {}) },
    async (url, init) => { sent = { url, init }; return new Response(null, { status: 200 }); });
  return sent;
}
function jwt(sent) { return sent.init.headers.authorization.slice(7); }
function checkSignature(sent, pair) {
 const [header, claims, signature] = jwt(sent).split('.');
 assert.ok(verify('sha256', Buffer.from(`${header}.${claims}`), { key: pair.publicKey, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'base64url')));
 return JSON.parse(Buffer.from(header, 'base64url'));
}
test('APNs scoped production and sandbox select actual target and verify distinct keys', async () => {
 const p = await push(settings, 'production'), s = await push(settings, 'development');
 assert.ok(p.url.startsWith('https://api.push.apple.com/'));
 assert.ok(s.url.startsWith('https://api.sandbox.push.apple.com/'));
 assert.equal(checkSignature(p, prod).kid, 'SYNTH_PROD');
 assert.equal(checkSignature(s, sandbox).kid, 'SYNTH_SANDBOX');
 assert.equal(p.init.headers['apns-topic'], 'org.luff.taupe');
 assert.equal(s.init.headers['apns-topic'], 'org.luff.taupe');
 assert.notEqual(jwt(p), jwt(s));
 assert.equal(jwt(p), jwt(await push(settings, 'production')));
 assert.equal(jwt(s), jwt(await push(settings, 'development')));
});
test('APNs incomplete Taupe pair fails closed for that environment while reader keeps legacy credentials', async () => {
 const legacy = { APNS_TEAM_ID: 'SYNTHETIC_TEAM', APNS_KEY_ID: 'LEGACY', APNS_KEY_P8: pem(readerKey) };
 for (const field of ['APNS_PRODUCTION_KEY_ID', 'APNS_PRODUCTION_KEY_P8', 'APNS_SANDBOX_KEY_ID', 'APNS_SANDBOX_KEY_P8']) {
  const config = { ...legacy, [field]: settings[field] };
  const environment = field.includes('PRODUCTION') ? 'production' : 'development';
  await assert.rejects(push(config, environment), { message: 'APNs credentials unavailable for push environment' });
  assert.equal(checkSignature(await push(config, environment, 'org.marginalia.reader'), readerKey).kid, 'LEGACY');
 }
 await assert.rejects(push({ ...legacy, APNS_SANDBOX_KEY_ID: '' }, 'development'));
 await assert.rejects(push({ ...settings, APNS_SANDBOX_KEY_P8: undefined }, 'development'));
 assert.equal(checkSignature(await push({ ...settings, APNS_SANDBOX_KEY_P8: undefined }, 'production'), prod).kid, 'SYNTH_PROD');
 await assert.rejects(push({ ...settings, APNS_TEAM_ID: undefined }, 'production'));
 await assert.rejects(push(settings, 'sandbox'));
 await assert.rejects(push({ ...legacy, APNS_PRODUCTION_KEY_ID: 'P', APNS_PRODUCTION_KEY_P8: pem(prod) }, 'development'));
});
test('APNs reader and no-topic targets keep legacy credentials alongside scoped Taupe pairs', async () => {
 const legacy = { APNS_TEAM_ID: 'LEGACY_TEAM', APNS_KEY_ID: 'LEGACY_KEY', APNS_KEY_P8: pem(readerKey) };
 const mixed = { ...settings, ...legacy, APNS_TOPIC: 'org.marginalia.reader' };
 for (const environment of ['production', 'development']) {
  const reader = await push(mixed, environment, 'org.marginalia.reader');
  const untagged = await push(mixed, environment, null);
  const taupe = await push(mixed, environment);
  assert.equal(checkSignature(reader, readerKey).kid, 'LEGACY_KEY');
  assert.equal(checkSignature(untagged, readerKey).kid, 'LEGACY_KEY');
  assert.equal(checkSignature(taupe, environment === 'production' ? prod : sandbox).kid,
   environment === 'production' ? 'SYNTH_PROD' : 'SYNTH_SANDBOX');
  assert.equal(reader.init.headers['apns-topic'], 'org.marginalia.reader');
  assert.equal(untagged.init.headers['apns-topic'], 'org.marginalia.reader');
  assert.equal(taupe.init.headers['apns-topic'], 'org.luff.taupe');
 }
 const stagingNoTopic = await push({ ...mixed, APNS_TOPIC: 'org.luff.taupe' }, 'development', null);
 assert.equal(checkSignature(stagingNoTopic, readerKey).kid, 'LEGACY_KEY');
 assert.equal(stagingNoTopic.init.headers['apns-topic'], 'org.luff.taupe');
});
test('APNs cache isolates environment, key ID, team and same-ID credential rotation', async () => {
 const both = { ...settings, APNS_PRODUCTION_KEY_ID: 'SHARED', APNS_SANDBOX_KEY_ID: 'SHARED', APNS_SANDBOX_KEY_P8: pem(prod) };
 const initial = await push(both, 'production');
 assert.notEqual(jwt(initial), jwt(await push(both, 'development')));
 assert.notEqual(jwt(initial), jwt(await push({ ...both, APNS_PRODUCTION_KEY_ID: 'CHANGED' }, 'production')));
 assert.notEqual(jwt(initial), jwt(await push({ ...both, APNS_TEAM_ID: 'CHANGED_TEAM' }, 'production')));
 const changed = await push({ ...both, APNS_PRODUCTION_KEY_P8: pem(rotated) }, 'production');
 assert.notEqual(jwt(initial), jwt(changed)); checkSignature(changed, rotated);
 assert.equal(jwt(initial), jwt(await push(both, 'production')));
});
test('APNs configuration rejection receipts expose no keys or device token', async () => {
 let calls = 0;
 const broken = { ...settings, APNS_SANDBOX_KEY_P8: undefined };
 try { await relay.sendBackgroundPush(broken, { token: 'ab'.repeat(32), environment: 'development', topic: 'org.luff.taupe' }, async () => { calls++; }); assert.fail('must reject'); }
 catch (error) { assert.equal(error.message, 'APNs credentials unavailable for push environment'); for (const value of Object.values(settings)) assert.ok(!error.message.includes(value)); assert.ok(!error.message.includes('ab'.repeat(32))); }
 await assert.rejects(push({ ...settings, APNS_KEY_ID: 'LEGACY', APNS_KEY_P8: pem(prod) }, 'production', 'unknown.example'));
 assert.equal(calls, 0);
});
test('APNs Settings receipts and usage honor scoped credentials without exposing secrets', async () => {
 globalThis.WebSocketRequestResponsePair = class {};
 const sent = [], store = new Map([['push:fixture', { token: 'ab'.repeat(32), environment: 'production', topic: 'org.luff.taupe' }]]);
 const socket = { deserializeAttachment: () => ({ device: 'fixture', platform: 'iOS', at: 1 }), send: value => sent.push(JSON.parse(value)) };
 const ctx = { getWebSockets: () => [socket], setWebSocketAutoResponse: () => {}, storage: { get: async key => store.get(key), put: async (key, value) => store.set(key, value) } };
 const tunnel = new relay.Tunnel(ctx, settings);
 const savedFetch = globalThis.fetch; let calls = 0;
 globalThis.fetch = async (url, init) => { calls++; assert.ok(url.startsWith('https://api.push.apple.com/')); assert.equal(checkSignature({init}, prod).kid, 'SYNTH_PROD'); return new Response(null, {status: 200}); };
 try {
  await tunnel.webSocketMessage(socket, '{"type":"push-test"}');
  assert.deepEqual(sent.at(-1), {type: 'push-test', sent: true});
  await tunnel.webSocketMessage(socket, '{"type":"usage"}'); assert.equal(sent.at(-1).wake, true);
  const broken = new relay.Tunnel(ctx, { ...settings, APNS_PRODUCTION_KEY_P8: undefined });
  await broken.webSocketMessage(socket, '{"type":"push-test"}'); assert.match(sent.at(-1).reason, /not set up/);
  assert.equal(calls, 1);
  const receipts = JSON.stringify(sent);
  for (const value of Object.values(settings)) assert.ok(!receipts.includes(value));
  assert.ok(!receipts.includes('ab'.repeat(32))); assert.ok(!receipts.includes('bearer'));
 } finally { globalThis.fetch = savedFetch; }
});
test('APNs wake filters unsupported targets before throttle, accounting and wait; usage is device-specific', async () => {
 globalThis.WebSocketRequestResponsePair = class {};
 const productionOnly = { APNS_TEAM_ID: settings.APNS_TEAM_ID, APNS_PRODUCTION_KEY_ID: settings.APNS_PRODUCTION_KEY_ID, APNS_PRODUCTION_KEY_P8: settings.APNS_PRODUCTION_KEY_P8 };
 const sandboxOnly = { APNS_TEAM_ID: settings.APNS_TEAM_ID, APNS_SANDBOX_KEY_ID: settings.APNS_SANDBOX_KEY_ID, APNS_SANDBOX_KEY_P8: settings.APNS_SANDBOX_KEY_P8 };
 const originalFetch = globalThis.fetch, originalTimeout = globalThis.setTimeout, originalWarn = console.warn;
 const warnings = [];
 let fetches = [], waits = 0, connected = false;
 globalThis.fetch = async (url, init) => { fetches.push({url, init}); return new Response(null, { status: 200 }); };
 console.warn = (...parts) => warnings.push(parts);
 // An explicit signal supplies a connection on the first existing wait callback;
 // no test sleeps, wall-clock polling or real APNs fetches are used.
 globalThis.setTimeout = callback => { waits++; connected = true; queueMicrotask(callback); return 0; };
 function fixture(config, targets) {
  const store = new Map(targets), writes = [], sent = [];
  const socket = { deserializeAttachment: () => ({device: 'fixture', platform: 'iOS', at: 1}), send: value => sent.push(JSON.parse(value)) };
  const ctx = {getWebSockets: () => [], setWebSocketAutoResponse: () => {}, storage: {
   get: async key => store.get(key), put: async (key, value) => { writes.push(key); store.set(key, value); },
   list: async ({prefix}) => new Map([...store].filter(([key]) => key.startsWith(prefix))), delete: async key => store.delete(key),
  }};
  const tunnel = new relay.Tunnel(ctx, config);
  tunnel.route = () => connected ? socket : null;
  return {tunnel, store, writes, sent, socket};
 }
 const target = environment => ({token: 'ab'.repeat(32), environment, topic: 'org.luff.taupe'});
 try {
  for (const [config, environment] of [[productionOnly, 'development'], [sandboxOnly, 'production'], [settings, 'unknown']]) {
   connected = false; fetches = []; waits = 0;
   const f = fixture(config, [['push:fixture', target(environment)]]);
   assert.equal(await f.tunnel.wake(), null); assert.deepEqual(f.writes, []); assert.equal(fetches.length, 0); assert.equal(waits, 0);
   await f.tunnel.webSocketMessage(f.socket, '{"type":"usage"}'); assert.equal(f.sent.at(-1).wake, false);
  }
  connected = false; fetches = []; waits = 0;
  const empty = fixture(settings, []);
  assert.equal(await empty.tunnel.wake(), null); assert.deepEqual(empty.writes, []); assert.equal(fetches.length, 0); assert.equal(waits, 0);
  await empty.tunnel.webSocketMessage(empty.socket, '{"type":"usage"}'); assert.equal(empty.sent.at(-1).wake, false);
  for (const [config, eligible, ineligible, expectedHost] of [[productionOnly, 'production', 'development', 'https://api.push.apple.com/'], [sandboxOnly, 'development', 'production', 'https://api.sandbox.push.apple.com/']]) {
   connected = false; fetches = []; waits = 0;
   const mixed = fixture(config, [['push:fixture', target(ineligible)], ['push:eligible', target(eligible)]]);
   assert.equal(await mixed.tunnel.wake(), mixed.socket); assert.equal(fetches.length, 1); assert.ok(fetches[0].url.startsWith(expectedHost)); assert.equal(waits, 1);
   assert.equal(mixed.writes.filter(key => key === 'lastWake').length, 1);
   const usage = [...mixed.store].find(([key]) => key.startsWith('usage:'))?.[1]; assert.equal(usage.pushes, 1);
   await mixed.tunnel.webSocketMessage(mixed.socket, '{"type":"usage"}'); assert.equal(mixed.sent.at(-1).wake, false);
   mixed.store.set('push:fixture', target(eligible));
   await mixed.tunnel.webSocketMessage(mixed.socket, '{"type":"usage"}'); assert.equal(mixed.sent.at(-1).wake, true);
  }
 } finally { globalThis.fetch = originalFetch; globalThis.setTimeout = originalTimeout; console.warn = originalWarn; }
 assert.ok(warnings.some(([, context]) => context.topic === 'org.luff.taupe'
  && context.credentialFamily === 'scoped' && context.reason === 'missing_credentials'));
 const redacted = JSON.stringify(warnings);
 assert.ok(!redacted.includes('ab'.repeat(32)));
 for (const value of Object.values(settings)) assert.ok(!redacted.includes(value));
});
