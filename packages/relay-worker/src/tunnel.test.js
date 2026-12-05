import assert from 'node:assert/strict';
import { createHash, createPrivateKey, sign } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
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
const { Tunnel, verifyAppStoreTransaction, tunnelEntitlement } = relay;

/// A throwaway chain shaped like Apple's: a P-384 root and intermediate, a P-256 leaf,
/// with the App Store certificate markers. Its root fingerprint stands in for Apple's.
function makeChain() {
  const dir = mkdtempSync(join(tmpdir(), 'tunnel-chain-'));
  const run = (...args) => execFileSync('openssl', args, { cwd: dir, stdio: 'pipe' });
  writeFileSync(join(dir, 'ca.ext'), 'basicConstraints=critical,CA:TRUE\n1.2.840.113635.100.6.2.1=ASN1:NULL\n');
  writeFileSync(join(dir, 'leaf.ext'), 'basicConstraints=critical,CA:FALSE\n1.2.840.113635.100.6.11.1=ASN1:NULL\n');
  run('ecparam', '-name', 'secp384r1', '-genkey', '-noout', '-out', 'root.key');
  run('req', '-x509', '-new', '-key', 'root.key', '-sha384', '-days', '3650', '-subj', '/CN=Test Root', '-out', 'root.pem');
  run('ecparam', '-name', 'secp384r1', '-genkey', '-noout', '-out', 'int.key');
  run('req', '-new', '-key', 'int.key', '-subj', '/CN=Test Intermediate', '-out', 'int.csr');
  run('x509', '-req', '-in', 'int.csr', '-CA', 'root.pem', '-CAkey', 'root.key', '-CAcreateserial', '-sha384', '-days', '3650', '-extfile', 'ca.ext', '-out', 'int.pem');
  run('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'leaf.key');
  run('req', '-new', '-key', 'leaf.key', '-subj', '/CN=Test Leaf', '-out', 'leaf.csr');
  run('x509', '-req', '-in', 'leaf.csr', '-CA', 'int.pem', '-CAkey', 'int.key', '-CAcreateserial', '-sha384', '-days', '3650', '-extfile', 'leaf.ext', '-out', 'leaf.pem');
  const der = name => run('x509', '-in', name, '-outform', 'der');
  const x5c = ['leaf.pem', 'int.pem', 'root.pem'].map(name => der(name).toString('base64'));
  return { x5c, leafKey: createPrivateKey(readFileSync(join(dir, 'leaf.key'))), root: createHash('sha256').update(der('root.pem')).digest('hex') };
}
const chain = makeChain();
const b64url = buffer => Buffer.from(buffer).toString('base64url');

function jws(payload, { key = chain.leafKey, x5c = chain.x5c } = {}) {
  const head = b64url(JSON.stringify({ alg: 'ES256', x5c }));
  const body = b64url(JSON.stringify(payload));
  const signature = sign('sha256', Buffer.from(`${head}.${body}`), { key, dsaEncoding: 'ieee-p1363' });
  return `${head}.${body}.${b64url(signature)}`;
}
const now = Date.now();
const purchase = (extra = {}) => ({ bundleId: 'org.luff.taupe', productId: 'org.luff.taupe.tunnel.yearly', expiresDate: now + 86_400_000,
  originalTransactionId: '2000000001', transactionId: '2000000001', purchaseDate: now - 10_000,
  environment: 'Sandbox', signedDate: now, ...extra });
const trusted = { APPSTORE_ROOT_SHA256_OVERRIDE: chain.root };

test('a transaction signed through the trusted chain verifies', async () => {
  const result = await verifyAppStoreTransaction(jws(purchase()), trusted);
  assert.ok('payload' in result, result.reason);
  assert.equal(result.payload.productId, 'org.luff.taupe.tunnel.yearly');
});

test('Production and Sandbox receipts are accepted by default, with an explicit environment allowlist', async () => {
  for (const environment of ['Production', 'Sandbox']) {
    const result = await verifyAppStoreTransaction(jws(purchase({ environment })), trusted);
    assert.ok('payload' in result, result.reason);
  }
  const refused = await verifyAppStoreTransaction(jws(purchase()), { ...trusted, APPSTORE_ENVIRONMENTS: 'Production' });
  assert.equal(refused.reason, 'App Store environment is not accepted here.');
  const unknown = await verifyAppStoreTransaction(jws(purchase({ environment: 'Other' })), trusted);
  assert.equal(unknown.reason, 'App Store environment is not accepted here.');
  const allowed = await verifyAppStoreTransaction(jws(purchase()), { ...trusted, APPSTORE_ENVIRONMENTS: ' Production, Sandbox ' });
  assert.ok('payload' in allowed, allowed.reason);
});

test('a chain that does not end at Apple\'s root is refused', async () => {
  const result = await verifyAppStoreTransaction(jws(purchase()), {});
  assert.equal(result.reason, 'Not signed by Apple.');
});

test('a changed payload no longer verifies', async () => {
  const [head, , signature] = jws(purchase()).split('.');
  const forged = `${head}.${b64url(JSON.stringify(purchase({ expiresDate: now + 10 * 86_400_000 })))}.${signature}`;
  const result = await verifyAppStoreTransaction(forged, trusted);
  assert.equal(result.reason, 'The signature does not verify.');
});

test('local Xcode purchases count only where the relay allows them', async () => {
  const local = jws(purchase({ environment: 'Xcode' }));
  const refused = await verifyAppStoreTransaction(local, {});
  assert.equal(refused.reason, 'Local StoreKit test purchases are not accepted here.');
  const allowed = await verifyAppStoreTransaction(local, { ALLOW_XCODE_STOREKIT: '1' });
  assert.ok('payload' in allowed, allowed.reason);
});

test('outside Xcode, only Apple\'s full three-certificate chain is accepted', async () => {
  const short = jws(purchase(), { x5c: chain.x5c.slice(0, 2) });
  assert.equal((await verifyAppStoreTransaction(short, trusted)).reason, 'Unexpected signature format.');
  const local = jws(purchase({ environment: 'Xcode' }), { x5c: chain.x5c.slice(0, 2) });
  const allowed = await verifyAppStoreTransaction(local, { ALLOW_XCODE_STOREKIT: '1' });
  assert.equal(allowed.reason, 'The certificate chain does not verify.', 'a chain must still end at a self-signed root');
});

test('only a current Taupe Tunnel purchase grants the tunnel', () => {
  assert.equal(tunnelEntitlement(purchase(), now).product, 'org.luff.taupe.tunnel.yearly');
  assert.equal(tunnelEntitlement(purchase({ bundleId: 'org.marginalia.reader' }), now).reason, 'This purchase is for another app.');
  assert.equal(tunnelEntitlement(purchase({ productId: 'org.luff.taupe.support.small' }), now).reason, 'This purchase is not Taupe Tunnel.');
  assert.equal(tunnelEntitlement(purchase({ expiresDate: now - 1 }), now).reason, 'This subscription has ended.');
  assert.equal(tunnelEntitlement(purchase({ revocationDate: now }), now).reason, 'This purchase was refunded or revoked.');
  assert.equal(tunnelEntitlement(purchase({ transactionId: undefined }), now).reason, 'Missing transaction id.');
  assert.equal(tunnelEntitlement(purchase({ purchaseDate: undefined }), now).reason, 'Missing purchase date.');
});

// MARK: The paywall on a tunnel

function tunnelWith(env, initial = {}) {
  const { ctx, store } = durableState(initial);
  return { tunnel: new Tunnel(ctx, env), store };
}

function durableState(initial = {}) {
  const store = new Map(Object.entries(initial));
  const ctx = {
    getWebSockets: () => [],
    setWebSocketAutoResponse: () => {},
    blockConcurrencyWhile: body => body(),
    storage: {
      get: async key => Array.isArray(key) ? new Map(key.filter(item => store.has(item)).map(item => [item, store.get(item)])) : store.get(key),
      put: async (key, value) => {
        if (typeof key === 'object') for (const [name, item] of Object.entries(key)) store.set(name, item);
        else store.set(key, value);
      },
      delete: async key => { store.delete(key); },
      list: async ({ prefix = '' } = {}) => new Map([...store].filter(([key]) => key.startsWith(prefix))),
      transaction: async body => body(ctx.storage),
    },
  };
  return { ctx, store };
}
const id = 'b'.repeat(32);
const sent = () => ({ messages: [], send(message) { this.messages.push(JSON.parse(message)); } });

test('a Taupe library without Taupe Tunnel is paywalled only when the relay charges', async () => {
  assert.equal(await tunnelWith({}, { app: 'taupe' }).tunnel.paywalled(), false);
  assert.equal(await tunnelWith({ TUNNEL_PAYWALL: 'on' }, { app: 'taupe' }).tunnel.paywalled(), true);
  assert.equal(await tunnelWith({ TUNNEL_PAYWALL: 'on' }, {}).tunnel.paywalled(), false, 'Marginalia libraries are unaffected');
});

test('a verified purchase sent by the device opens the tunnel', async () => {
  const { tunnel, store } = tunnelWith({ TUNNEL_PAYWALL: 'on', ...trusted }, { app: 'taupe' });
  const socket = sent();
  await tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', jws: jws(purchase()) }));
  assert.equal(socket.messages[0].active, true);
  assert.equal(store.get('entitlement').original, '2000000001');
  assert.equal(store.get('entitlement').transactionId, '2000000001');
  assert.equal(store.get('entitlement').purchaseDate, now - 10_000);
  assert.equal(await tunnel.paywalled(), false);
});

test('a refused purchase tells the device why and leaves the tunnel closed', async () => {
  const { tunnel, store } = tunnelWith({ TUNNEL_PAYWALL: 'on' }, { app: 'taupe' });
  const socket = sent();
  await tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', jws: jws(purchase()) }));
  assert.deepEqual(socket.messages[0], { type: 'entitlement', active: false, reason: 'Not signed by Apple.' });
  assert.equal(store.get('entitlement'), undefined);
});

test('receipt refusal logs fixed labels rather than unverified purchase data or JWS', async () => {
  const { tunnel } = tunnelWith({ ...trusted, APPSTORE_ENVIRONMENTS: 'Production' }, { app: 'taupe' });
  const signed = jws(purchase());
  const warnings = [];
  const originalWarn = console.warn;
  console.warn = (...parts) => warnings.push(parts);
  try {
    await tunnel.webSocketMessage(sent(), JSON.stringify({ type: 'entitlement', jws: signed }));
  } finally { console.warn = originalWarn; }
  const output = JSON.stringify(warnings);
  assert.match(output, /Sandbox/);
  assert.match(output, /taupe-tunnel/);
  assert.equal(output.includes('org.luff.taupe.tunnel.yearly'), false);
  assert.match(output, /refus|accept|allow/i);
  assert.equal(output.includes(signed), false);
  assert.equal(output.includes(signed.split('.')[1]), false);
});

test('a ready Taupe device marks its library as Taupe\'s', async () => {
  const { tunnel, store } = tunnelWith({});
  await tunnel.webSocketMessage(sent(), JSON.stringify({ type: 'ready', app: 'taupe' }));
  assert.equal(store.get('app'), 'taupe');
});

test('chat apps are asked for Taupe Tunnel before anything reaches the device', async () => {
  const { tunnel } = tunnelWith({ TUNNEL_PAYWALL: 'on' }, { app: 'taupe', 'client:mcc_1': { name: 'Claude', redirectUris: ['https://claude.ai/cb'], created: now } });
  const authorize = new URL(`https://relay.example/t/${id}/oauth/authorize`);
  for (const [key, value] of Object.entries({ client_id: 'mcc_1', redirect_uri: 'https://claude.ai/cb', response_type: 'code',
    code_challenge_method: 'S256', code_challenge: 'a'.repeat(43) })) authorize.searchParams.set(key, value);
  const response = await tunnel.fetch(new Request(authorize));
  assert.equal(response.status, 402);
  assert.match(await response.text(), /needs Taupe Tunnel/);
});

test('without Taupe Tunnel, plain agent routes are refused and the sealed web view has a daily allowance', async () => {
  const { tunnel, store } = tunnelWith({ TUNNEL_PAYWALL: 'on' }, { app: 'taupe' });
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

// MARK: App Store Server Notifications v2

// Run the public endpoint through the real global index and Tunnel RPCs. The device
// registers its original transaction first; notifications arrive with no live socket.
async function notificationFixture(settings = {}) {
  const env = { ...trusted, TUNNEL_PAYWALL: 'on', ...settings };
  const tunnels = new Map();
  env.TUNNELS = {
    idFromName: name => name,
    get: key => {
      assert.ok(tunnels.has(key), `notification routed to unknown tunnel ${key}`);
      return tunnels.get(key).tunnel;
    },
  };
  const indexState = durableState();
  const index = new relay.EntitlementIndex(indexState.ctx, env);
  env.ENTITLEMENT_INDEX = {
    idFromName: name => { assert.equal(name, 'entitlements'); return name; },
    get: key => { assert.equal(key, 'entitlements'); return index; },
  };
  const fixture = tunnelWith(env, { app: 'taupe', tunnel: id });
  tunnels.set(id, fixture);
  const receipt = jws(purchase());
  const socket = sent();
  await fixture.tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', jws: receipt }));
  assert.equal(socket.messages[0].active, true, 'trusted Sandbox receipt grants access and registers the tunnel');
  return { ...fixture, env, receipt, indexState, tunnels };
}

let notificationNumber = 0;
function notification(notificationType, { transaction = purchase(), renewal, data = {}, ...extra } = {}) {
  return {
    notificationUUID: `test-notification-${++notificationNumber}`,
    notificationType,
    signedDate: now + 1_000,
    data: {
      bundleId: 'org.luff.taupe', environment: 'Sandbox',
      ...(transaction ? { signedTransactionInfo: jws(transaction) } : {}),
      ...(renewal ? { signedRenewalInfo: jws({ environment: 'Sandbox', originalTransactionId: '2000000001', signedDate: now, ...renewal }) } : {}),
      ...data,
    },
    ...extra,
  };
}

async function postNotification(fixture, payload) {
  return relay.default.fetch(new Request('https://relay.example/v1/appstore/notifications', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ signedPayload: typeof payload === 'string' ? payload : jws(payload) }),
  }), fixture.env);
}

function corruptSignature(signed) {
  const parts = signed.split('.');
  const signature = Buffer.from(parts[2], 'base64url');
  signature[0] ^= 1;
  parts[2] = b64url(signature);
  return parts.join('.');
}

for (const type of ['SUBSCRIBED', 'DID_RENEW', 'OFFER_REDEEMED', 'DID_RECOVER']) {
  test(`${type} updates a registered tunnel's expiry without a device connection`, async () => {
    const fixture = await notificationFixture();
    const expires = now + 7 * 86_400_000;
    const response = await postNotification(fixture, notification(type, { transaction: purchase({ expiresDate: expires }) }));
    assert.equal(response.status, 200);
    assert.equal(fixture.store.get('entitlement').expires, expires);
    assert.equal(fixture.store.get('entitlement').original, '2000000001');
    assert.equal(await fixture.tunnel.paywalled(), false);
  });
}

for (const type of ['EXPIRED', 'GRACE_PERIOD_EXPIRED', 'REVOKE', 'REFUND']) {
  test(`${type} ends a registered entitlement and preserves its original transaction`, async () => {
    const fixture = await notificationFixture();
    const before = Date.now();
    const response = await postNotification(fixture, notification(type));
    const after = Date.now();
    assert.equal(response.status, 200);
    const entitlement = fixture.store.get('entitlement');
    assert.ok(entitlement.expires >= before && entitlement.expires <= after);
    assert.equal(entitlement.original, '2000000001');
    assert.equal(await fixture.tunnel.paywalled(), true);
  });
}

test('a verified refund reversal restores only its refunded live period and stale refund stays ended', async () => {
  const fixture = await notificationFixture();
  const refund = notification('REFUND', { signedDate: now + 2_000 });
  assert.equal((await postNotification(fixture, refund)).status, 200);
  assert.equal(await fixture.tunnel.paywalled(), true);
  assert.equal(fixture.store.get('entitlement').endReason, 'REFUND');
  const reversal = notification('REFUND_REVERSED', { signedDate: now + 3_000 });
  assert.equal((await postNotification(fixture, reversal)).status, 200);
  assert.equal(fixture.store.get('entitlement').endedAt, undefined);
  assert.equal(fixture.store.get('entitlement').endReason, undefined);
  assert.equal(await fixture.tunnel.paywalled(), false);
  assert.equal((await postNotification(fixture, notification('REFUND', { signedDate: now + 2_000 }))).status, 200);
  assert.equal(await fixture.tunnel.paywalled(), false);
});

for (const restart of [false, true]) for (const proofBeforeLateRefund of [false, true]) {
  test(`same-period proof and late refund remain reversed (restart=${restart}, proofFirst=${proofBeforeLateRefund})`, async () => {
    const fixture = await notificationFixture();
    assert.equal((await postNotification(fixture, notification('REFUND', { signedDate: now + 1_000 }))).status, 200);
    assert.equal((await postNotification(fixture, notification('REFUND_REVERSED', { signedDate: now + 3_000 }))).status, 200);
    const proof = async () => {
      const socket = sent();
      await fixture.tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement',
        jws: jws(purchase({ signedDate: now + 4_000 })) }));
      assert.equal(socket.messages[0].active, true);
    };
    const lateRefund = async () => {
      assert.equal((await postNotification(fixture, notification('REFUND', { signedDate: now + 2_000 }))).status, 200);
      assert.equal(await fixture.tunnel.paywalled(), false);
    };
    if (proofBeforeLateRefund) await proof(); else await lateRefund();
    if (restart) {
      const restarted = new relay.Tunnel(fixture.tunnel.ctx, fixture.env);
      fixture.tunnels.set(id, { tunnel: restarted });
      fixture.tunnel = restarted;
    }
    if (proofBeforeLateRefund) await lateRefund(); else await proof();
    assert.equal(await fixture.tunnel.paywalled(), false);
    assert.equal(fixture.store.get('entitlement').refundAt, now + 2_000);
    assert.equal(fixture.store.get('entitlement').refundReversedAt, now + 3_000);
  });
}

test('same-period proof before refund reversal is refused, then a later proof retains the reversal', async () => {
  const fixture = await notificationFixture();
  assert.equal((await postNotification(fixture, notification('REFUND', { signedDate: now + 1_000 }))).status, 200);
  const before = sent();
  await fixture.tunnel.webSocketMessage(before, JSON.stringify({ type: 'entitlement',
    jws: jws(purchase({ signedDate: now + 2_000 })) }));
  assert.equal(before.messages[0].active, false);
  assert.equal((await postNotification(fixture, notification('REFUND_REVERSED', { signedDate: now + 3_000 }))).status, 200);
  const after = sent();
  await fixture.tunnel.webSocketMessage(after, JSON.stringify({ type: 'entitlement',
    jws: jws(purchase({ signedDate: now + 4_000 })) }));
  assert.equal(after.messages[0].active, true);
  assert.equal((await postNotification(fixture, notification('REFUND', { signedDate: now + 2_500 }))).status, 200);
  assert.equal(await fixture.tunnel.paywalled(), false);
});

for (const restart of [false, true]) for (const proofBeforeLateRevoke of [false, true]) {
  test(`late independent revocation remains terminal around proof (restart=${restart}, proofFirst=${proofBeforeLateRevoke})`, async () => {
    const fixture = await notificationFixture();
    assert.equal((await postNotification(fixture, notification('REFUND', { signedDate: now + 1_000 }))).status, 200);
    assert.equal((await postNotification(fixture, notification('REFUND_REVERSED', { signedDate: now + 3_000 }))).status, 200);
    const proof = async expectedActive => {
      const socket = sent();
      await fixture.tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement',
        jws: jws(purchase({ signedDate: now + 4_000 })) }));
      assert.equal(socket.messages[0].active, expectedActive);
    };
    if (proofBeforeLateRevoke) await proof(true);
    if (restart) {
      const restarted = new relay.Tunnel(fixture.tunnel.ctx, fixture.env);
      fixture.tunnels.set(id, { tunnel: restarted });
      fixture.tunnel = restarted;
    }
    assert.equal((await postNotification(fixture, notification('REVOKE', { signedDate: now + 2_000 }))).status, 200);
    if (!proofBeforeLateRevoke) await proof(false);
    assert.equal(await fixture.tunnel.paywalled(), true);
    assert.equal(fixture.store.get('entitlement').revokedAt, now + 2_000);
  });
}

test('a genuinely newer B device proof clears A period refund history', async () => {
  const fixture = await notificationFixture();
  assert.equal((await postNotification(fixture, notification('REFUND', { signedDate: now + 1_000 }))).status, 200);
  assert.equal((await postNotification(fixture, notification('REFUND_REVERSED', { signedDate: now + 3_000 }))).status, 200);
  await fixture.tunnel.webSocketMessage(sent(), JSON.stringify({ type: 'entitlement',
    jws: jws(purchase({ signedDate: now + 4_000 })) }));
  const b = purchase({ transactionId: '2000000002', purchaseDate: now - 5_000,
    signedDate: now + 5_000, expiresDate: now + 14 * 86_400_000 });
  await fixture.tunnel.webSocketMessage(sent(), JSON.stringify({ type: 'entitlement', jws: jws(b) }));
  assert.equal(fixture.store.get('entitlement').transactionId, b.transactionId);
  assert.equal(fixture.store.get('entitlement').refundAt, undefined);
  assert.equal(fixture.store.get('entitlement').refundReversedAt, undefined);
  assert.equal((await postNotification(fixture, notification('REFUND', { signedDate: now + 6_000 }))).status, 200);
  assert.equal(await fixture.tunnel.paywalled(), false);
});

test('refund reversal cannot undo a later revocation or restore another period', async () => {
  const fixture = await notificationFixture();
  assert.equal((await postNotification(fixture, notification('REFUND', { signedDate: now + 2_000 }))).status, 200);
  assert.equal((await postNotification(fixture, notification('REVOKE', { signedDate: now + 3_000 }))).status, 200);
  assert.equal((await postNotification(fixture, notification('REFUND_REVERSED', { signedDate: now + 4_000 }))).status, 200);
  assert.equal(await fixture.tunnel.paywalled(), true);
  const b = purchase({ transactionId: '2000000002', purchaseDate: now - 5_000,
    signedDate: now + 5_000, expiresDate: now + 14 * 86_400_000 });
  await fixture.tunnel.webSocketMessage(sent(), JSON.stringify({ type: 'entitlement', jws: jws(b) }));
  assert.equal(await fixture.tunnel.paywalled(), false);
  assert.equal((await postNotification(fixture, notification('REFUND_REVERSED', { signedDate: now + 6_000 }))).status, 200);
  assert.equal(fixture.store.get('entitlement').transactionId, b.transactionId);
  assert.equal(await fixture.tunnel.paywalled(), false);
});

for (const order of [['REFUND', 'REVOKE'], ['REVOKE', 'REFUND']]) {
  test(`equal-date ${order.join(' then ')} remains revoked after refund reversal`, async () => {
    const fixture = await notificationFixture();
    for (const type of order) {
      assert.equal((await postNotification(fixture, notification(type, { signedDate: now + 2_000 }))).status, 200);
    }
    assert.equal((await postNotification(fixture, notification('REFUND_REVERSED', { signedDate: now + 3_000 }))).status, 200);
    assert.equal(await fixture.tunnel.paywalled(), true);
    assert.equal(fixture.store.get('entitlement').revokedAt, now + 2_000);
  });
}

test('a later refund and its reversal cannot remove an earlier independent revocation', async () => {
  const fixture = await notificationFixture();
  assert.equal((await postNotification(fixture, notification('REVOKE', { signedDate: now + 1_000 }))).status, 200);
  assert.equal((await postNotification(fixture, notification('REFUND', { signedDate: now + 2_000 }))).status, 200);
  assert.equal((await postNotification(fixture, notification('REFUND_REVERSED', { signedDate: now + 3_000 }))).status, 200);
  assert.equal(await fixture.tunnel.paywalled(), true);
  assert.equal(fixture.store.get('entitlement').revokedAt, now + 1_000);
});

test('a late revocation before a refund reversal still closes the exact period after restart', async () => {
  const fixture = await notificationFixture();
  assert.equal((await postNotification(fixture, notification('REFUND', { signedDate: now + 1_000 }))).status, 200);
  assert.equal((await postNotification(fixture, notification('REFUND_REVERSED', { signedDate: now + 3_000 }))).status, 200);
  assert.equal(await fixture.tunnel.paywalled(), false);
  const restarted = new relay.Tunnel(fixture.tunnel.ctx, fixture.env);
  fixture.tunnels.set(id, { tunnel: restarted });
  fixture.tunnel = restarted;
  assert.equal((await postNotification(fixture, notification('REVOKE', { signedDate: now + 2_000 }))).status, 200);
  assert.equal(await fixture.tunnel.paywalled(), true);
  assert.equal(fixture.store.get('entitlement').revokedAt, now + 2_000);
  assert.equal((await postNotification(fixture, notification('REFUND_REVERSED', { signedDate: now + 4_000 }))).status, 200);
  assert.equal(await fixture.tunnel.paywalled(), true);
});

test('a genuinely newer exact period B remains active after old A revocation and reversal', async () => {
  const fixture = await notificationFixture();
  assert.equal((await postNotification(fixture, notification('REVOKE', { signedDate: now + 1_000 }))).status, 200);
  const b = purchase({ transactionId: '2000000002', purchaseDate: now - 5_000,
    signedDate: now + 2_000, expiresDate: now + 14 * 86_400_000 });
  const socket = sent();
  await fixture.tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', jws: jws(b) }));
  assert.equal(socket.messages[0].active, true);
  assert.equal(fixture.store.get('entitlement').transactionId, b.transactionId);
  assert.equal((await postNotification(fixture, notification('REFUND_REVERSED', { signedDate: now + 3_000 }))).status, 200);
  assert.equal(fixture.store.get('entitlement').transactionId, b.transactionId);
  assert.equal(await fixture.tunnel.paywalled(), false);
});

test('DID_CHANGE_RENEWAL_STATUS changes willRenew only, leaving expiry and access intact', async () => {
  const fixture = await notificationFixture();
  const expires = fixture.store.get('entitlement').expires;
  for (const autoRenewStatus of [0, 1]) {
    const response = await postNotification(fixture, notification('DID_CHANGE_RENEWAL_STATUS', {
      signedDate: now + 1_000 + autoRenewStatus, renewal: { autoRenewStatus },
      transaction: purchase({ expiresDate: now + 30 * 86_400_000 }),
    }));
    assert.equal(response.status, 200);
    assert.equal(fixture.store.get('entitlement').willRenew, autoRenewStatus === 1);
    assert.equal(fixture.store.get('entitlement').expires, expires);
    assert.equal(await fixture.tunnel.paywalled(), false);
  }
});

test('a newer renewal preference does not block a delayed subscription renewal', async () => {
  const fixture = await notificationFixture();
  const expires = now + 14 * 86_400_000;
  const status = notification('DID_CHANGE_RENEWAL_STATUS', { signedDate: now + 2_000, renewal: { autoRenewStatus: 0 } });
  assert.equal((await postNotification(fixture, status)).status, 200);
  const renewal = notification('DID_RENEW', { signedDate: now + 1_000, transaction: purchase({ expiresDate: expires }) });
  assert.equal((await postNotification(fixture, renewal)).status, 200);
  assert.equal(fixture.store.get('entitlement').expires, expires);
  assert.equal(fixture.store.get('entitlement').willRenew, false);
  assert.equal(await fixture.tunnel.paywalled(), false);
});

test('an older renewal preference cannot overwrite the newer preference', async () => {
  const fixture = await notificationFixture();
  const recent = notification('DID_CHANGE_RENEWAL_STATUS', { signedDate: now + 2_000, renewal: { autoRenewStatus: 0 } });
  assert.equal((await postNotification(fixture, recent)).status, 200);
  const original = structuredClone(fixture.store.get('entitlement'));
  const stale = notification('DID_CHANGE_RENEWAL_STATUS', { signedDate: now + 1_000, renewal: { autoRenewStatus: 1 } });
  assert.equal((await postNotification(fixture, stale)).status, 200);
  assert.deepEqual(fixture.store.get('entitlement'), original);
});

test('a delayed expiry cannot end access granted by a newer device receipt', async () => {
  const fixture = await notificationFixture();
  const expires = now + 14 * 86_400_000;
  const socket = sent();
  await fixture.tunnel.webSocketMessage(socket, JSON.stringify({
    type: 'entitlement', jws: jws(purchase({ signedDate: now + 3_000, expiresDate: expires })),
  }));
  assert.equal(socket.messages[0].active, true);
  const original = structuredClone(fixture.store.get('entitlement'));
  assert.equal((await postNotification(fixture, notification('EXPIRED', { signedDate: now + 2_000 }))).status, 200);
  assert.deepEqual(fixture.store.get('entitlement'), original);
  assert.equal(fixture.store.get('entitlement').expires, expires);
  assert.equal(await fixture.tunnel.paywalled(), false);
});

test('DID_FAIL_TO_RENEW with GRACE_PERIOD preserves access until the signed renewal grace date', async () => {
  const fixture = await notificationFixture();
  const gracePeriodExpiresDate = now + 3 * 86_400_000;
  const response = await postNotification(fixture, notification('DID_FAIL_TO_RENEW', {
    subtype: 'GRACE_PERIOD', transaction: purchase({ expiresDate: now - 1 }), renewal: { gracePeriodExpiresDate, productId: 'org.luff.taupe.tunnel.yearly', isInBillingRetryPeriod: true },
  }));
  assert.equal(response.status, 200);
  assert.equal(fixture.store.get('entitlement').expires, gracePeriodExpiresDate);
  assert.equal(await fixture.tunnel.paywalled(), false);
});

test('TEST and unknown notification types are acknowledged without changing entitlements', async () => {
  const fixture = await notificationFixture();
  const original = structuredClone(fixture.store.get('entitlement'));
  for (const payload of [notification('TEST', { transaction: null }), notification('FUTURE_EVENT')]) {
    assert.equal((await postNotification(fixture, payload)).status, 200);
    assert.deepEqual(fixture.store.get('entitlement'), original);
  }
});

test('an unknown original transaction is acknowledged without changing another library', async () => {
  const fixture = await notificationFixture();
  const original = structuredClone(fixture.store.get('entitlement'));
  const response = await postNotification(fixture, notification('REFUND', { transaction: purchase({ originalTransactionId: 'unknown' }) }));
  assert.equal(response.status, 200);
  assert.deepEqual(fixture.store.get('entitlement'), original);
});

test('notificationUUID replay cannot restore access after a later refund', async () => {
  const fixture = await notificationFixture();
  const renewed = notification('DID_RENEW', { transaction: purchase({ expiresDate: now + 14 * 86_400_000 }) });
  assert.equal((await postNotification(fixture, renewed)).status, 200);
  assert.equal((await postNotification(fixture, notification('REFUND', { signedDate: now + 2_000 }))).status, 200);
  const refunded = structuredClone(fixture.store.get('entitlement'));
  assert.equal((await postNotification(fixture, renewed)).status, 200);
  assert.deepEqual(fixture.store.get('entitlement'), refunded);
  assert.equal(await fixture.tunnel.paywalled(), true);
});

test('notificationUUID is applied only once even when a replay carries a newer signed date', async () => {
  const fixture = await notificationFixture();
  const renewed = notification('DID_RENEW', { transaction: purchase({ expiresDate: now + 14 * 86_400_000 }) });
  assert.equal((await postNotification(fixture, renewed)).status, 200);
  const original = structuredClone(fixture.store.get('entitlement'));
  const replay = notification('REFUND', { notificationUUID: renewed.notificationUUID, signedDate: now + 2_000 });
  assert.equal((await postNotification(fixture, replay)).status, 200);
  assert.deepEqual(fixture.store.get('entitlement'), original, 'deduplication uses UUID rather than only signed-date ordering');
});

test('concurrent notificationUUID retries invoke the tunnel update only once', async () => {
  const fixture = await notificationFixture();
  const updateEntitlement = fixture.tunnel.updateEntitlement.bind(fixture.tunnel);
  let deliveries = 0;
  fixture.tunnel.updateEntitlement = async update => {
    deliveries += 1;
    return updateEntitlement(update);
  };
  const signed = jws(notification('DID_RENEW', { transaction: purchase({ expiresDate: now + 14 * 86_400_000 }) }));
  const responses = await Promise.all([postNotification(fixture, signed), postNotification(fixture, signed)]);
  assert.deepEqual(responses.map(response => response.status), [200, 200]);
  assert.equal(deliveries, 1);
});

test('a stale device receipt cannot restore access revoked by a newer server notification', async () => {
  const fixture = await notificationFixture();
  assert.equal((await postNotification(fixture, notification('REVOKE'))).status, 200);
  const revoked = structuredClone(fixture.store.get('entitlement'));
  const socket = sent();
  await fixture.tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', jws: fixture.receipt }));
  assert.equal(socket.messages[0].active, false);
  assert.deepEqual(fixture.store.get('entitlement'), revoked);
  assert.equal(await fixture.tunnel.paywalled(), true);
});

test('a late end for old period A cannot revoke newer same-chain period B, but B refund can', async () => {
  const fixture = await notificationFixture();
  const b = purchase({ transactionId: '2000000002', purchaseDate: now - 5_000,
    signedDate: now + 2_000, expiresDate: now + 14 * 86_400_000 });
  const socket = sent();
  await fixture.tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', jws: jws(b) }));
  assert.equal(socket.messages[0].active, true);
  assert.equal(fixture.store.get('entitlement').transactionId, b.transactionId);
  assert.equal((await postNotification(fixture, notification('REFUND', { signedDate: now + 4_000 }))).status, 200);
  assert.equal(fixture.store.get('entitlement').transactionId, b.transactionId);
  assert.equal(fixture.store.get('entitlement').expires, b.expiresDate);
  assert.equal(await fixture.tunnel.paywalled(), false);
  assert.equal((await postNotification(fixture, notification('REFUND', { signedDate: now + 5_000, transaction: b }))).status, 200);
  assert.equal(fixture.store.get('entitlement').transactionId, b.transactionId);
  assert.equal(await fixture.tunnel.paywalled(), true);
});

for (const type of ['EXPIRED', 'GRACE_PERIOD_EXPIRED', 'REVOKE']) {
  test(`late ${type} for old period A leaves newer same-chain B active`, async () => {
    const fixture = await notificationFixture();
    const b = purchase({ transactionId: '2000000002', purchaseDate: now - 5_000,
      signedDate: now + 2_000, expiresDate: now + 14 * 86_400_000 });
    await fixture.tunnel.webSocketMessage(sent(), JSON.stringify({ type: 'entitlement', jws: jws(b) }));
    assert.equal((await postNotification(fixture, notification(type, { signedDate: now + 4_000 }))).status, 200);
    assert.equal(fixture.store.get('entitlement').transactionId, b.transactionId);
    assert.equal(fixture.store.get('entitlement').expires, b.expiresDate);
    assert.equal(await fixture.tunnel.paywalled(), false);
  });
}

test('signed B renewal restores access after A refund even when B was signed earlier', async () => {
  const fixture = await notificationFixture();
  assert.equal((await postNotification(fixture, notification('REFUND', { signedDate: now + 4_000 }))).status, 200);
  assert.equal(await fixture.tunnel.paywalled(), true);
  const b = purchase({ transactionId: '2000000002', purchaseDate: now - 5_000,
    signedDate: now + 2_000, expiresDate: now + 14 * 86_400_000 });
  assert.equal((await postNotification(fixture, notification('DID_RENEW', {
    signedDate: now + 2_000, transaction: b,
  }))).status, 200);
  assert.equal(fixture.store.get('entitlement').transactionId, b.transactionId);
  assert.equal(fixture.store.get('entitlement').expires, b.expiresDate);
  assert.equal(await fixture.tunnel.paywalled(), false);
});

test('newer B proof signed before A refund restores same-chain access; stale A proof cannot', async () => {
  const fixture = await notificationFixture();
  assert.equal((await postNotification(fixture, notification('REFUND', { signedDate: now + 4_000 }))).status, 200);
  assert.equal(await fixture.tunnel.paywalled(), true);
  const b = purchase({ transactionId: '2000000002', purchaseDate: now - 5_000,
    signedDate: now + 2_000, expiresDate: now + 14 * 86_400_000 });
  const restored = sent();
  await fixture.tunnel.webSocketMessage(restored, JSON.stringify({ type: 'entitlement', jws: jws(b) }));
  assert.equal(restored.messages[0].active, true);
  assert.equal(fixture.store.get('entitlement').transactionId, b.transactionId);
  const stale = sent();
  await fixture.tunnel.webSocketMessage(stale, JSON.stringify({
    type: 'entitlement', jws: jws(purchase({ signedDate: now + 6_000, expiresDate: now + 30 * 86_400_000 })),
  }));
  assert.equal(stale.messages[0].active, true, 'current B remains active');
  assert.equal(fixture.store.get('entitlement').transactionId, b.transactionId);
  assert.equal(fixture.store.get('entitlement').expires, b.expiresDate);
});

test('terminal event wins an equal signed date for the same exact transaction in either arrival order', async () => {
  for (const order of [['DID_RENEW', 'REFUND'], ['REFUND', 'DID_RENEW']]) {
    const fixture = await notificationFixture();
    for (const type of order) {
      assert.equal((await postNotification(fixture, notification(type, { signedDate: now + 2_000 }))).status, 200);
    }
    assert.equal(await fixture.tunnel.paywalled(), true, order.join(' then '));
    assert.equal(fixture.store.get('entitlement').endedAt, now + 2_000);
  }
});

test('old A grace cannot replace newer same-chain B', async () => {
  const fixture = await notificationFixture();
  const b = purchase({ transactionId: '2000000002', purchaseDate: now - 5_000,
    signedDate: now + 2_000, expiresDate: now + 14 * 86_400_000 });
  await fixture.tunnel.webSocketMessage(sent(), JSON.stringify({ type: 'entitlement', jws: jws(b) }));
  const response = await postNotification(fixture, notification('DID_FAIL_TO_RENEW', {
    signedDate: now + 4_000, subtype: 'GRACE_PERIOD',
    transaction: purchase({ expiresDate: now - 1 }),
    renewal: { gracePeriodExpiresDate: now + 3 * 86_400_000,
      productId: 'org.luff.taupe.tunnel.yearly', isInBillingRetryPeriod: true },
  }));
  assert.equal(response.status, 200);
  assert.equal(fixture.store.get('entitlement').transactionId, b.transactionId);
  assert.equal(fixture.store.get('entitlement').expires, b.expiresDate);
  assert.equal(await fixture.tunnel.paywalled(), false);
});

test('legacy record without a transaction ID holds ambiguous end until a newer exact proof arrives', async () => {
  const fixture = await notificationFixture();
  const legacy = { ...fixture.store.get('entitlement') };
  delete legacy.transactionId;
  delete legacy.purchaseDate;
  fixture.store.set('entitlement', legacy);
  assert.equal((await postNotification(fixture, notification('REFUND', { signedDate: now + 4_000 }))).status, 200);
  assert.equal(await fixture.tunnel.paywalled(), true);
  assert.equal(fixture.store.get('entitlement').transactionId, undefined);
  assert.equal(fixture.store.get('entitlement').legacyEndTransactionId, '2000000001');
  const stale = sent();
  await fixture.tunnel.webSocketMessage(stale, JSON.stringify({
    type: 'entitlement', jws: jws(purchase({ signedDate: now + 6_000 })),
  }));
  assert.equal(stale.messages[0].active, false);
  const b = purchase({ transactionId: '2000000002', purchaseDate: now - 5_000,
    signedDate: now + 2_000, expiresDate: now + 14 * 86_400_000 });
  const restored = sent();
  await fixture.tunnel.webSocketMessage(restored, JSON.stringify({ type: 'entitlement', jws: jws(b) }));
  assert.equal(restored.messages[0].active, true);
  assert.equal(fixture.store.get('entitlement').transactionId, b.transactionId);
  assert.equal(await fixture.tunnel.paywalled(), false);
});

test('historical active B without an ID ignores ambiguous A renewal, holds A refund, then accepts exact B proof', async () => {
  const fixture = await notificationFixture();
  const b = purchase({ transactionId: '2000000002', purchaseDate: now - 5_000,
    signedDate: now + 2_000, expiresDate: now + 14 * 86_400_000 });
  const legacyB = { ...fixture.store.get('entitlement'), expires: b.expiresDate,
    transactionDate: b.signedDate, proofDate: b.signedDate };
  delete legacyB.transactionId;
  delete legacyB.purchaseDate;
  fixture.store.set('entitlement', legacyB);
  assert.equal((await postNotification(fixture, notification('DID_RENEW', {
    signedDate: now + 4_000, transaction: purchase({ expiresDate: now + 30 * 86_400_000 }),
  }))).status, 200);
  assert.equal(fixture.store.get('entitlement').expires, b.expiresDate);
  assert.equal(fixture.store.get('entitlement').transactionId, undefined);
  assert.equal((await postNotification(fixture, notification('REFUND', { signedDate: now + 5_000 }))).status, 200);
  assert.equal(await fixture.tunnel.paywalled(), true, 'ambiguous legacy end holds access conservatively');
  const restored = sent();
  await fixture.tunnel.webSocketMessage(restored, JSON.stringify({ type: 'entitlement', jws: jws(b) }));
  assert.equal(restored.messages[0].active, true);
  assert.equal(fixture.store.get('entitlement').transactionId, b.transactionId);
});

test('historical ended record without an ID requires a proof signed after its unknown end', async () => {
  const fixture = await notificationFixture();
  const legacy = { ...fixture.store.get('entitlement'), expires: now,
    checked: now, notificationDate: now + 4_000, endedAt: now + 4_000 };
  delete legacy.transactionId;
  delete legacy.purchaseDate;
  fixture.store.set('entitlement', legacy);
  const b = purchase({ transactionId: '2000000002', purchaseDate: now - 5_000,
    signedDate: now + 2_000, expiresDate: now + 14 * 86_400_000 });
  const premature = sent();
  await fixture.tunnel.webSocketMessage(premature, JSON.stringify({ type: 'entitlement', jws: jws(b) }));
  assert.equal(premature.messages[0].active, false);
  const refreshed = sent();
  await fixture.tunnel.webSocketMessage(refreshed, JSON.stringify({
    type: 'entitlement', jws: jws({ ...b, signedDate: now + 5_000 }),
  }));
  assert.equal(refreshed.messages[0].active, true);
  assert.equal(fixture.store.get('entitlement').transactionId, b.transactionId);
});

test('original-to-tunnel registration scopes Sandbox and Production and reads an old matching key', async () => {
  const fixture = await notificationFixture();
  const key = 'original:Sandbox:2000000001';
  assert.equal(fixture.indexState.store.get(key).tunnel, id);
  fixture.indexState.store.delete(key);
  fixture.indexState.store.set('original:2000000001', { tunnel: id, environment: 'Sandbox' });
  const expires = now + 14 * 86_400_000;
  assert.equal((await postNotification(fixture, notification('DID_RENEW', {
    transaction: purchase({ expiresDate: expires }),
  }))).status, 200);
  assert.equal(fixture.store.get('entitlement').expires, expires);
  fixture.indexState.store.set('original:2000000001', { tunnel: id, environment: 'Production' });
  const unchanged = structuredClone(fixture.store.get('entitlement'));
  assert.equal((await postNotification(fixture, notification('REFUND'))).status, 200);
  assert.deepEqual(fixture.store.get('entitlement'), unchanged);
});

test('a signed notification without an exact transaction identity is refused', async () => {
  const fixture = await notificationFixture();
  const unchanged = structuredClone(fixture.store.get('entitlement'));
  assert.equal((await postNotification(fixture, notification('REFUND', {
    transaction: purchase({ transactionId: undefined }),
  }))).status, 400);
  assert.deepEqual(fixture.store.get('entitlement'), unchanged);
});

for (const layer of ['outer', 'transaction', 'renewal']) {
  test(`a bad ${layer} JWS signature returns 400 and leaves the entitlement unchanged`, async () => {
    const fixture = await notificationFixture();
    const original = structuredClone(fixture.store.get('entitlement'));
    const payload = notification('REFUND', { renewal: { autoRenewStatus: 0 } });
    if (layer === 'transaction') payload.data.signedTransactionInfo = corruptSignature(payload.data.signedTransactionInfo);
    if (layer === 'renewal') payload.data.signedRenewalInfo = corruptSignature(payload.data.signedRenewalInfo);
    const signed = layer === 'outer' ? corruptSignature(jws(payload)) : jws(payload);
    const response = await postNotification(fixture, signed);
    assert.equal(response.status, 400);
    assert.deepEqual(fixture.store.get('entitlement'), original);
  });
}

for (const layer of ['data', 'transaction']) {
  test(`notifications for the wrong ${layer} bundle are refused`, async () => {
    const fixture = await notificationFixture();
    const original = structuredClone(fixture.store.get('entitlement'));
    const payload = notification('REFUND', layer === 'data'
      ? { data: { bundleId: 'org.marginalia.reader' } }
      : { transaction: purchase({ bundleId: 'org.marginalia.reader' }) });
    assert.equal((await postNotification(fixture, payload)).status, 400);
    assert.deepEqual(fixture.store.get('entitlement'), original);
  });
}

test('notification data must satisfy the environment allowlist', async () => {
  const fixture = await notificationFixture();
  const original = structuredClone(fixture.store.get('entitlement'));
  fixture.env.APPSTORE_ENVIRONMENTS = 'Production';
  const response = await postNotification(fixture, notification('REFUND'));
  assert.equal(response.status, 400);
  assert.deepEqual(fixture.store.get('entitlement'), original);
});

for (const layer of ['transaction', 'renewal']) {
  test(`notification ${layer} environment must match the signed outer data`, async () => {
    const fixture = await notificationFixture();
    const original = structuredClone(fixture.store.get('entitlement'));
    const payload = notification('REFUND', layer === 'transaction'
      ? { transaction: purchase({ environment: 'Production' }) }
      : { renewal: { environment: 'Production', autoRenewStatus: 0 } });
    assert.equal((await postNotification(fixture, payload)).status, 400);
    assert.deepEqual(fixture.store.get('entitlement'), original);
  });
}

test('a device\'s push token keeps its own app topic, and only a known one', async () => {
  const { tunnel, store } = tunnelWith({});
  const device = { ...sent(), deserializeAttachment: () => ({ device: 'phone', platform: 'iOS', at: now }) };
  await tunnel.webSocketMessage(device, JSON.stringify({ type: 'push-token', token: 'a'.repeat(64), environment: 'production', topic: 'org.luff.taupe' }));
  assert.deepEqual({ ...store.get('push:phone'), at: 0 }, { token: 'a'.repeat(64), environment: 'production', at: 0, topic: 'org.luff.taupe' });
  await tunnel.webSocketMessage(device, JSON.stringify({ type: 'push-token', token: 'b'.repeat(64), environment: 'development', topic: 'com.example.other' }));
  assert.equal(store.get('push:phone').topic, undefined);
});

test('a wake-up goes out under the device\'s app topic', async () => {
  const seen = [];
  const fakeFetch = async (url, init) => { seen.push({ url, topic: init.headers['apns-topic'] }); return new Response(null, { status: 200 }); };
  const settings = { ...globalThis.RELAY_TEST_DEFAULTS, APNS_KEY_P8: chain.leafKey.export({ type: 'pkcs8', format: 'pem' }), APNS_KEY_ID: 'ABCDEFGHIJ',
    APNS_PRODUCTION_KEY_P8: chain.leafKey.export({ type: 'pkcs8', format: 'pem' }), APNS_PRODUCTION_KEY_ID: 'TAUPEPROD1',
    APNS_TEAM_ID: 'SYNTHTEAM1', APNS_TOPIC: 'org.marginalia.reader' };
  await relay.sendBackgroundPush(settings, { token: 'a'.repeat(64), environment: 'production', at: now, topic: 'org.luff.taupe' }, fakeFetch);
  await relay.sendBackgroundPush(settings, { token: 'b'.repeat(64), environment: 'development', at: now }, fakeFetch);
  assert.equal(seen[0].topic, 'org.luff.taupe');
  assert.match(seen[0].url, /^https:\/\/api\.push\.apple\.com\//);
  assert.equal(seen[1].topic, 'org.marginalia.reader');
  assert.match(seen[1].url, /sandbox/);
});


// Grace receipts travel through the real device websocket entry point and strict verifier.
const graceRenewal = (extra = {}) => ({ environment: 'Sandbox', originalTransactionId: '2000000001',
  productId: 'org.luff.taupe.tunnel.yearly', isInBillingRetryPeriod: true,
  gracePeriodExpiresDate: now + 60_000, signedDate: now + 100, ...extra });
async function deviceGrace({ transaction = purchase({ expiresDate: now - 1 }), renewal = graceRenewal(), encoded, settings = {} } = {}) {
  const fixture = tunnelWith({ ...trusted, ...settings }, { app: 'taupe' });
  const socket = sent();
  await fixture.tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', jws: jws(transaction),
    ...(renewal === null ? {} : { renewalJWS: encoded ?? jws(renewal) }) }));
  return { ...fixture, socket };
}
async function grantRegisteredGrace(fixture, source) {
  if (source === 'device') {
    const socket = sent();
    await fixture.tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement',
      jws: jws(purchase({ expiresDate: now - 1, signedDate: now + 2_000 })),
      renewalJWS: jws(graceRenewal({ signedDate: now + 4_000 })) }));
    assert.equal(socket.messages[0].active, true);
  } else {
    assert.equal((await postNotification(fixture, notification('DID_FAIL_TO_RENEW', {
      signedDate: now + 4_000, subtype: 'GRACE_PERIOD',
      transaction: purchase({ expiresDate: now - 1 }),
      renewal: { gracePeriodExpiresDate: now + 60_000,
        productId: 'org.luff.taupe.tunnel.yearly', isInBillingRetryPeriod: true },
    }))).status, 200);
  }
  assert.equal(fixture.store.get('entitlement').expires, now + 60_000);
}
for (const source of ['device', 'notification']) for (const graceFirst of [false, true]) for (const restart of [false, true]) {
  test(`same-period grace horizon survives refund/reversal (source=${source}, graceFirst=${graceFirst}, restart=${restart})`, async () => {
    const fixture = await notificationFixture();
    if (graceFirst) await grantRegisteredGrace(fixture, source);
    assert.equal((await postNotification(fixture, notification('REFUND', { signedDate: now + 1_000 }))).status, 200);
    assert.equal(await fixture.tunnel.paywalled(), true);
    if (restart) {
      const restarted = new relay.Tunnel(fixture.tunnel.ctx, fixture.env);
      fixture.tunnels.set(id, { tunnel: restarted });
      fixture.tunnel = restarted;
    }
    assert.equal((await postNotification(fixture, notification('REFUND_REVERSED', {
      signedDate: now + 3_000, transaction: purchase({ expiresDate: now - 1 }),
    }))).status, 200);
    if (!graceFirst) await grantRegisteredGrace(fixture, source);
    assert.equal(fixture.store.get('entitlement').expires, now + 60_000);
    assert.equal(await fixture.tunnel.paywalled(), false);
    assert.equal(fixture.store.get('entitlement').positiveExpires, now + 60_000);
  });
}
test('an older same-period paid proof cannot replace a newer verified device-grace horizon', async () => {
  const fixture = await notificationFixture();
  await grantRegisteredGrace(fixture, 'device');
  assert.equal(fixture.store.get('entitlement').positiveAt, now + 4_000);
  const older = sent();
  await fixture.tunnel.webSocketMessage(older, JSON.stringify({ type: 'entitlement',
    jws: jws(purchase({ signedDate: now + 3_000, expiresDate: now + 30_000 })) }));
  assert.equal(older.messages[0].active, true, 'the existing grace remains active');
  assert.equal(fixture.store.get('entitlement').positiveExpires, now + 60_000);
  assert.equal(fixture.store.get('entitlement').expires, now + 60_000);
});
test('revocation still ends restored grace, and newer B resets A grace horizon', async () => {
  const fixture = await notificationFixture();
  await grantRegisteredGrace(fixture, 'device');
  assert.equal((await postNotification(fixture, notification('REFUND', { signedDate: now + 1_000 }))).status, 200);
  assert.equal((await postNotification(fixture, notification('REFUND_REVERSED', {
    signedDate: now + 3_000, transaction: purchase({ expiresDate: now - 1 }),
  }))).status, 200);
  assert.equal(fixture.store.get('entitlement').expires, now + 60_000);
  assert.equal((await postNotification(fixture, notification('REVOKE', { signedDate: now + 2_000 }))).status, 200);
  assert.equal(await fixture.tunnel.paywalled(), true);
  assert.equal(fixture.store.get('entitlement').positiveExpires, now + 60_000);
  const b = purchase({ transactionId: '2000000002', purchaseDate: now - 5_000,
    signedDate: now + 5_000, expiresDate: now + 30_000 });
  const socket = sent();
  await fixture.tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', jws: jws(b) }));
  assert.equal(socket.messages[0].active, true);
  assert.equal(fixture.store.get('entitlement').transactionId, b.transactionId);
  assert.equal(fixture.store.get('entitlement').expires, b.expiresDate);
  assert.equal(fixture.store.get('entitlement').positiveExpires, b.expiresDate);
  assert.equal((await postNotification(fixture, notification('REFUND', { signedDate: now + 6_000 }))).status, 200);
  assert.equal(await fixture.tunnel.paywalled(), false);
});
for (const environment of ['Sandbox', 'Production']) test(`verified matching ${environment} grace extends an expired transaction`, async () => {
  const fixture = await deviceGrace({ transaction: purchase({ expiresDate: now - 1, environment }), renewal: graceRenewal({ environment }) });
  assert.equal(fixture.socket.messages[0].active, true);
  assert.equal(fixture.store.get('entitlement').expires, now + 60_000);
});
for (const [name, renewal] of [
  ['missing renewal', null], ['different original', graceRenewal({ originalTransactionId: 'other' })],
  ['different product', graceRenewal({ productId: 'org.luff.taupe.tunnel.monthly' })],
  ['different environment', graceRenewal({ environment: 'Production' })],
  ['retry without grace', graceRenewal({ gracePeriodExpiresDate: undefined })],
  ['expired grace', graceRenewal({ gracePeriodExpiresDate: now - 1 })],
  ['nonretry grace', graceRenewal({ isInBillingRetryPeriod: false })],
  ['invalid deadline', graceRenewal({ gracePeriodExpiresDate: 'tomorrow' })],
]) test(`expired transaction denies ${name}`, async () => {
  const fixture = await deviceGrace({ renewal });
  assert.equal(fixture.socket.messages[0].active, false);
  assert.equal(fixture.store.has('entitlement'), false);
});
test('renewal proof must independently verify its Apple signature and chain', async () => {
  for (const encoded of [corruptSignature(jws(graceRenewal())), (() => { const other = makeChain(); return jws(graceRenewal(), { key: other.leafKey, x5c: other.x5c }); })()]) {
    const fixture = await deviceGrace({ encoded });
    assert.equal(fixture.socket.messages[0].active, false);
  }
});
test('renewal proof obeys environment allowlist independently', async () => {
  const fixture = await deviceGrace({ settings: { APPSTORE_ENVIRONMENTS: 'Production' } });
  assert.equal(fixture.socket.messages[0].active, false);
});
test('revoked transaction cannot be extended by genuine renewal proof', async () => {
  const fixture = await deviceGrace({ transaction: purchase({ expiresDate: now - 1, revocationDate: now - 2 }) });
  assert.equal(fixture.socket.messages[0].active, false);
});
test('malformed renewal field fails closed even beside a paid receipt', async () => {
  const fixture = await deviceGrace({ transaction: purchase(), encoded: 42 });
  assert.equal(fixture.socket.messages[0].active, false);
});
test('future renewal proof cannot revive an old transaction after refund', async () => {
  const fixture = await notificationFixture();
  await postNotification(fixture, notification('REFUND', { signedDate: now + 1_000 }));
  const socket = sent();
  await fixture.tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement',
    jws: jws(purchase({ expiresDate: now - 1 })), renewalJWS: jws(graceRenewal({ signedDate: now + 2_000 })) }));
  assert.equal(socket.messages[0].active, false);
  assert.equal(await fixture.tunnel.paywalled(), true);
});
test('older expiry notification cannot undo a newer verified grace proof', async () => {
  const fixture = await notificationFixture();
  const socket = sent();
  await fixture.tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement',
    jws: jws(purchase({ expiresDate: now - 1 })), renewalJWS: jws(graceRenewal({ signedDate: now + 3_000 })) }));
  await postNotification(fixture, notification('EXPIRED', { signedDate: now + 2_000 }));
  assert.equal(fixture.store.get('entitlement').expires, now + 60_000);
  await postNotification(fixture, notification('REFUND', { signedDate: now + 4_000 }));
  assert.equal(await fixture.tunnel.paywalled(), true);
});
test('an older refund reversal merges history without shortening a newer device-grace proof', async () => {
  const fixture = await notificationFixture();
  const socket = sent();
  await fixture.tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement',
    jws: jws(purchase({ expiresDate: now - 1, signedDate: now + 1_000 })),
    renewalJWS: jws(graceRenewal({ signedDate: now + 3_000 })) }));
  assert.equal(socket.messages[0].active, true);
  assert.equal(fixture.store.get('entitlement').expires, now + 60_000);
  assert.equal((await postNotification(fixture, notification('REFUND_REVERSED', {
    signedDate: now + 2_000, transaction: purchase({ expiresDate: now - 1 }),
  }))).status, 200);
  assert.equal(fixture.store.get('entitlement').expires, now + 60_000);
  assert.equal((await postNotification(fixture, notification('REFUND', { signedDate: now + 1_500 }))).status, 200);
  assert.equal(await fixture.tunnel.paywalled(), false);
});
test('an older refund reversal merges history without shortening a newer notification-grace period', async () => {
  const fixture = await notificationFixture();
  assert.equal((await postNotification(fixture, notification('DID_FAIL_TO_RENEW', {
    signedDate: now + 3_000, subtype: 'GRACE_PERIOD',
    transaction: purchase({ expiresDate: now - 1 }),
    renewal: { gracePeriodExpiresDate: now + 60_000,
      productId: 'org.luff.taupe.tunnel.yearly', isInBillingRetryPeriod: true },
  }))).status, 200);
  assert.equal(fixture.store.get('entitlement').expires, now + 60_000);
  assert.equal((await postNotification(fixture, notification('REFUND_REVERSED', {
    signedDate: now + 2_000, transaction: purchase({ expiresDate: now - 1 }),
  }))).status, 200);
  assert.equal(fixture.store.get('entitlement').expires, now + 60_000);
  assert.equal((await postNotification(fixture, notification('REFUND', { signedDate: now + 1_500 }))).status, 200);
  assert.equal(await fixture.tunnel.paywalled(), false);
});
test('new paid transaction after refund can restore service', async () => {
  const fixture = await notificationFixture();
  await postNotification(fixture, notification('REFUND', { signedDate: now + 1_000 }));
  const socket = sent();
  await fixture.tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement',
    jws: jws(purchase({ transactionId: '2000000002', purchaseDate: now - 5_000,
      signedDate: now + 2_000 })) }));
  assert.equal(socket.messages[0].active, true);
  assert.equal(fixture.store.get('entitlement').transactionId, '2000000002');
});

test('new paid period supersedes grace even when renewal proof was signed later', async () => {
  const fixture = await deviceGrace({ renewal: graceRenewal({ signedDate: now + 3_000 }) });
  const socket = sent();
  await fixture.tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement',
    jws: jws(purchase({ transactionId: '2000000002', purchaseDate: now - 5_000,
      signedDate: now + 2_000, expiresDate: now + 7 * 86_400_000 })) }));
  assert.equal(socket.messages[0].active, true);
  assert.equal(fixture.store.get('entitlement').transactionId, '2000000002');
  assert.equal(fixture.store.get('entitlement').expires, now + 7 * 86_400_000);
});

test('later same-period proof or activation cannot undo a terminal refund', async () => {
  const fixture = await notificationFixture();
  assert.equal((await postNotification(fixture, notification('REFUND', { signedDate: now + 1_000 }))).status, 200);
  const proof = sent();
  await fixture.tunnel.webSocketMessage(proof, JSON.stringify({ type: 'entitlement',
    jws: jws(purchase({ signedDate: now + 5_000, expiresDate: now + 30 * 86_400_000 })) }));
  assert.equal(proof.messages[0].active, false);
  assert.equal((await postNotification(fixture, notification('DID_RENEW', {
    signedDate: now + 6_000, transaction: purchase({ expiresDate: now + 30 * 86_400_000 }),
  }))).status, 200);
  assert.equal(await fixture.tunnel.paywalled(), true);
  assert.equal(fixture.store.get('entitlement').transactionId, '2000000001');
});
for (const [name, renewal] of [
  ['wrong product', graceRenewal({ productId: 'org.luff.taupe.tunnel.monthly' })],
  ['retry without deadline', graceRenewal({ gracePeriodExpiresDate: undefined })],
  ['past deadline', graceRenewal({ gracePeriodExpiresDate: now - 1 })],
  ['not retrying', graceRenewal({ isInBillingRetryPeriod: false })],
]) test(`grace notification rejects ${name} without changing paid access`, async () => {
  const fixture = await notificationFixture();
  const expires = fixture.store.get('entitlement').expires;
  const response = await postNotification(fixture, notification('DID_FAIL_TO_RENEW', {
    subtype: 'GRACE_PERIOD', transaction: purchase({ expiresDate: now - 1 }), renewal,
  }));
  assert.equal(response.status, 400);
  assert.equal(fixture.store.get('entitlement').expires, expires);
});

// MARK: Coverage by library and kind

test('the library token matches the apps’ vector', async () => {
  assert.equal(await relay.libraryAccountToken('abc'), '74399513-46f0-12b6-8c2c-4e0119b364ee');
});

test('tool namespaces map to the kind of data a purchase covers', () => {
  assert.equal(relay.kindOfTool('library__status'), null);
  assert.equal(relay.kindOfTool('listening_podcasts__read'), 'podcasts');
  assert.equal(relay.kindOfTool('listening.podcasts__read'), 'podcasts');
  assert.equal(relay.kindOfTool('reading.books__setPlan'), 'books');
  assert.equal(relay.kindOfTool('reading.projects__list'), 'books');
  assert.equal(relay.kindOfTool('reading.saved__list'), 'saved');
  assert.equal(relay.kindOfTool('notes__notes'), 'notes');
  assert.equal(relay.kindOfTool('weather__now'), 'other');
});

test('another app’s purchase in this library covers its kind on this tunnel; a bare library ID or another library never does', async () => {
  const token = await relay.libraryAccountToken('lib-1');
  const { tunnel, store } = tunnelWith({ TUNNEL_PAYWALL: 'on', ...trusted }, { app: 'sepia', library: 'lib-1' });
  assert.equal(await tunnel.paywalled(), true);
  assert.deepEqual(await tunnel.coveredKinds(), []);

  const socket = sent();
  await tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', jws: jws(purchase()) }));
  assert.deepEqual(socket.messages.at(-1), { type: 'entitlement', active: false, reason: 'This purchase is not tied to this library.' });
  await tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', jws: jws(purchase({ appAccountToken: await relay.libraryAccountToken('lib-2') })) }));
  assert.equal(socket.messages.at(-1).reason, 'This purchase is for another library.');
  assert.deepEqual(await tunnel.coveredKinds(), []);

  await tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', jws: jws(purchase({ appAccountToken: token.toUpperCase() })) }));
  assert.equal(socket.messages.at(-1).active, true);
  assert.equal(socket.messages.at(-1).kind, 'podcasts');
  assert.deepEqual(await tunnel.coveredKinds(), ['podcasts']);
  assert.equal(await tunnel.paywalled(), false);
  assert.equal(store.get('entitlement'), undefined, 'Sepia’s own subscription is still missing');

  const other = tunnelWith({ TUNNEL_PAYWALL: 'on', ...trusted }, { app: 'tawny', library: 'lib-1' });
  assert.deepEqual(await other.tunnel.coveredKinds(), [], 'coverage is never shared between tunnels by library ID');
});

test('Taupe’s own purchase still works without a token, and with the right one', async () => {
  const { tunnel } = tunnelWith({ TUNNEL_PAYWALL: 'on', ...trusted }, { app: 'taupe', library: 'lib-1' });
  const socket = sent();
  await tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', jws: jws(purchase()) }));
  assert.equal(socket.messages.at(-1).active, true);
  assert.deepEqual(await tunnel.coveredKinds(), ['podcasts']);
  const wrong = tunnelWith({ TUNNEL_PAYWALL: 'on', ...trusted }, { app: 'taupe', library: 'lib-1' });
  await wrong.tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', jws: jws(purchase({ appAccountToken: await relay.libraryAccountToken('lib-2') })) }));
  assert.equal(socket.messages.at(-1).reason, 'This purchase is for another library.');
});

test('with the paywall off every kind is open', async () => {
  assert.equal(await tunnelWith({}, { app: 'sepia' }).tunnel.coveredKinds(), null);
});

test('several proofs in one frame: space-separated, each with an optional ~renewal; the one-proof form still works', async () => {
  const token = await relay.libraryAccountToken('lib-1');
  const { tunnel, store } = tunnelWith({ TUNNEL_PAYWALL: 'on', ...trusted, APP_PURCHASES: JSON.stringify({ sepia: { bundleId: 'org.example.sepia', products: ['org.example.sepia.pro.'] } }) },
    { app: 'sepia', library: 'lib-1' });
  const socket = sent();
  const taupe = jws(purchase({ appAccountToken: token }));
  const sepia = jws(purchase({ bundleId: 'org.example.sepia', productId: 'org.example.sepia.pro.yearly', originalTransactionId: '3000000001', transactionId: '3000000001', appAccountToken: token }));
  await tunnel.webSocketMessage(socket, JSON.stringify({ type: 'entitlement', jws: `${taupe}~${jws({ originalTransactionId: '2000000001', productId: 'org.luff.taupe.tunnel.yearly', environment: 'Sandbox', signedDate: now })} ${sepia} bad~a~b` }));
  assert.equal(socket.messages.length, 3);
  assert.equal(socket.messages[0].kind, 'podcasts');
  assert.equal(socket.messages[1].active, true);
  assert.equal(socket.messages[2].reason, 'Invalid proof.');
  assert.deepEqual((await tunnel.coveredKinds()).sort(), ['books', 'podcasts']);
  assert.equal(store.get('entitlement').product, 'org.example.sepia.pro.yearly');
});
