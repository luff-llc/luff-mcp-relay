// The adapter and the caller bridge as separate processes, through a local relay
// running in the Workers runtime.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { TOOLS } from '../fixtures/fake-upstream.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '../../..');
const deviceBin = resolve(here, '../bin/ligature-device.mjs');
const bridgeBin = join(root, 'packages/marginalia-connect/bin/marginalia-connect.mjs');
const fixture = join(here, '../fixtures/fake-upstream.mjs');
const port = 18000 + randomBytes(2).readUInt16BE() % 10000;
const origin = `http://localhost:${port}`;
const scratch = mkdtempSync(join(tmpdir(), 'ligature-device-relay-'));
const stateDir = join(scratch, 'device');
const children = new Set();
const pause = ms => new Promise(done => setTimeout(done, ms));

/// A child process whose stderr can be awaited line by line.
function launch(args, { group = false, stdin = 'ignore', command = process.execPath, options = {} } = {}) {
  const child = spawn(command, args, { stdio: [stdin, 'pipe', 'pipe'], detached: group, ...options });
  children.add(child);
  const record = { child, stderr: '', stdout: '', waiters: [] };
  child.stderr.on('data', chunk => {
    record.stderr += chunk;
    record.waiters = record.waiters.filter(waiter => !waiter());
  });
  child.stdout.on('data', chunk => { record.stdout += chunk; });
  record.exited = new Promise(done => child.once('exit', code => { children.delete(child); done(code); }));
  record.saw = (pattern, timeoutMs = 20_000) => new Promise((done, fail) => {
    const check = () => { const match = pattern.exec(record.stderr); if (match) { clearTimeout(timer); done(match); } return Boolean(match); };
    const timer = setTimeout(() => fail(new Error(`Timed out waiting for ${pattern}.\n${record.stderr}`)), timeoutMs);
    if (!check()) record.waiters.push(check);
  });
  return record;
}
const device = (...args) => launch([deviceBin, ...args]);
const startDevice = (...extra) => device('run', '--state', stateDir, '--relay', origin, '--quiet-upstream', ...extra, '--', process.execPath, fixture);

/// `marginalia-connect mcp` as an MCP client would drive it.
function bridge(config) {
  const record = launch([bridgeBin, 'mcp', '--config', config], { stdin: 'pipe' });
  const replies = [], waiters = [];
  createInterface({ input: record.child.stdout }).on('line', line => {
    const message = JSON.parse(line);
    const waiter = waiters.shift();
    if (waiter) waiter(message); else replies.push(message);
  });
  return {
    ...record, replies,
    notify(message) { record.child.stdin.write(JSON.stringify(message) + '\n'); },
    ask(message) {
      record.child.stdin.write(JSON.stringify(message) + '\n');
      return new Promise((done, fail) => {
        const timer = setTimeout(() => fail(new Error(`No reply to ${message.method}.\n${record.stderr}`)), 20_000);
        waiters.push(reply => { clearTimeout(timer); done(reply); });
      });
    },
    close() { record.child.stdin.end(); return record.exited; },
  };
}

let relay, running;
before(async () => {
  relay = launch([
    'dev', '--local', '--ip', '127.0.0.1', '--port', String(port), '--inspector-port', String(port + 1),
    '--persist-to', join(scratch, 'relay-state'), '--var', `RELAY_ORIGIN:${origin}`, '--show-interactive-dev-session=false',
  ], { group: process.platform !== 'win32', command: join(root, 'node_modules/.bin/wrangler'), options: {
    cwd: join(root, 'packages/relay-worker'),
    env: { ...process.env, WRANGLER_SEND_METRICS: 'false', XDG_CONFIG_HOME: join(scratch, 'config'), WRANGLER_LOG_PATH: join(scratch, 'wrangler.log') },
  } });
  for (let attempt = 0; ; attempt++) {
    if (relay.child.exitCode !== null || attempt > 150) throw new Error(`The local relay did not start.\n${relay.stdout}\n${relay.stderr}`);
    try { if ((await fetch(`${origin}/health`, { signal: AbortSignal.timeout(300) })).ok) break; } catch { /* still starting */ }
    await pause(200);
  }
});
after(async () => {
  for (const child of children) {
    try { if (child === relay?.child && process.platform !== 'win32') process.kill(-child.pid, 'SIGTERM'); else child.kill('SIGTERM'); } catch { /* gone */ }
  }
  await Promise.race([relay?.exited, pause(3_000)]);
  rmSync(scratch, { recursive: true, force: true });
});

test('pair with a short code, approve on the device, then use the upstream through the bridge', async () => {
  running = startDevice('--pairing-code');
  const [, pairingCode] = await running.saw(/Pairing code ([A-Z0-9]{3}-[A-Z0-9]{3})/);
  const [, safety] = await running.saw(/Safety code\s+((?:\d{5} ?){5})/);
  const secret = JSON.parse(readFileSync(join(stateDir, 'device.json'), 'utf8')).secret;
  assert.ok(running.stderr.includes(`/t/${createHash('sha256').update(secret).digest('hex').slice(0, 32)}#k=`));
  assert.ok(!running.stderr.includes(secret));

  const config = join(scratch, 'agent.json');
  const pairing = launch([bridgeBin, 'pair', pairingCode, '--relay', origin, '--name', 'Test agent', '--config', config]);
  const [, shown] = await pairing.saw(/request code\s+(\d{3}-\d{3})/);
  assert.ok(pairing.stderr.includes(safety.trim()), 'both sides show the same safety code');
  const [, asked] = await running.saw(/request code\s+(\d{3}-\d{3})/);
  assert.equal(asked, shown);
  assert.match(running.stderr, /“Test agent” \(marginalia-connect\) asks/);
  await pause(2_500);
  assert.equal(pairing.child.exitCode, null, 'nothing is granted before the local decision');

  const approval = device('approve', shown, '--state', stateDir);
  assert.equal(await approval.exited, 0, approval.stderr);
  assert.equal(await pairing.exited, 0, pairing.stderr);
  const saved = JSON.parse(readFileSync(config, 'utf8'));
  assert.equal(saved.passthrough, true);
  assert.equal(statSync(config).mode & 0o777, 0o600);
  assert.ok(!running.stderr.includes(saved.token) && !pairing.stderr.includes(saved.token));

  const client = bridge(config);
  const initialized = await client.ask({ jsonrpc: '2.0', id: 0, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '0' } } });
  assert.equal(initialized.result.serverInfo.name, 'fake-upstream');
  client.notify({ jsonrpc: '2.0', method: 'notifications/initialized' });
  const listed = await client.ask({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
  assert.deepEqual(listed, { jsonrpc: '2.0', id: 1, result: { tools: TOOLS } });
  const note = await client.ask({ jsonrpc: '2.0', id: 'n', method: 'tools/call', params: { name: 'add_note', arguments: { text: 'kept as sent' } } });
  assert.deepEqual(JSON.parse(note.result.content[0].text).arguments, { text: 'kept as sent' });
  assert.deepEqual(note.result.structuredContent, { arguments: { text: 'kept as sent' } });
  const failed = await client.ask({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'fail', arguments: {} } });
  assert.deepEqual(failed, { jsonrpc: '2.0', id: 3, result: { isError: true, content: [{ type: 'text', text: 'refused: no' }] } });
  const unknown = await client.ask({ jsonrpc: '2.0', id: 4, method: 'prompts/list' });
  assert.equal(unknown.error.code, -32601);
  const large = await client.ask({ jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'big', arguments: { bytes: 300_000 } } });
  assert.equal(large.result.content[0].text.length, 300_000);
  assert.equal(client.replies.length, 0, 'a notification gets no reply');
  assert.equal(await client.close(), 0);
});

test('a key issued locally works while the adapter runs, survives a restart and stops when revoked', async () => {
  const config = join(scratch, 'issued.json');
  const issued = device('issue-key', '--name', 'Issued agent', '--state', stateDir, '--config', config);
  assert.equal(await issued.exited, 0, issued.stderr);
  const saved = JSON.parse(readFileSync(config, 'utf8'));
  assert.ok(!issued.stderr.includes(saved.token) && !issued.stdout.includes(saved.token));
  let client = bridge(config);
  assert.deepEqual(await client.ask({ jsonrpc: '2.0', id: 1, method: 'ping' }), { jsonrpc: '2.0', id: 1, result: {} });

  running.child.kill('SIGTERM');
  assert.equal(await running.exited, 0, running.stderr);
  const offline = await client.ask({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'echo', arguments: { text: 'a' } } });
  assert.equal(offline.result.isError, true);
  assert.match(offline.result.content[0].text, /not connected/);

  running = startDevice();
  await running.saw(/Connected to/);
  const echoed = await client.ask({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'echo', arguments: { text: 'again' } } });
  assert.equal(JSON.parse(echoed.result.content[0].text).arguments.text, 'again');

  const listing = device('agents', '--state', stateDir);
  assert.equal(await listing.exited, 0);
  assert.match(listing.stdout, /Test agent/);
  assert.match(listing.stdout, /Issued agent/);
  const revoked = device('revoke', 'Issued agent', '--state', stateDir);
  assert.equal(await revoked.exited, 0, revoked.stderr);
  const refused = await client.ask({ jsonrpc: '2.0', id: 4, method: 'tools/list' });
  assert.equal(refused.id, 4);
  assert.match(refused.error.message, /key issued by this device/);
  await client.close();
});

test('a chat app can connect through the per-library OAuth address after local approval', async () => {
  const { tunnel } = /\/t\/(?<tunnel>[a-f0-9]{32})#k=/.exec(running.stderr).groups;
  const base = `${origin}/t/${tunnel}`;
  const redirectUri = 'https://chat-client.example/callback';
  const verifier = randomBytes(48).toString('base64url');
  const form = values => ({ method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(values) });
  const registered = await (await fetch(`${base}/oauth/register`, { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ client_name: 'Chat test', redirect_uris: [redirectUri] }) })).json();
  const query = new URLSearchParams({ response_type: 'code', client_id: registered.client_id, redirect_uri: redirectUri, state: 's',
    code_challenge: createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256', resource: `${base}/mcp`, scope: 'library' });
  const page = await fetch(`${base}/oauth/authorize?${query}`, { redirect: 'manual' });
  const html = await page.text();
  assert.equal(page.status, 200, html);
  const request = /status\?request=([^"&']+)/.exec(html)[1];
  const [, code] = await running.saw(/“Chat test” .* asks[^\n]*chat app through the relay\.\n\s+request code\s+(\d{3}-\d{3})/);
  assert.ok(html.includes(code), 'the consent page shows the code the device shows');
  const status = async () => (await fetch(`${base}/oauth/authorize/status?request=${request}`)).json();
  assert.match((await status()).message, /Waiting/);
  assert.equal(await device('approve', code, '--state', stateDir).exited, 0);
  const callback = new URL((await status()).redirect);
  const tokens = await (await fetch(`${base}/oauth/token`, form({ grant_type: 'authorization_code', client_id: registered.client_id,
    redirect_uri: redirectUri, code_verifier: verifier, code: callback.searchParams.get('code'), resource: `${base}/mcp` }))).json();
  assert.ok(tokens.access_token?.startsWith('mca_'), JSON.stringify(tokens));
  const mcp = async message => fetch(`${base}/mcp`, { method: 'POST', headers: { authorization: `Bearer ${tokens.access_token}`, 'content-type': 'application/json' }, body: JSON.stringify(message) });
  const listed = await (await mcp({ jsonrpc: '2.0', id: 1, method: 'tools/list' })).json();
  assert.deepEqual(listed.result.tools, TOOLS);
  assert.equal((await mcp({ jsonrpc: '2.0', method: 'notifications/initialized' })).status, 202);

  // Removing the key on the device ends the chat app's access at the relay too.
  assert.equal(await device('revoke', 'Chat test', '--state', stateDir).exited, 0);
  assert.equal((await mcp({ jsonrpc: '2.0', id: 2, method: 'tools/list' })).status, 401);
  assert.equal((await fetch(`${base}/mcp`, { method: 'POST', headers: { authorization: 'Bearer mrg_' + 'a'.repeat(43), 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/list' }) })).status, 404, 'unsealed calls are refused by the device');
});

// Optional because this journey runs the separate Colophon CLI, rehearsal owner and Home.
if (process.env.LIGATURE_TAWNY_PARITY === '1') {
  test('Tawny read parity through Colophon Home and the sealed Ligature relay', { timeout: 180_000 }, async () => {
    const { tawnyParity } = await import('../fixtures/tawny-parity.mjs');
    await tawnyParity({ launch, bridge, scratch, origin, deviceBin });
  });
}
