// Opt-in cross-repository journey. The existing relay test harness supplies Wrangler,
// the actual adapter/bridge processes and cleanup. Colophon owns all fixture records.
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { accessSync, constants, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';

function prerequisite(name, mode = constants.R_OK) {
  assert.ok(process.env[name], `Set ${name} for the Tawny parity journey.`);
  const path = resolve(process.env[name]);
  accessSync(path, mode);
  return path;
}

const reading = name => `reading.saved__${name}`;
const passageId = 'fc461632f1600c1ea5cd39c97edac2ac251270a6727acc106488327dbcfd5d29';
const itemIds = ['tawny-archived', 'tawny-read', 'tawny-unread'];

function assertDenied(reply) {
  if (reply.error) {
    assert.equal(reply.error.code, -32602);
    assert.match(reply.error.message, /unknown tool/i);
  } else {
    assert.equal(reply.result?.isError, true, JSON.stringify(reply));
    assert.ok(['notGranted', 'outOfScope'].includes(reply.result.structuredContent?.reason));
  }
}

// Read in pages of one so a client that silently stops at the first page cannot pass.
async function librarySnapshot(query) {
  const rows = [];
  const cursors = new Set();
  let cursor;
  do {
    const reply = await query('items', { limit: 1, ...(cursor && { cursor }) });
    const page = reply.result.value.value;
    assert.equal(page.total, itemIds.length);
    assert.equal(page.rows.length, 1);
    rows.push(...page.rows);
    cursor = page.next;
    if (cursor) {
      assert.ok(!cursors.has(cursor), 'items cursor advanced');
      cursors.add(cursor);
    }
  } while (cursor);
  assert.deepEqual(rows.map(row => row.id).sort(), itemIds);

  const shelves = Object.fromEntries(rows.map(row => [row.id, [row.consumption, row.retention]]));
  assert.deepEqual(shelves, {
    'tawny-unread': ['notStarted', 'saved'], 'tawny-read': ['completed', 'saved'],
    'tawny-archived': ['notStarted', 'released']
  });

  const annotations = await query('annotations', { item: 'tawny-unread', limit: 10 });
  const threads = annotations.result.value.value.rows;
  assert.deepEqual(threads.map(row => row.thread), ['tawny-highlight']);
  const detail = await query('annotation', { thread: threads[0].thread });
  const head = detail.result.value.value.current;
  assert.equal(head.anchor.passageID, passageId);
  assert.equal(head.anchor.quote, 'saved passage');
  assert.equal(head.text, 'Return to this.');

  let next = { id: 'tawny-unread', limit: 12 };
  const passages = [];
  let text = '';
  do {
    const reply = await query('articleText', next);
    const body = reply.result.value;
    assert.equal(body.id, 'tawny-unread');
    assert.equal(body.source, threads[0].source);
    for (const part of body.passages) {
      assert.equal(part.id, passageId);
      assert.equal(part.startUTF16, text.length);
      passages.push(part);
      text += part.text;
    }
    if (body.next) assert.ok(body.next.offset > (next.offset ?? 0));
    next = body.next;
  } while (next);
  assert.equal(text, 'A saved passage for the reader.');
  assert.ok(passages.length > 1);
  return { rows, annotations, detail, passages };
}

export async function tawnyParity({ launch, bridge, scratch, origin, deviceBin }) {
  const colophon = prerequisite('COLOPHON_BIN', constants.X_OK);
  const owner = prerequisite('COLOPHON_REHEARSAL_OWNER', constants.X_OK);
  const wasm = prerequisite('COLOPHON_HOME_WASM');
  const checkout = prerequisite('COLOPHON_CHECKOUT');
  const accountOrigin = 'https://home-r.example';
  const provisionToken = randomBytes(32).toString('hex');
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const config = join(scratch, 'home-config.json');
  writeFileSync(config, JSON.stringify({
    host: '127.0.0.1', port: 0,
    provision: { enabled: true, prefix: accountOrigin + '/v1/libraries/', gate: 'token',
      tokenSha256: createHash('sha256').update(provisionToken).digest('hex') }
  }), { mode: 0o600 });
  const cleanEnv = Object.fromEntries(Object.entries(process.env)
    .filter(([key]) => !key.startsWith('COLOPHON_')));
  const home = launch([join(checkout, 'relay/server.js'), '--config', config], {
    command: 'bun', options: { env: { ...cleanEnv, COLOPHON_HOME_WASM: wasm,
      COLOPHON_RELAY_DATA: join(scratch, 'home-data'),
      COLOPHON_HOME_KEY: JSON.stringify(privateKey.export({ format: 'jwk' })) } }
  });
  const lines = createInterface({ input: home.child.stdout });
  let listening;
  try {
    const [line] = await Promise.race([
      once(lines, 'line', { signal: AbortSignal.timeout(15_000) }),
      home.exited.then(() => { throw new Error('Fixture Home exited before listening: ' + home.stderr); })
    ]);
    listening = JSON.parse(line).listening;
  } finally {
    lines.close();
  }
  assert.equal(listening.host, '127.0.0.1');
  const memberEnv = { ...cleanEnv, COLOPHON_ALLOW_LOOPBACK_HTTP: '1', COLOPHON_TEST_HOME_PORT: String(listening.port),
    COLOPHON_HOME: join(scratch, 'members') };

  async function command(binary, args, env, expectedExit = 0) {
    const job = launch(args, { command: binary, options: { env } });
    const code = await job.exited;
    assert.equal(code, expectedExit, `${binary} exited ${code}: ${job.stderr}`);
    return JSON.parse(job.stdout);
  }
  const own = (...args) => command(owner, ['--dir', join(scratch, 'owner'), ...args],
    { ...memberEnv, COLOPHON_PROVISION_TOKEN: provisionToken });
  const invite = await own('--home', accountOrigin, 'create', '--slot', 'rehearsal-tawny');
  assert.ok(invite.home.startsWith(accountOrigin + '/'));
  const seeded = await own('seed-tawny');
  assert.match(seeded.source, /^[a-f0-9]{64}$/);
  console.log('Synthetic Tawny source', seeded.source);

  async function joinMember(member, access, kinds = []) {
    const args = ['--as', member, 'join', JSON.stringify(invite), '--label', member,
      '--ask', access, ...kinds.flatMap(kind => ['--kinds', kind])];
    const pending = await command(colophon, args, memberEnv, 3);
    assert.equal(typeof pending.request, 'string');
    await own('approve', '--request', pending.request, '--access', access, '--yes');
    await command(colophon, args, memberEnv);
  }

  async function remote(member) {
    // Each independent grant gets its own adapter, member replica and issued key.
    const state = join(scratch, member + '-adapter');
    const caller = join(scratch, member + '-caller.json');
    const adapter = launch([deviceBin, 'run', '--state', state, '--relay', origin, '--',
      colophon, '--as', member, 'mcp'], { options: { env: memberEnv } });
    await adapter.saw(/Connected to/);
    const issue = launch([deviceBin, 'issue-key', '--state', state, '--name', member, '--config', caller]);
    assert.equal(await issue.exited, 0, issue.stderr);
    const client = bridge(caller);
    let id = 0;
    const ask = (method, params) => client.ask({ jsonrpc: '2.0', id: ++id, method, params });
    const hello = await ask('initialize', { protocolVersion: '2025-06-18', capabilities: {},
      clientInfo: { name: 'tawny-parity', version: '1' } });
    assert.equal(hello.result?.serverInfo.name, 'colophon', JSON.stringify(hello));
    client.notify({ jsonrpc: '2.0', method: 'notifications/initialized' });
    return { client, ask };
  }

  const reader = 'tawny-reader';
  const outsider = 'other-reader';
  await joinMember(reader, 'reading.saved:read');
  await joinMember(outsider, 'reading.books:read');
  const query = (member, name, input, expectedExit) => command(colophon,
    ['--as', member, 'query', reading(name), '--input', JSON.stringify(input)], memberEnv, expectedExit);
  const local = await librarySnapshot((name, input) => query(reader, name, input));
  assert.equal(local.annotations.result.value.value.rows[0].source, seeded.source);
  const localTools = (await command(colophon, ['--as', reader, 'tools'], memberEnv)).tools;
  const denied = await command(colophon, ['--as', reader, 'call', reading('setState'),
    '--input', JSON.stringify({ id: 'tawny-unread', state: 'read' })], memberEnv, 2);
  assert.equal(denied.ok, false);
  assert.ok(['notGranted', 'outOfScope'].includes(denied.reason), denied.reason);
  for (const name of ['items', 'annotations', 'articleText']) {
    const refusal = await query(outsider, name, name === 'articleText' ? { id: 'tawny-unread' } : {}, 2);
    assert.equal(refusal.reason, 'notGranted');
  }

  // A product UI can exercise this same read-only grant before MCP takes the member lock.
  if (process.env.CONCORDANCE_TAWNY_CHECK) {
    const check = launch([], { command: prerequisite('CONCORDANCE_TAWNY_CHECK', constants.X_OK),
      options: { env: { ...memberEnv, COLOPHON_MEMBER: reader, COLOPHON_BIN: colophon } } });
    assert.equal(await check.exited, 0, check.stderr);
    process.stdout.write(check.stdout);
  }

  const tunnel = await remote(reader);
  const exposed = (await tunnel.ask('tools/list', {})).result.tools;
  assert.deepEqual(exposed.map(t => t.name).sort(), localTools.map(t => t.name).sort());
  assert.ok(!exposed.some(t => t.name === reading('setState')));
  const remoteData = await librarySnapshot(async (name, input) => {
    const reply = await tunnel.ask('tools/call', { name: reading(name), arguments: input });
    assert.equal(reply.result?.isError, false, JSON.stringify(reply));
    return reply.result.structuredContent;
  });
  assert.deepEqual(remoteData, local);
  const mutation = await tunnel.ask('tools/call', { name: reading('setState'),
    arguments: { id: 'tawny-unread', state: 'read' } });
  assertDenied(mutation);
  assert.deepEqual((await own('query', reading('items'), '--input',
    JSON.stringify({ query: { shelf: 'unread' } }))).result.value.value.rows.map(row => row.id),
    ['tawny-unread']);
  await tunnel.client.close();

  const outside = await remote(outsider);
  const scoped = await outside.ask('tools/list', {});
  assert.ok(scoped.result.tools.some(t => t.name.startsWith('reading.books__')));
  assert.ok(!scoped.result.tools.some(t => t.name.startsWith('reading.saved__')));
  for (const name of ['items', 'annotations', 'articleText']) {
    const reply = await outside.ask('tools/call', { name: reading(name),
      arguments: name === 'articleText' ? { id: 'tawny-unread' } : {} });
    assertDenied(reply);
    assert.ok(!JSON.stringify(reply).includes('A saved passage for the reader.'));
  }
  await outside.client.close();

  const editor = 'shelf-editor';
  await joinMember(editor, 'reading.saved:write', ['setState']);
  const writable = await remote(editor);
  const finished = await writable.ask('tools/call', { name: reading('setState'),
    arguments: { id: 'tawny-unread', consumption: 'completed' } });
  assert.equal(finished.result?.isError, false, JSON.stringify(finished));
  assert.equal(finished.result.structuredContent.published, true);
  const readShelf = (await own('query', reading('items'), '--input',
    JSON.stringify({ query: { shelf: 'finished' } }))).result.value.value.rows;
  assert.deepEqual(readShelf.map(row => row.id).sort(), ['tawny-read', 'tawny-unread']);
  await writable.client.close();
}
