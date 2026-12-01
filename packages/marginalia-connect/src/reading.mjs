// The transport is the caller's paired Home key. A stage contains an intent, never a credential.
import { observeReading, writeReceipt } from './reading-evidence.mjs';
import { randomUUID } from 'node:crypto';
import { linkSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';

const prefix = 'reading.books__';
const actions = {
  add: { kind: 'addBook', required: ['id', 'title', 'creator'], optional: [] },
  edit: { kind: 'editBook', required: ['id', 'expect'], optional: ['title', 'creator'] },
  plan: { kind: 'setPlan', required: ['id', 'status', 'expect'], optional: [] },
};
const statuses = ['unplanned', 'wantToRead', 'reading', 'paused', 'finished', 'doneEnough', 'abandoned'];
const fail = (state, reason, detail) => Object.assign(new Error(detail), { state, reason });
const nonempty = value => typeof value === 'string' && value.trim() !== '';
const format = 'ligature.reading-intent/v1';

function checkInput(action, args) {
  const spec = actions[action];
  if (!spec || !args || typeof args !== 'object' || Array.isArray(args)) throw new Error('Invalid reading intent.');
  const validKeys = [...spec.required, ...spec.optional];
  if (!spec.required.every(key => Object.hasOwn(args, key))
      || !Object.entries(args).every(([key, value]) => validKeys.includes(key) && typeof value === 'string')) {
    throw new Error('The staged operation has missing or unexpected fields.');
  }
  for (const key of ['id', 'expect']) {
    if (Object.hasOwn(args, key) && (!nonempty(args[key]) || Buffer.byteLength(args[key]) > 1024 || /\p{Cc}/u.test(args[key]))) {
      throw new Error('Specify a valid book ID and the observed head when updating it.');
    }
  }
  if (action === 'edit' && !spec.optional.some(key => Object.hasOwn(args, key))) throw new Error('Supply --title or --creator for the edit.');
  if (args.title !== undefined && (!nonempty(args.title) || Buffer.byteLength(args.title) > 16384)) throw new Error('Invalid book title.');
  if (args.creator !== undefined && Buffer.byteLength(args.creator) > 4096) throw new Error('Creator exceeds 4096 bytes.');
  if (action === 'plan' && !statuses.includes(args.status)) throw new Error('Choose a reading status from ' + statuses.join(', ') + '.');
}

function saveStage(file, stage) {
  const dir = mkdtempSync(join(dirname(file), '.' + basename(file) + '-'));
  try {
    const pending = join(dir, 'intent');
    writeFileSync(pending, JSON.stringify(stage, null, 2) + '\n', { mode: 0o600 });
    linkSync(pending, file); // Existing intent files survive retries and concurrent writers.
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

async function discover(client) {
  const response = await client.call('GET', '/api/v1/home/status');
  if (response.status !== 200) {
    const error = response.json?.error;
    throw fail(response.status === 401 || response.status === 403 ? 'refused' : 'unavailable',
      error?.code ?? 'home_unavailable', error?.message ?? 'The paired Home could not report this member.');
  }
  const report = response.json;
  if (report?.source !== 'colophon/tools/list' || ![report.participant, report.account, report.member].every(nonempty)
      || !Array.isArray(report.tools)) throw fail('unavailable', 'invalid_status', 'Expected a bound Colophon member.');
  return { participant: report.participant, account: report.account, member: report.member,
    tools: report.tools.filter(t => typeof t?.name === 'string' && t.name.startsWith(prefix)) };
}

function effect(home, kind, allowed) {
  const name = prefix + kind;
  const current = home.tools.find(tool => tool.name === name)?.effect;
  if (!allowed.includes(current)) throw fail('refused', 'outOfScope', name + ' is unavailable with the required effect for this member.');
  return current;
}

async function invoke(client, kind, args, requestId) {
  const name = prefix + kind;
  const params = { name, arguments: args };
  if (requestId) params._meta = { 'colophon/requestId': requestId };
  const id = randomUUID();
  const response = await client.mcp({ jsonrpc: '2.0', id, method: 'tools/call', params });
  if (response?.id !== id || response.error) {
    throw fail('unconfirmed', 'rpc_error', response?.error?.message ?? 'The Home did not return a matching reply.');
  }
  const envelope = response.result?.structuredContent;
  if (response.result?.isError || envelope?.ok === false) {
    throw fail(envelope?.reason === 'transport' ? 'unavailable' : 'refused',
      envelope?.reason ?? 'tool_error', envelope?.detail ?? 'The member could not complete this operation.');
  }
  if (envelope?.ok !== true || envelope.tool !== name) throw fail('unconfirmed', 'invalid_reply', 'Expected a Colophon tool receipt.');
  const result = envelope.result;
  if (!requestId && result?.effect === 'read') {
    const value = result.value;
    if (value?.ok === false) throw fail('refused', value.reason, value.detail ?? value.reason);
    return { state: 'read', result: value };
  }
  if (!requestId || !['written', 'proposed'].includes(result?.effect) || typeof envelope.published !== 'boolean') {
    throw fail('unconfirmed', 'invalid_receipt', 'The Home could not confirm the result of this call.');
  }
  return { state: envelope.published ? result.effect : 'stored-locally', effect: result.effect, published: envelope.published,
    requestId, result, ...(envelope.sync ? { sync: envelope.sync } : {}) };
}

export async function reading(client, positional, flags) {
  const [verb, file] = positional;
  let requestId;
  let sent = false;
  try {
    if (!client.passthrough) throw fail('refused', 'home_required', 'Use an explicitly paired Ligature Home config.');
    const action = verb?.startsWith('stage-') ? verb.slice(6) : null;
    if (action !== null && !Object.hasOwn(actions, action)) throw new Error('Unknown reading stage operation.');
    if (!action && !['status', 'list', 'read', 'apply', 'observe'].includes(verb)) throw new Error('Unknown reading command.');
    const needsFile = Boolean(action || verb === 'apply' || verb === 'observe');
    if (positional.length !== (needsFile ? 2 : 1)) throw new Error('Supply a stage file for stage and apply commands only.');
    const fields = action ? [...actions[action].required, ...actions[action].optional]
      : verb === 'list' ? ['limit', 'cursor', 'search', 'status', 'ownership'] : verb === 'read' ? ['id'] : verb === 'apply' ? ['receipt-out'] : [];
    const options = Object.fromEntries(Object.entries(flags).filter(([key]) => key !== 'config'));
    if (verb === 'observe') return await observeReading(file, options, async (stage, identify) => {
      const home = await discover(client);
      if (stage.account !== home.account) throw fail('refused', 'wrong_account', 'The reader belongs to a different account.');
      identify(home);
      if (stage.member === home.member) throw fail('refused', 'same_member', 'A separate enrolled reader is required.');
      effect(home, 'book', ['read']);
      return await invoke(client, 'book', { id: stage.arguments.id });
    });
    if (!Object.entries(options).every(([key, value]) => fields.includes(key) && typeof value === 'string')) throw new Error('Unexpected or missing reading option.');
    const home = await discover(client);
    if (verb === 'status') return { state: 'available', ...home };
    if (action) {
      checkInput(action, options);
      const { participant, account, member } = home;
      const stage = { format, participant, account, member, action, arguments: options, requestId: randomUUID(),
        effect: effect(home, actions[action].kind, ['write', 'propose']) };
      saveStage(file, stage);
      return { state: 'staged', file, ...stage };
    }
    if (verb === 'apply') {
      const stageBytes = readFileSync(file);
      const stage = JSON.parse(stageBytes);
      if (!stage || stage.format !== format || !Object.hasOwn(actions, stage.action)
          || !/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(stage.requestId)) throw new Error('Invalid reading stage file.');
      requestId = stage.requestId;
      if (['participant', 'account', 'member'].some(key => stage[key] !== home[key])) {
        throw fail('refused', 'wrong_member', 'This intent belongs to a different Home member.');
      }
      checkInput(stage.action, stage.arguments);
      const kind = actions[stage.action].kind;
      if (effect(home, kind, ['write', 'propose']) !== stage.effect) {
        throw fail('refused', 'effect_changed', 'The member effect has changed since staging. Review the new terms.');
      }
      sent = true;
      const result = await invoke(client, kind, stage.arguments, requestId);
      if (options['receipt-out']) {
        try { writeReceipt(options['receipt-out'], stageBytes, home, result, saveStage); }
        catch (error) { return { ...result, receiptError: error.message }; }
      }
      return result;
    }
    const kind = verb === 'read' ? 'book' : 'books';
    effect(home, kind, ['read']);
    if (verb === 'read' && !nonempty(options.id)) throw new Error('Supply --id for the book to read.');
    if (verb === 'list') {
      options.fields = 'compact';
      if (options.limit !== undefined) {
        options.limit = Number(options.limit);
        if (!Number.isInteger(options.limit) || options.limit < 1 || options.limit > 100) throw new Error('--limit must be 1 through 100.');
      }
    }
    return await invoke(client, kind, options);
  } catch (error) {
    const reason = error.reason ?? error.code ?? 'reading_error';
    const state = error.state ?? (reason === 'device_offline' ? 'offline' : sent ? 'unconfirmed'
      : error instanceof TypeError ? 'unavailable' : 'error');
    return { state, reason, detail: error.message, ...(requestId ? { requestId } : {}),
      ...(sent ? { retry: 'If retrying, apply the same stage file on the same member.' } : {}) };
  }
}
