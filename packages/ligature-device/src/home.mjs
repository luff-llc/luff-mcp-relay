// Local operator bindings for a Colophon Home. Only this module selects --as.
// Each enrolled member owns one stdio session and its own Colophon grant.
import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { cleanLabel, writePrivate } from './state.mjs';
import { StdioUpstream, UpstreamError } from './upstream.mjs';

const NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const ACCOUNT = /^[0-9a-f]{64}$/;
const sha256 = value => createHash('sha256').update(value).digest('hex');

function readOptional(path) {
  try { return readFileSync(path, 'utf8'); }
  catch (error) { if (error.code === 'ENOENT') return null; throw error; }
}

function enrollment(route) {
  const info = JSON.parse(readFileSync(join(route.root, route.account, route.name, 'member.json'), 'utf8'));
  if (info.format !== 'colophon-cli/member/1' || info.name !== route.name || info.account !== route.account
      || info.joined !== true || info.controller === true || typeof info.member !== 'string' || !info.member) {
    throw new Error('The route requires an admitted Colophon member.');
  }
  return info.member;
}

/** Create a local manifest from existing, distinctly admitted Colophon members. */
export function createHomeManifest(path, rootPath, selectors) {
  if (!path || !rootPath || !selectors.length) throw new Error('Specify --members FILE, --root DIR and at least one PARTICIPANT=ACCOUNT/NAME.');
  const root = realpathSync(rootPath);
  const ids = new Set();
  const members = new Set();
  const participants = selectors.map(selector => {
    const match = /^([^=]+)=([^/]+)\/([^/]+)$/.exec(selector);
    if (!match || !NAME.test(match[1]) || !ACCOUNT.test(match[2]) || !NAME.test(match[3])) {
      throw new Error('Each selector uses PARTICIPANT=FULL_ACCOUNT_ID/LOCAL_MEMBER_NAME.');
    }
    const [, id, account, name] = match;
    const member = enrollment({ root, account, name });
    if (ids.has(id) || members.has(member)) throw new Error('Each participant and enrolled key must be distinct.');
    ids.add(id);
    members.add(member);
    return { id, account, name, member };
  });
  writeFileSync(path, JSON.stringify({ version: 1, root, participants }, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
}

export class HomeMembers {
  constructor({ state, manifest, colophon = 'colophon', timeoutMs = 60_000, stderr = 'inherit', log }) {
    const path = realpathSync(manifest);
    const config = JSON.parse(readFileSync(path, 'utf8'));
    if (config.version !== 1 || typeof config.root !== 'string' || !config.root || !Array.isArray(config.participants)) {
      throw new Error('The Home manifest needs version 1, a Colophon state root and a participants array.');
    }
    const root = realpathSync(resolve(dirname(path), config.root));
    this.routes = new Map();
    this.statePath = join(state.directory, 'home-participants');
    this.keysPath = join(this.statePath, 'keys');
    this.epochsPath = join(this.statePath, 'generations');
    mkdirSync(this.keysPath, { recursive: true, mode: 0o700 });
    mkdirSync(this.epochsPath, { recursive: true, mode: 0o700 });
    const used = new Set();
    for (const entry of config.participants) {
      if (!entry || typeof entry.id !== 'string' || !NAME.test(entry.id)
          || typeof entry.account !== 'string' || !ACCOUNT.test(entry.account)
          || typeof entry.name !== 'string' || !NAME.test(entry.name)
          || typeof entry.member !== 'string' || !entry.member) {
        throw new Error('Each Home participant needs an id, a full account ID, a local member name and a pinned member key ID.');
      }
      const route = { participant: entry.id, root, account: entry.account, name: entry.name, member: entry.member };
      // Member key and participant ID are each exclusive. Directory aliases cannot share a grant.
      if (this.routes.has(entry.id) || used.has(entry.member)) throw new Error('A participant or member key appears twice in the manifest.');
      used.add(entry.member);
      route.binding = sha256(JSON.stringify([route.participant, route.account, route.member]));
      route.upstream = new StdioUpstream({
        command: colophon, args: ['--as', route.account + '/' + route.name, 'mcp'],
        env: { ...process.env, COLOPHON_HOME: root }, timeoutMs, stderr, log,
      });
      this.routes.set(entry.id, route);
    }
  }

  // The local credential store uses one immutable file per key. Concurrent issue
  // and revoke operations do not overwrite another participant's key list.
  #epochPath(participant) {
    // Case-sensitive participant IDs remain distinct on case-insensitive volumes.
    return join(this.epochsPath, sha256(participant));
  }

  #epoch(participant) {
    return readOptional(this.#epochPath(participant))?.trim() ?? 'first';
  }

  grant(participant) {
    const route = this.routes.get(participant);
    if (!route) throw new Error('Choose a participant from the local Home manifest.');
    if (enrollment(route) !== route.member) throw new Error('The enrolled member no longer matches the pinned key ID.');
    return { participant, binding: route.binding, generation: this.#epoch(participant) };
  }

  accepts(grant) {
    const route = this.routes.get(grant?.participant);
    return Boolean(route && route.binding === grant.binding && grant.generation === this.#epoch(route.participant));
  }

  issue(grant, name, via = 'issued locally', transport = 'sealed-client') {
    if (!this.accepts(grant)) throw new Error('This Home grant changed. Authorize the current member again.');
    const route = this.routes.get(grant.participant);
    if (enrollment(route) !== route.member) throw new Error('The enrolled member no longer matches the pinned key ID.');
    const id = randomBytes(12).toString('hex');
    const token = 'mrg_home_' + id + '_' + randomBytes(32).toString('base64url');
    const agent = { id, ...grant, name: cleanLabel(name), via, transport, created: new Date().toISOString(), hash: sha256(token) };
    writePrivate(join(this.keysPath, id + '.json'), JSON.stringify(agent));
    return { agent, token };
  }

  authenticate(authorization) {
    const match = /^Bearer (mrg_home_([0-9a-f]{24})_[A-Za-z0-9_-]{43})$/.exec(authorization ?? '');
    if (!match) return null;
    const raw = readOptional(join(this.keysPath, match[2] + '.json'));
    if (raw === null) return null;
    const agent = JSON.parse(raw);
    const digest = Buffer.from(agent.hash, 'hex');
    const supplied = createHash('sha256').update(match[1]).digest();
    if (digest.length !== supplied.length || !timingSafeEqual(digest, supplied)) return null;
    return agent.id === match[2] && this.accepts(agent) ? agent : null;
  }

  // Rotating a participant invalidates every existing key and approved pending
  // pairing in one rename, including keys being issued by another process.
  revoke(participant, id) {
    if (typeof participant !== 'string' || !NAME.test(participant)) throw new Error('A valid participant ID is required.');
    const epochPath = this.#epochPath(participant);
    if (!this.routes.has(participant) && !existsSync(epochPath)) throw new Error('Unknown Home participant.');
    if (id !== undefined) {
      if (!/^[0-9a-f]{24}$/.test(id)) throw new Error('Invalid Home key ID.');
      const path = join(this.keysPath, id + '.json');
      const raw = readOptional(path);
      if (raw === null || JSON.parse(raw).participant !== participant) throw new Error('Unknown key for this participant.');
      unlinkSync(path);
      return;
    }
    writePrivate(epochPath, randomUUID());
  }

  list() {
    const rows = new Map();
    for (const route of this.routes.values()) {
      rows.set(route.participant, { participant: route.participant, account: route.account, member: route.member, keys: [] });
    }
    for (const file of readdirSync(this.keysPath).filter(name => /^[0-9a-f]{24}\.json$/.test(name))) {
      const raw = readOptional(join(this.keysPath, file));
      if (raw === null) continue;
      const agent = JSON.parse(raw);
      if (this.accepts(agent)) rows.get(agent.participant).keys.push({ id: agent.id, name: agent.name, transport: agent.transport ?? 'unspecified', created: agent.created });
    }
    return [...rows.values()];
  }

  upstream(agent) {
    const route = this.routes.get(agent.participant);
    if (!route || route.binding !== agent.binding || enrollment(route) !== route.member) {
      throw new UpstreamError('The Home member has changed. Ask the operator to review its binding.');
    }
    return route.upstream;
  }

  async status(agent, beforeSend) {
    const route = this.routes.get(agent.participant);
    const identity = { participant: route.participant, account: route.account, member: route.member,
      transport: agent.transport ?? 'unspecified',
      invocation: agent.transport === 'hosted-oauth' ? 'interactive-only' : 'client-initiated',
      backgroundDispatch: false };
    const response = await this.upstream(agent).request('tools/list', {}, beforeSend);
    if (!Array.isArray(response.result?.tools)) throw new UpstreamError('The member could not list its tools.');
    const tools = response.result.tools.map(tool => ({ name: tool.name, effect: tool._meta?.['colophon/effect'] ?? 'unknown' }));
    return { ...identity, tools, source: 'colophon/tools/list' };
  }

  close() { for (const route of this.routes.values()) route.upstream.close(); }
}
