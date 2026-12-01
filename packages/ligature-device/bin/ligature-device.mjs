#!/usr/bin/env node
// Serve a local stdio MCP server as a device behind a Ligature relay.
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { SealedClient, loadConfig, saveConfig } from 'marginalia-connect';
import { RelayConnection } from '../src/connection.mjs';
import { DeviceGateway, leaveDecision } from '../src/gateway.mjs';
import { DeviceState } from '../src/state.mjs';
import { createHomeManifest, HomeMembers } from '../src/home.mjs';
import { StdioUpstream } from '../src/upstream.mjs';

const say = text => process.stderr.write(text + '\n');
const help = `ligature-device — serve a local stdio MCP server through a Ligature relay

Usage:
  ligature-device run --state DIR [--relay URL] [--pairing-code] [--timeout SECONDS] -- COMMAND [ARGS…]
  ligature-device run --state DIR [--relay URL] --upstream "COMMAND ARGS…"
  ligature-device home-init --members FILE --root DIR PARTICIPANT=FULL_ACCOUNT/NAME [PARTICIPANT=FULL_ACCOUNT/NAME…]
  ligature-device run-home --state DIR --members FILE [--relay URL] [--colophon PATH] [--pairing-code]
  ligature-device issue-key --state DIR --members FILE --participant ID --name LABEL --config FILE
  ligature-device approve CODE --state DIR --members FILE --participant ID
  ligature-device agents --state DIR --members FILE
  ligature-device revoke --state DIR --members FILE --participant ID [--key KEY_ID]
  ligature-device hosted-setup --state DIR --members FILE --participant ID [--output FILE]
  ligature-device approve-hosted CODE --state DIR --members FILE --participant ID
  ligature-device home-status --config FILE
  ligature-device home-call TOOL --config FILE [--input FILE|-] [--request-id ID]
  ligature-device approve CODE --state DIR        allow a waiting pairing request (deny CODE refuses it)
  ligature-device issue-key --name LABEL --state DIR [--relay URL] [--config FILE]
  ligature-device agents --state DIR              list issued keys (revoke ID|NAME removes one)
  ligature-device address --state DIR [--relay URL]

run keeps one upstream process, connects out to the relay and answers sealed requests
from callers holding a key this device issued. --relay is needed the first time only;
it is saved with the device's secret and keys in DIR (files are mode 600).

While run is attached to a terminal, type:  allow CODE   deny CODE   code   agents
`;

function parse(argv) {
  const split = argv.indexOf('--');
  const own = split === -1 ? argv : argv.slice(0, split);
  const [command, ...rest] = own;
  const flags = {}, positional = [];
  for (let index = 0; index < rest.length; index++) {
    const value = rest[index];
    if (!value.startsWith('--')) { positional.push(value); continue; }
    const name = value.slice(2);
    if (['pairing-code', 'quiet-upstream'].includes(name)) flags[name] = true;
    else if (index + 1 >= rest.length) throw new Error(`--${name} needs a value.`);
    else flags[name] = rest[++index];
  }
  return { command, flags, positional, upstream: split === -1 ? [] : argv.slice(split + 1) };
}

function openState(flags) {
  if (!flags.state) throw new Error('--state DIR is required: the directory holding this device\'s secret and keys.');
  return DeviceState.open(resolve(flags.state), { relay: flags.relay });
}

function listAgents(state) {
  const agents = state.agents();
  if (!agents.length) return 'No keys issued.';
  return agents.map(agent => `${agent.id}  ${agent.name}  (${agent.via}, ${agent.created})`).join('\n');
}

function openHome(flags, state, options = {}) {
  if (!flags.members) throw new Error('--members FILE is required for Home routing.');
  return new HomeMembers({ state, manifest: flags.members, colophon: flags.colophon, ...options });
}

async function run(flags, upstreamArgs, homeMode) {
  if (homeMode && (upstreamArgs.length || flags.upstream)) throw new Error('run-home derives its upstream from the selected member.');
  if (!homeMode && flags.members) throw new Error('Use run-home to serve a member manifest.');
  if (!homeMode && !upstreamArgs.length && !flags.upstream) throw new Error('Give the stdio MCP command after --, or with --upstream "…".');
  const state = openState(flags);
  const seconds = Number(flags.timeout ?? 60);
  if (!Number.isFinite(seconds) || seconds <= 0) throw new Error('--timeout takes a number of seconds.');
  const options = { timeoutMs: seconds * 1000, stderr: flags['quiet-upstream'] ? 'ignore' : 'inherit', log: say };
  const home = homeMode ? openHome(flags, state, options) : null;
  const upstream = home ? null : new StdioUpstream({
    ...(upstreamArgs.length ? { command: upstreamArgs[0], args: upstreamArgs.slice(1) } : { command: flags.upstream, shell: true }),
    ...options,
  });
  const interactive = Boolean(process.stdin.isTTY);
  const gateway = new DeviceGateway({
    state, upstream, home, log: say,
    onPairing: pairing => say([
      '',
      `“${pairing.name}” (${pairing.client}) asks to use this device's tools, as a ${pairing.via}.`,
      `  request code  ${pairing.display}`,
      `  safety code   ${state.safetyCode}`,
      pairing.via.startsWith('chat app') ? '  The relay can read what a chat app sends and receives.' : '',
      'Allow it only if the caller shows the same two codes:',
      interactive ? `  type  allow ${pairing.display}${home ? ' PARTICIPANT' : ''}  or  deny ${pairing.display}`
        : `  ligature-device ${home && pairing.hosted ? 'approve-hosted' : 'approve'} ${pairing.display} --state ${flags.state}${home ? ` --members ${flags.members} --participant ID` : ''}`,
    ].filter(Boolean).join('\n')),
  });

  if (home) say(`Home configured for ${home.routes.size} participant(s). Member sessions start on demand.`);
  else {
    const info = await upstream.start();
    say(`Upstream ready: ${info.serverInfo?.name ?? 'MCP server'} ${info.serverInfo?.version ?? ''}`.trimEnd());
  }

  let stopping = false;
  const stop = code => {
    if (stopping) return;
    stopping = true;
    connection.stop();
    (home ?? upstream).close();
    process.exitCode = code;
    // Open handles (stdin, timers) must not keep a stopped adapter alive.
    setTimeout(() => process.exit(code), 500).unref();
  };
  const printCode = async () => {
    for (let attempt = 0; ; attempt++) {
      try {
        const { code } = await connection.pairingCode();
        say(`Pairing code ${code.slice(0, 3)}-${code.slice(3)} (ten minutes, one use). It only finds this device; you still approve the caller here.`);
        return;
      } catch (error) {
        if (attempt >= 3) { say(`No pairing code: ${error.message}`); return; }
        await new Promise(done => setTimeout(done, 500));
      }
    }
  };
  let announced = false;
  const connection = new RelayConnection({
    state, log: say, handle: envelope => gateway.handle(envelope),
    onFatal: error => { say(error.message); stop(1); },
    onReady: () => {
      if (announced) return;
      announced = true;
      say(`Device address  ${state.address}`);
      say(`Safety code     ${state.safetyCode}`);
      if (flags['pairing-code']) void printCode();
    },
  });
  connection.start();
  process.on('SIGINT', () => stop(0));
  process.on('SIGTERM', () => stop(0));

  if (interactive) {
    createInterface({ input: process.stdin }).on('line', line => {
      const [word, value, participant] = line.trim().split(/\s+/);
      if (!word) return;
      if (word === 'allow' || word === 'deny') {
        try {
          const grant = home && word === 'allow' ? home.grant(participant) : undefined;
          const pairing = gateway.decide(value, word === 'allow', grant);
          say(pairing ? `${word === 'allow' ? 'Allowed' : 'Denied'} “${pairing.name}”.` : 'No waiting request has that code.');
        } catch (error) { say(error.message); }
      } else if (word === 'code') void printCode();
      else if (word === 'agents') say(home ? JSON.stringify(home.list(), null, 2) : listAgents(state));
      else say('Commands: allow CODE, deny CODE, code, agents. Ctrl-C stops the adapter.');
    });
  }
}

async function main() {
  const argv = process.argv.slice(2);
  if (argv.length === 0 || argv[0] === '--help' || argv[0] === '-h' || argv[0] === 'help') { process.stdout.write(help); return; }
  if (argv[0] === '--version' || argv[0] === '-v') {
    process.stdout.write(`${JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version}\n`);
    return;
  }
  const { command, flags, positional, upstream } = parse(argv);
  if (flags.participant && !flags.members) throw new Error('--participant requires --members FILE.');
  switch (command) {
    case 'home-init':
      createHomeManifest(flags.members, flags.root, positional);
      say(`Saved ${positional.length} participant binding(s) in ${flags.members}.`);
      return;
    case 'run':
    case 'run-home':
      return run(flags, upstream, command === 'run-home');
    case 'hosted-setup': {
      if (!flags.state) throw new Error('Provide the running Home device state directory.');
      const state = DeviceState.open(resolve(flags.state));
      if (!state.relay.startsWith('https://')) throw new Error('Hosted clients need a reachable HTTPS relay.');
      const home = openHome(flags, state);
      const grant = home.grant(flags.participant);
      const route = home.routes.get(grant.participant);
      const issuer = `${state.relay}/t/${state.tunnel}`;
      // Only the per-library resource is portable. Device addresses for the
      // sealed bridge carry a key fragment and are a different entry point.
      const setup = {
        format: 'ligature.hosted-mcp-setup/v1',
        serverUrl: issuer + '/mcp',
        transport: 'streamable-http',
        authorization: {
          type: 'oauth2', scope: 'library', registration: 'dynamic-public-client', pkce: 'S256', issuer,
          resourceMetadataUrl: `${state.relay}/.well-known/oauth-protected-resource/t/${state.tunnel}/mcp`,
          authorizationServerMetadataUrl: `${state.relay}/.well-known/oauth-authorization-server/t/${state.tunnel}`,
        },
        expected: { participant: route.participant, account: route.account, member: route.member },
        discoveryTool: 'ligature_home_status',
        invocation: 'interactive-only', backgroundDispatch: false, approval: 'home-operator',
      };
      const text = JSON.stringify(setup, null, 2) + '\n';
      if (flags.output) writeFileSync(resolve(flags.output), text, { flag: 'wx', mode: 0o600 });
      else process.stdout.write(text);
      return;
    }
    case 'approve':
    case 'approve-hosted':
    case 'deny': {
      if (!positional[0] || !flags.state) throw new Error(`usage: ligature-device ${command} CODE --state DIR`);
      const allow = command !== 'deny';
      const hostedOnly = command === 'approve-hosted';
      if (hostedOnly && !flags.members) throw new Error('Hosted approval requires --members FILE and --participant ID.');
      const grant = flags.members && allow ? openHome(flags, openState(flags)).grant(flags.participant) : undefined;
      const request = leaveDecision(resolve(flags.state), positional[0], allow, grant, hostedOnly);
      if (!request) throw new Error('No waiting request has that code.');
      say(`${allow ? 'Allowing' : 'Denying'} “${request.name}” (${request.client}); the caller picks this up on its next check.`);
      return;
    }
    case 'issue-key': {
      if (!flags.name) throw new Error('usage: ligature-device issue-key --name LABEL --state DIR [--relay URL] [--config FILE]');
      const state = openState(flags);
      const home = flags.members ? openHome(flags, state) : null;
      const { agent, token } = home ? home.issue(home.grant(flags.participant), flags.name) : state.issueKey(flags.name);
      if (flags.config) {
        // A ready marginalia-connect configuration; the key is written, never printed.
        saveConfig(resolve(flags.config), { address: state.address, token, scopes: ['mcp'], name: agent.name, safetyCode: state.safetyCode, passthrough: true });
        say(`Issued key ${agent.id} for “${agent.name}”. Saved to ${flags.config} (mode 600).`);
        say(`Use it with: marginalia-connect mcp --config ${flags.config}`);
      } else {
        say(`Issued key ${agent.id} for “${agent.name}”. The key below is shown once; keep it private.`);
        process.stdout.write(JSON.stringify({ address: state.address, token }, null, 2) + '\n');
      }
      return;
    }
    case 'agents': {
      const state = openState(flags);
      process.stdout.write((flags.members ? JSON.stringify(openHome(flags, state).list(), null, 2) : listAgents(state)) + '\n');
      return;
    }
    case 'home-call': {
      if (positional.length !== 1 || !flags.config) throw new Error('usage: ligature-device home-call TOOL --config FILE [--input FILE|-] [--request-id ID]');
      const client = new SealedClient({ ...loadConfig(resolve(flags.config)), passthrough: true });
      const args = flags.input ? JSON.parse(readFileSync(flags.input === '-' ? 0 : flags.input, 'utf8')) : {};
      const params = { name: positional[0], arguments: args };
      if (flags['request-id']) params._meta = { 'colophon/requestId': flags['request-id'] };
      const reply = await client.mcp({ jsonrpc: '2.0', id: 1, method: 'tools/call', params });
      process.stdout.write(JSON.stringify(reply, null, 2) + '\n');
      if (!reply?.result || reply.result.isError || reply.error) process.exitCode = 1;
      return;
    }
    case 'home-status': {
      if (!flags.config) throw new Error('usage: ligature-device home-status --config FILE');
      const client = new SealedClient(loadConfig(resolve(flags.config)));
      const reply = await client.call('GET', '/api/v1/home/status');
      if (reply.status !== 200) throw new Error(reply.json?.error?.message ?? `Home answered ${reply.status}.`);
      process.stdout.write(JSON.stringify(reply.json, null, 2) + '\n');
      return;
    }
    case 'revoke': {
      if (flags.members) {
        openHome(flags, openState(flags)).revoke(flags.participant, flags.key);
        say(flags.key ? `Revoked Home key ${flags.key}.` : `Revoked all outstanding Home keys for ${flags.participant}.`);
        return;
      }
      if (!positional[0]) throw new Error('usage: ligature-device revoke ID|NAME --state DIR');
      const removed = openState(flags).revoke(positional[0]);
      if (!removed) throw new Error('No issued key has that id or name.');
      say(`Revoked ${removed} key${removed === 1 ? '' : 's'}. A running adapter refuses it from the next request.`);
      return;
    }
    case 'address': {
      const state = openState(flags);
      process.stdout.write(`${state.address}\n`);
      say(`Safety code ${state.safetyCode}`);
      return;
    }
    default:
      throw new Error(`Unknown command “${command}”. See ligature-device --help.`);
  }
}

main().catch(error => { say(error.message); process.exitCode = 1; });
