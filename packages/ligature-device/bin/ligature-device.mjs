#!/usr/bin/env node
// Serve a local stdio MCP server as a device behind a Ligature relay.
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { saveConfig } from 'marginalia-connect';
import { RelayConnection } from '../src/connection.mjs';
import { DeviceGateway, leaveDecision } from '../src/gateway.mjs';
import { DeviceState } from '../src/state.mjs';
import { StdioUpstream } from '../src/upstream.mjs';

const say = text => process.stderr.write(text + '\n');
const help = `ligature-device — serve a local stdio MCP server through a Ligature relay

Usage:
  ligature-device run --state DIR [--relay URL] [--pairing-code] [--timeout SECONDS] -- COMMAND [ARGS…]
  ligature-device run --state DIR [--relay URL] --upstream "COMMAND ARGS…"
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

async function run(flags, upstreamArgs) {
  if (!upstreamArgs.length && !flags.upstream) throw new Error('Give the stdio MCP command after --, or with --upstream "…".');
  const state = openState(flags);
  const seconds = Number(flags.timeout ?? 60);
  if (!Number.isFinite(seconds) || seconds <= 0) throw new Error('--timeout takes a number of seconds.');
  const upstream = new StdioUpstream({
    ...(upstreamArgs.length ? { command: upstreamArgs[0], args: upstreamArgs.slice(1) } : { command: flags.upstream, shell: true }),
    timeoutMs: seconds * 1000, stderr: flags['quiet-upstream'] ? 'ignore' : 'inherit', log: say,
  });
  const interactive = Boolean(process.stdin.isTTY);
  const gateway = new DeviceGateway({
    state, upstream, log: say,
    onPairing: pairing => say([
      '',
      `“${pairing.name}” (${pairing.client}) asks to use this device's tools, as a ${pairing.via}.`,
      `  request code  ${pairing.display}`,
      `  safety code   ${state.safetyCode}`,
      pairing.via.startsWith('chat app') ? '  The relay can read what a chat app sends and receives.' : '',
      'Allow it only if the caller shows the same two codes:',
      interactive ? `  type  allow ${pairing.display}  or  deny ${pairing.display}`
        : `  ligature-device approve ${pairing.display} --state ${flags.state}`,
    ].filter(Boolean).join('\n')),
  });

  const info = await upstream.start();
  say(`Upstream ready: ${info.serverInfo?.name ?? 'MCP server'} ${info.serverInfo?.version ?? ''}`.trimEnd());

  let stopping = false;
  const stop = code => {
    if (stopping) return;
    stopping = true;
    connection.stop();
    upstream.close();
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
      const [word, value] = line.trim().split(/\s+/);
      if (!word) return;
      if (word === 'allow' || word === 'deny') {
        const pairing = gateway.decide(value, word === 'allow');
        say(pairing ? `${word === 'allow' ? 'Allowed' : 'Denied'} “${pairing.name}”.` : 'No waiting request has that code.');
      } else if (word === 'code') void printCode();
      else if (word === 'agents') say(listAgents(state));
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
  switch (command) {
    case 'run':
      return run(flags, upstream);
    case 'approve':
    case 'deny': {
      if (!positional[0] || !flags.state) throw new Error(`usage: ligature-device ${command} CODE --state DIR`);
      const request = leaveDecision(resolve(flags.state), positional[0], command === 'approve');
      if (!request) throw new Error('No waiting request has that code.');
      say(`${command === 'approve' ? 'Allowing' : 'Denying'} “${request.name}” (${request.client}); the caller picks this up on its next check.`);
      return;
    }
    case 'issue-key': {
      if (!flags.name) throw new Error('usage: ligature-device issue-key --name LABEL --state DIR [--relay URL] [--config FILE]');
      const state = openState(flags);
      const { agent, token } = state.issueKey(flags.name);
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
    case 'agents':
      process.stdout.write(listAgents(openState(flags)) + '\n');
      return;
    case 'revoke': {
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
