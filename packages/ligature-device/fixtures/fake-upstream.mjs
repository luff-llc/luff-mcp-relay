#!/usr/bin/env node
// A small stdio MCP server for tests: newline-delimited JSON-RPC, a few tools.
import { createInterface } from 'node:readline';

export const TOOLS = [
  {
    name: 'echo', title: 'Echo', description: 'Returns its input.',
    inputSchema: { type: 'object', properties: { text: { type: 'string', maxLength: 100 } }, required: ['text'], additionalProperties: false },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    _meta: { 'example.test/effect': 'read' },
  },
  {
    name: 'add_note', description: 'Shares a name with a Marginalia write tool.',
    inputSchema: { type: 'object', properties: { text: { type: 'string' } }, additionalProperties: false },
    annotations: { readOnlyHint: false, destructiveHint: false },
  },
  { name: 'fail', description: 'Always fails.', inputSchema: { type: 'object' } },
  { name: 'slow', description: 'Answers after a delay.', inputSchema: { type: 'object', properties: { ms: { type: 'number' } } } },
  { name: 'big', description: 'Returns text of a chosen size.', inputSchema: { type: 'object', properties: { bytes: { type: 'number' } } } },
];

if (import.meta.url === `file://${process.argv[1]}`) {
  let initialized = 0, active = 0, peak = 0;
  const send = message => process.stdout.write(JSON.stringify(message) + '\n');
  const pause = ms => new Promise(done => setTimeout(done, ms));
  createInterface({ input: process.stdin }).on('line', async line => {
    const message = JSON.parse(line);
    if (message.id === undefined) return;
    active++;
    peak = Math.max(peak, active);
    try {
      const { id, method, params } = message;
      if (method === 'initialize') {
        initialized++;
        send({ jsonrpc: '2.0', id, result: { protocolVersion: params.protocolVersion, capabilities: { tools: {} },
          serverInfo: { name: 'fake-upstream', version: '1.2.3' }, instructions: 'Fixture instructions.' } });
      } else if (method === 'ping') send({ jsonrpc: '2.0', id, result: {} });
      else if (method === 'tools/list') send({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
      else if (method === 'tools/call') {
        const args = params.arguments ?? {};
        if (params.name === 'fail') send({ jsonrpc: '2.0', id, result: { isError: true, content: [{ type: 'text', text: 'refused: no' }] } });
        else if (params.name === 'slow') { await pause(args.ms ?? 50); send({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: 'done' }] } }); }
        else if (params.name === 'big') send({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: 'x'.repeat(args.bytes ?? 0) }] } });
        else if (params.name === 'crash') process.exit(7);
        else {
          send({ jsonrpc: '2.0', id, result: {
            content: [{ type: 'text', text: JSON.stringify({ name: params.name, arguments: args, pid: process.pid, initialized, peak }) }],
            structuredContent: { arguments: args }, _meta: { 'example.test/request': params._meta ?? null }, isError: false,
          } });
        }
      } else send({ jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown method ${method}`, data: { method } } });
    } finally { active--; }
  });
  process.stdin.on('end', () => process.exit(0));
}
