// One long-lived stdio MCP server (newline-delimited JSON-RPC). The adapter owns the
// session: it performs the initialize handshake once and then sends one request at a
// time, under its own request ids, so several callers can share the single child.
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';

export const PROTOCOL_VERSION = '2025-06-18';

export class UpstreamError extends Error {}

export class StdioUpstream {
  constructor({ command, args = [], shell = false, env = process.env, cwd, timeoutMs = 60_000, stderr = 'inherit',
    clientInfo = { name: 'ligature-device', version: '0.1.0' }, log = () => {} }) {
    if (!command) throw new Error('An upstream MCP command is required.');
    Object.assign(this, { command, args, shell, env, cwd, timeoutMs, stderr, clientInfo, log });
    this.child = null;
    this.next = 0;
    this.waiting = new Map();
    this.tail = Promise.resolve();
    this.starting = null;
    this.initializeResult = null;
    this.retryAt = 0;
    this.backoffMs = 0;
    this.closed = false;
  }

  /// Start the child if it is not running and return its initialize result.
  async start() {
    if (this.closed) throw new UpstreamError('The adapter is shutting down.');
    if (this.child && this.initializeResult) return this.initializeResult;
    if (!this.starting) {
      if (Date.now() < this.retryAt) throw new UpstreamError('The upstream MCP server is restarting; try again shortly.');
      this.starting = this.#spawn().then(result => {
        this.backoffMs = 0;
        return result;
      }, error => {
        this.backoffMs = Math.min(30_000, Math.max(1_000, this.backoffMs * 2));
        this.retryAt = Date.now() + this.backoffMs;
        this.#stopChild();
        throw error;
      }).finally(() => { this.starting = null; });
    }
    return this.starting;
  }

  async #spawn() {
    const child = spawn(this.command, this.args, {
      shell: this.shell, env: this.env, cwd: this.cwd, detached: process.platform !== 'win32',
      stdio: ['pipe', 'pipe', this.stderr],
    });
    this.child = child;
    this.initializeResult = null;
    child.on('error', error => this.#ended(child, `could not start: ${error.message}`));
    child.on('exit', (code, signal) => this.#ended(child, `exited (${signal ?? code})`));
    child.stdin.on('error', () => { /* reported by the exit handler */ });
    createInterface({ input: child.stdout }).on('line', line => this.#line(child, line));
    const reply = await this.#exchange(child, 'initialize', {
      protocolVersion: PROTOCOL_VERSION, capabilities: {}, clientInfo: this.clientInfo,
    });
    if (reply.error || !reply.result) throw new UpstreamError(`The upstream refused to initialize: ${reply.error?.message ?? 'no result'}`);
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
    this.initializeResult = reply.result;
    return reply.result;
  }

  #line(child, line) {
    if (child !== this.child || !line.trim()) return;
    let message;
    try { message = JSON.parse(line); } catch { return; }
    if (!message || typeof message !== 'object') return;
    if (typeof message.method === 'string') {
      // The reply path carries one answer per request, so a server-initiated request
      // (sampling, elicitation) cannot reach the caller. Refuse it; drop notifications.
      if (message.id !== undefined && message.id !== null) {
        child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: message.id, error: { code: -32601, message: 'Not available through this adapter.' } }) + '\n');
      }
      return;
    }
    const waiting = this.waiting.get(message.id);
    if (!waiting) return;
    this.waiting.delete(message.id);
    clearTimeout(waiting.timer);
    waiting.resolve(message);
  }

  #ended(child, reason) {
    if (child !== this.child) return;
    this.child = null;
    this.initializeResult = null;
    if (!this.closed) this.log(`Upstream MCP server ${reason}.`);
    for (const [id, waiting] of this.waiting) {
      clearTimeout(waiting.timer);
      waiting.reject(new UpstreamError(`The upstream MCP server ${reason}.`));
      this.waiting.delete(id);
    }
  }

  #exchange(child, method, params) {
    const id = ++this.next;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.waiting.delete(id);
        reject(new UpstreamError('The upstream MCP server did not answer in time.'));
      }, this.timeoutMs);
      this.waiting.set(id, { resolve, reject, timer });
      const message = { jsonrpc: '2.0', id, method };
      if (params !== undefined) message.params = params;
      child.stdin.write(JSON.stringify(message) + '\n', error => {
        if (!error || !this.waiting.has(id)) return;
        this.waiting.delete(id);
        clearTimeout(timer);
        reject(new UpstreamError('The upstream MCP server is not accepting requests.'));
      });
    });
  }

  /// Send one request and return the upstream's JSON-RPC response (with the adapter's id).
  /// Requests run strictly one after another.
  request(method, params, beforeSend) {
    const run = async () => {
      beforeSend?.();
      await this.start();
      beforeSend?.();
      return this.#exchange(this.child, method, params);
    };
    const result = this.tail.then(run, run);
    this.tail = result.catch(() => {});
    return result;
  }

  #stopChild() {
    const child = this.child;
    if (!child) return;
    this.#ended(child, 'stopped');
    try { child.stdin.end(); } catch { /* already closed */ }
    try {
      if (process.platform !== 'win32' && child.pid) process.kill(-child.pid, 'SIGTERM');
      else child.kill('SIGTERM');
    } catch { /* already gone */ }
  }

  close() {
    this.closed = true;
    this.#stopChild();
  }
}
