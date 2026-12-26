// The outbound WebSocket to the relay: authenticate with the library secret, announce
// the device key, answer request envelopes, keep the socket alive and reconnect.
import WebSocket from 'ws';
import { b64url } from 'marginalia-connect/sealed';

const PLATFORMS = { darwin: 'macOS', linux: 'Linux', win32: 'Windows' };

export class RelayConnection {
  constructor({ state, handle, log = () => {}, onFatal = () => {}, onReady = () => {}, pingMs = 25_000, pongMs = 10_000,
    maxBackoffMs = 30_000, platform = PLATFORMS[process.platform] ?? 'unknown' }) {
    Object.assign(this, { state, handle, log, onFatal, onReady, pingMs, pongMs, maxBackoffMs, platform });
    this.socket = null;
    this.stopped = false;
    this.attempt = 0;
    this.timers = new Set();
    this.codeWaiters = [];
    this.connected = false;
  }

  start() { this.#dial(); }

  #later(ms, action) {
    const timer = setTimeout(() => { this.timers.delete(timer); action(); }, ms);
    this.timers.add(timer);
    return timer;
  }

  #dial() {
    if (this.stopped) return;
    const url = `${this.state.relay.replace(/^http/, 'ws')}/v1/tunnels/${this.state.tunnel}/connect`;
    const socket = new WebSocket(url, {
      headers: { authorization: `Bearer ${this.state.secret}`, 'x-marginalia-device': this.state.deviceId, 'x-marginalia-platform': this.platform },
      handshakeTimeout: 20_000, maxPayload: 8 * 1024 * 1024,
    });
    this.socket = socket;
    let ping = null, pong = null;
    socket.on('open', () => {
      this.attempt = 0;
      this.connected = true;
      socket.send(JSON.stringify({ type: 'ready', key: b64url(this.state.publicKey) }));
      this.log(`Connected to ${this.state.relay}.`);
      ping = setInterval(() => {
        if (socket.readyState !== WebSocket.OPEN) return;
        socket.send(JSON.stringify({ type: 'ping' }));
        pong ??= setTimeout(() => { this.log('The relay stopped answering; reconnecting.'); socket.terminate(); }, this.pongMs);
      }, this.pingMs);
      this.onReady();
    });
    socket.on('message', raw => {
      let message;
      try { message = JSON.parse(raw.toString()); } catch { return; }
      if (message?.type === 'pong') { clearTimeout(pong); pong = null; return; }
      if (message?.type === 'pairing-code') {
        const waiter = this.codeWaiters.shift();
        if (waiter) waiter(message);
        return;
      }
      if (message?.type === 'notice' && typeof message.text === 'string') { this.log(`Relay: ${message.text.slice(0, 300)}`); return; }
      if (typeof message?.id !== 'number') return;
      Promise.resolve(this.handle(message)).then(reply => {
        if (socket.readyState !== WebSocket.OPEN) return;
        socket.send(JSON.stringify({ id: message.id, status: reply.status, contentType: reply.contentType, body: Buffer.from(reply.body).toString('base64') }));
      }).catch(error => this.log(`Could not answer a request: ${error.message}`));
    });
    socket.on('unexpected-response', (_request, response) => {
      response.resume();
      socket.terminate();
      if (response.statusCode === 401) {
        this.stopped = true;
        this.onFatal(new Error('The relay refused the library secret for this tunnel.'));
      } else this.log(`The relay answered ${response.statusCode}.`);
    });
    socket.on('error', error => { if (!this.stopped) this.log(`Relay connection: ${error.message}`); });
    socket.on('close', () => {
      clearInterval(ping);
      clearTimeout(pong);
      if (this.socket === socket) { this.socket = null; this.connected = false; }
      for (const waiter of this.codeWaiters.splice(0)) waiter({ reason: 'The relay connection closed.' });
      if (this.stopped) return;
      const wait = Math.min(this.maxBackoffMs, 1_000 * 2 ** Math.min(this.attempt++, 10)) * (0.5 + Math.random() / 2);
      this.log(`Disconnected; reconnecting in ${Math.ceil(wait / 1000)} s.`);
      this.#later(wait, () => this.#dial());
    });
  }

  /// Ask the relay for a short pairing code that finds this device (it grants nothing).
  pairingCode(timeoutMs = 10_000) {
    return new Promise((resolve, reject) => {
      if (!this.socket || this.socket.readyState !== WebSocket.OPEN) { reject(new Error('Not connected to the relay.')); return; }
      const timer = this.#later(timeoutMs, () => {
        this.codeWaiters = this.codeWaiters.filter(item => item !== waiter);
        reject(new Error('The relay did not return a pairing code.'));
      });
      const waiter = message => {
        clearTimeout(timer);
        this.timers.delete(timer);
        if (typeof message.code === 'string') resolve({ code: message.code, expires: message.expires });
        else reject(new Error(message.reason ?? 'The relay did not return a pairing code.'));
      };
      this.codeWaiters.push(waiter);
      this.socket.send(JSON.stringify({ type: 'pairing-code' }));
    });
  }

  stop() {
    this.stopped = true;
    for (const timer of this.timers) clearTimeout(timer);
    this.timers.clear();
    this.socket?.close();
  }
}
