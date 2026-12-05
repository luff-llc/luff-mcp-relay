// Device state: the library secret, the X25519 key pair and the agent keys this
// device has issued. Everything lives in one directory (0700) in 0600 files.
// Agent keys are stored as SHA-256 hashes; a key is shown once, when issued.
import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { b64url, fromB64url, privateKeyFromRaw, rawPublicKey, safetyCode } from 'marginalia-connect/sealed';

const sha256 = text => createHash('sha256').update(text).digest();

export function writePrivate(path, text) {
  const scratch = `${path}.${process.pid}.tmp`;
  writeFileSync(scratch, text, { mode: 0o600 });
  chmodSync(scratch, 0o600);
  renameSync(scratch, path);
}

/// `https://relay.example` as given by the operator → its origin, or an error.
export function relayOrigin(value) {
  let url;
  try { url = new URL(value); } catch { throw new Error('The relay must be an origin such as https://relay.example.'); }
  const local = ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname);
  if ((url.protocol !== 'https:' && !(url.protocol === 'http:' && local))
    || url.username || url.password || url.pathname !== '/' || url.search || url.hash) {
    throw new Error('The relay must be an HTTPS origin, or an HTTP origin on loopback.');
  }
  return url.origin;
}

export class DeviceState {
  constructor(directory, device) {
    this.directory = directory;
    this.relay = device.relay;
    this.secret = device.secret;
    this.deviceId = device.deviceId;
    this.privateKey = fromB64url(device.privateKey);
    this.publicKey = rawPublicKey(privateKeyFromRaw(this.privateKey));
    this.tunnel = sha256(this.secret).toString('hex').slice(0, 32);
    this.address = `${this.relay}/t/${this.tunnel}#k=${b64url(this.publicKey)}`;
    this.safetyCode = safetyCode(this.publicKey);
    this.agentsPath = join(directory, 'agents.json');
    this.agentsStamp = null;
    this.agentList = [];
  }

  /// Load the state in `directory`, creating it when `relay` is given and nothing exists yet.
  static open(directory, { relay } = {}) {
    const path = join(directory, 'device.json');
    if (!existsSync(path)) {
      if (!relay) throw new Error(`No device state in ${directory}. Pass --relay to create it.`);
      mkdirSync(directory, { recursive: true, mode: 0o700 });
      chmodSync(directory, 0o700);
      writePrivate(path, JSON.stringify({
        version: 1, relay: relayOrigin(relay), secret: randomBytes(48).toString('base64url'),
        privateKey: b64url(randomBytes(32)), deviceId: `ligature-device-${randomUUID()}`, created: new Date().toISOString(),
      }, null, 2) + '\n');
    }
    const device = JSON.parse(readFileSync(path, 'utf8'));
    if (device.version !== 1 || typeof device.secret !== 'string' || device.secret.length < 32
      || typeof device.privateKey !== 'string' || fromB64url(device.privateKey).length !== 32
      || typeof device.deviceId !== 'string') {
      throw new Error(`${path} is not a ligature-device state file.`);
    }
    device.relay = relayOrigin(device.relay);
    if (relay && relayOrigin(relay) !== device.relay) {
      throw new Error(`This state belongs to ${device.relay}. Use another --state directory for a different relay.`);
    }
    return new DeviceState(directory, device);
  }

  /// Agent records, reread when another process (issue-key, revoke) changed the file.
  agents() {
    let stamp = null;
    try { const info = statSync(this.agentsPath); stamp = `${info.mtimeMs}:${info.size}:${info.ino}`; } catch { /* none yet */ }
    if (stamp !== this.agentsStamp) {
      this.agentsStamp = stamp;
      this.agentList = stamp ? JSON.parse(readFileSync(this.agentsPath, 'utf8')).agents ?? [] : [];
    }
    return this.agentList;
  }

  saveAgents(agents) {
    writePrivate(this.agentsPath, JSON.stringify({ version: 1, agents }, null, 2) + '\n');
    this.agentsStamp = null;
  }

  /// Issue a key for one caller. The key itself is returned once and never stored.
  issueKey(name, via = 'issued locally') {
    const label = cleanLabel(name);
    const token = `mrg_${randomBytes(32).toString('base64url')}`;
    const agent = { id: randomBytes(6).toString('hex'), name: label, via, created: new Date().toISOString(), hash: sha256(token).toString('hex') };
    this.agentsStamp = null;
    this.saveAgents([...this.agents(), agent]);
    return { agent, token };
  }

  /// The agent a bearer key belongs to, or null.
  authenticate(authorization) {
    const match = /^Bearer (mrg_[A-Za-z0-9_-]{20,200})$/.exec(String(authorization ?? ''));
    if (!match) return null;
    const presented = sha256(match[1]);
    let found = null;
    for (const agent of this.agents()) {
      const stored = Buffer.from(String(agent.hash), 'hex');
      if (stored.length === presented.length && timingSafeEqual(stored, presented)) found = agent;
    }
    return found;
  }

  revoke(idOrName) {
    const agents = this.agents();
    const kept = agents.filter(agent => agent.id !== idOrName && agent.name !== idOrName);
    if (kept.length !== agents.length) this.saveAgents(kept);
    return agents.length - kept.length;
  }
}

export function cleanLabel(value, fallback = 'Agent') {
  return String(value ?? '').replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 60) || fallback;
}
