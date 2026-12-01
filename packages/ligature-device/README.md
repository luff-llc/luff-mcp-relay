# ligature-device

`ligature-device` serves a local stdio MCP server as a device behind a Ligature
relay. It keeps one upstream process, connects outward to the relay over WebSocket
and answers callers that hold a key it issued. Nothing listens on the machine.

Requires Node.js **22.13 or newer**. Developer preview; not published to npm.
From a checkout, run `node packages/ligature-device/bin/ligature-device.mjs`.

```sh
ligature-device run --state ./device --relay https://relay.example --pairing-code \
  -- my-mcp-server --stdio
```

The first run creates `./device` (mode 700, files mode 600) with the library
secret, the device's X25519 key and, later, the hashes of the keys it issues.
`--relay` is saved there and can be left out afterwards. The command prints the
device address, its safety code and, with `--pairing-code`, a short code.

## Connect a caller

On the caller's machine, pair [`marginalia-connect`](../marginalia-connect) with
the short code (or the full address ending in `#k=…`):

```sh
marginalia-connect pair K7Q-2MF --relay https://relay.example --name "My agent" --config ./agent.json
```

Both sides print a request code and the safety code. If they match, allow the
request on the device: type `allow 481-902` in the terminal running the adapter,
or from another terminal on the same machine:

```sh
ligature-device approve 481-902 --state ./device
```

The caller then exposes the upstream's tools to any MCP host:

```sh
marginalia-connect mcp --config ./agent.json
```

Without pairing, `ligature-device issue-key --name "My agent" --state ./device
--config ./agent.json` writes the same configuration file directly; move it to the
caller over a channel you trust. `agents` lists issued keys and `revoke ID|NAME`
removes one; a running adapter refuses it from the next request.

A chat app can also connect by OAuth at the per-library address
`https://relay.example/t/<tunnel>/mcp`. The adapter shows that request as "chat app
through the relay"; the relay can read what such an app sends and receives. The
relay's root `/mcp` address keeps its own tool list and will not show other tools.

## What the adapter checks

- Only sealed requests are opened. Version, key and nonce lengths and the
  authentication tag are checked; a request must be at most five minutes old or
  new, and each nonce is accepted once (remembered on disk across restarts).
- MCP requests need a key issued by this device. Pairing requests need none, wait
  for a local decision, expire after ten minutes and at most five wait at a time.
- A pairing that claims to come from the relay's OAuth flow must carry the relay's
  proof for this library.

The adapter authenticates callers; it does not decide what a tool may do. Every
caller with a key reaches the same upstream process with the same rights, so the
upstream must enforce its own. There are no per-key scopes.

## How requests reach the upstream

The adapter performs the MCP `initialize` handshake with the upstream once and
answers each caller's `initialize` with that result. Requests are sent one at a
time under the adapter's own ids, and the answer is returned with the caller's id
and otherwise unchanged. Caller notifications are accepted and not forwarded.
Server-initiated requests and notifications are not delivered: the relay carries
one reply per request. If the upstream exits it is started again on the next
request. `--timeout` (default 60 seconds) bounds one upstream call; the relay
itself gives a device 30 seconds. Results over 2 MB are refused with an error.
Writes are not queued for an offline device: a queued request that arrives late
fails the age check.

## Node API

`DeviceState`, `StdioUpstream`, `DeviceGateway`, `ReplayGuard` and
`RelayConnection` are exported for embedding the same pieces in another program.
