# ligature-device

`ligature-device` serves a local stdio MCP server as a device behind a Ligature
relay. It connects outward to the relay over WebSocket and answers callers that hold a key it issued. The generic adapter serves one stdio process. The Home adapter serves an enrolled Colophon member per participant. Nothing listens on the machine.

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

In generic `run` mode, callers share the configured upstream and its rights. In
`run-home` mode, the authenticated credential determines the Colophon member.
Colophon enforces its current grant, including tool effects and budgets.

## Connect participants to a Colophon Home

Enroll one ordinary Colophon member per participant. Use a pinned account invite
and approve the requested terms with an account device. A reader can request
`reading.books:read`; a writer can request `reading.books:write` for the relevant
record kinds. Use a Colophon CLI with the stdio MCP support from
[Colophon #145](https://github.com/luff-llc/colophon/pull/145).

From the Home machine, create a manifest using the **full account ID** from
Colophon and the actual enrolled member names. The command reads public member
metadata to pin each member key. It creates a new file, leaving an existing
manifest intact.

```sh
ligature-device home-init --root ./colophon-members --members ./members.json \
  editor="${account_id}/book-editor" reader="${account_id}/book-reader"
ligature-device run-home --state ./home-device --members ./members.json \
  --relay https://relay.example --pairing-code
```

Each participant gets its own lazy stdio session, launched as
`colophon --as FULL_ACCOUNT/NAME mcp` with the configured member root.
`--colophon PATH` selects a particular Colophon executable. Duplicate member keys
are refused, as are controller identities and changes to a pinned member key.
Load edits to the manifest by restarting the adapter. A caller can learn only
its own member and tools through the Home interface.

Pair the client with `marginalia-connect pair` as above. On the Home machine,
select the participant **when approving** the pairing. The operator may instead
issue a credential directly. Each command below operates only on the selected
participant.

```sh
ligature-device approve 481-902 --state ./home-device --members ./members.json --participant reader
ligature-device issue-key --state ./home-device --members ./members.json \
  --participant editor --name "Editor CLI" --config ./editor.json
ligature-device agents --state ./home-device --members ./members.json
```

On the participant's machine, use the client config created during pairing or
delivered by the operator. MCP clients discover tools with `tools/list`. The
Home also lists the read-only `ligature_home_status` tool. Each
Colophon descriptor includes its `colophon/effect` of `read`, `propose` or
`write`. For a CLI, `home-status` reports the same member's current local tool
listing and `home-call` returns the complete MCP response. Colophon may list
cached tools while the Home is unreachable. The actual call performs its own
sync and authorization. Check the returned outcome and publication state before
reporting a change as visible on another device.

```sh
ligature-device home-status --config ./editor.json
ligature-device home-call books --config ./reader.json
ligature-device home-call "$write_tool" --config ./editor.json \
  --input ./arguments.json --request-id saving-demo-book-01
marginalia-connect mcp --config ./editor.json
```

A retry of the same intent carries the same Colophon request ID. All call
arguments and request metadata pass through to the member dispatcher. Each
pending upstream call checks the transport credential again as it exits the
local queue. A call already sent to Colophon can finish.

```sh
ligature-device revoke --state ./home-device --members ./members.json --participant editor
```

Revocation invalidates every outstanding transport key and already-approved
pairing for that participant. The reader continues using its existing key.
Use `--key KEY_ID` to revoke a single credential from the operator's list.
The operator can issue new credentials after revocation. To withdraw the
underlying Colophon membership from all access paths, revoke it on the account
device as well. The member's status API is a sealed authenticated
`GET /api/v1/home/status`. It reports its member ID and tool effects, and
returns an error when the member cannot be reached.

## Connect a hosted conversation

The supported topology in source is a chat client with a remote MCP connector,
the relay's per-library OAuth resource, then a connected Home adapter. The
participant's Colophon member remains on the Home machine. From the machine
running `run-home`, generate instructions for one enrolled participant.

```sh
ligature-device hosted-setup --state ./home-device --members ./members.json \
  --participant reader --output ./reader-connector.json
```

The file contains the server URL, discovery URLs, expected member and connection
mode. It contains no bearer or device credentials. It is a setup record for the
operator and participant. Connector products have their own configuration UI.

1. In a hosted client that supports Streamable HTTP and dynamic OAuth public
   registration, add the file's `serverUrl` as a remote MCP server and select
   OAuth. The per-library resource advertises its issuer and the `library`
   scope. Its public client uses S256 PKCE. The root `/mcp` has a fixed Marginalia
   catalog, and `/door/mcp` belongs to a separately configured upstream.
2. Begin authorization in the client. Compare the code on the consent page with
   the pending request shown by the Home adapter. The display name comes from
   OAuth registration. Select the participant from the setup file on the Home
   machine and approve the matching code with the command below.
3. Return to the hosted conversation and request `ligature_home_status`. Compare
   its participant, account and member with the file's `expected` values. The
   status identifies `transport: hosted-oauth` and lists the member's own tool
   effects. Discover and call permitted tools from that conversation.

```sh
ligature-device approve-hosted 481-902 --state ./home-device \
  --members ./members.json --participant reader
```

The matching request must carry the relay's authenticated chat-pairing proof.
The Home operator selects the member during approval. This connection supports
client-initiated conversational turns. The setup and status records explicitly
report `backgroundDispatch: false`. An offline Home cannot service the call.
Live provider installation and end-user consent are outstanding acceptance work.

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

`DeviceState`, `StdioUpstream`, `DeviceGateway`, `ReplayGuard`, `HomeMembers` and
`RelayConnection` are exported for embedding the same pieces in another program.
