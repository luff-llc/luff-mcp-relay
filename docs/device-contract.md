# Device integration contract

The wire names stay Marginalia-compatible. There is no native app or arbitrary
upstream adapter bundled. The synthetic demo is not a production device server.

1. Generate a high-entropy library secret and X25519 device/library key pair.
   Tunnel ID is the first 16 bytes of SHA-256(UTF-8(secret)), hex encoded.
2. Open `GET /v1/tunnels/<32-hex>/connect` as WebSocket, with
   `Authorization: Bearer <secret>`, `X-Marginalia-Device` (stable ID) and
   `X-Marginalia-Platform` (`macOS`, `iOS` etc.). The relay keeps a secret hash.
3. Send `{"type":"ready","key":"<base64url X25519 public key>"}`. Heartbeats
   are `{"type":"ping"}` / `{"type":"pong"}`. See source for pairing-code messages.
   An app's device adds `"app":"<key>"` to `ready` (`taupe`, `sepia`, `tawny`,
   `fawn` or `stockpea`); the library is then that app's for good (the first app named keeps it)
   and answers chat apps only at `/<key>/mcp`. Each app keeps its own tunnel secret.
   The connect request carries `X-Colophon-Library: <library ID>`. One `entitlement` frame
   carries the purchase proofs from the library's `library.purchases` records: `jws` holds them
   separated by single spaces, each a transaction JWS optionally followed by `~` and its
   renewal JWS; or `proofs` holds them typed: `{"store":"appstore","signedTransaction",
   "signedRenewal"?}` or `{"store":"play","packageName","productId","purchaseToken"}` (Google
   Play). At most 4 count (the checker's limit), newest first. The relay passes them to LUFF's
   checker and answers once.
   A library with no purchase (covered only by a rented home) proves itself with
   `"membership":{"headers":{...},"body":"..."}` in the same frame (with or without `jws`): a
   Colophon signed call by one of the library's member keys (purpose `colophon.membership`, for
   the checker's `POST /api/paid/v1/membership`), whose body is the JSON `{library, tunnel}`.
   `headers` are the call's headers unchanged and `body` its exact bytes as a string. The relay
   checks that the body names this tunnel and the library from `X-Colophon-Library`, then passes
   it to the checker as `membership: {tunnel, headers, body}`; the checker verifies the signature
   against the library's access list. A call naming another tunnel or library is refused without
   asking the checker.
   `library.purchases` tools are never forwarded to chat apps.
   After every `ready` and every proof the relay says where the library stands:
   `{"type":"entitlement","active":bool,"code":…,"by":"app"|"home"|null,"until":<ms>|null,"kinds":[…],"signIn":1,"checker"?}`.
   `code` is stable: `covered`, `notCovered` (nothing pays), `otherKind` (paid for other kinds of
   data, listed in `kinds`, not this app's), `unchecked` (the checker can't be reached),
   `unnamed` (no `X-Colophon-Library`), `badProof` (a proof the relay couldn't read) or `free` (a
   development relay). `checker`, present while the library is not yet proven, is the origin a
   membership proof is signed for. A device that names no app (the `colophon` CLI) is charged
   like any other: it proves its library with a membership proof.
   `signIn` is the version of the sign-in details below (`colophon/chat-sign-in/1`). A relay that
   sends none is older and may send details the device can't read; say so instead of waiting for a sign-in to fail.
   A refused chat-app key may answer 401 with `{"error":{"code":"ended","ends":<ms>}}` or
   `{"error":{"code":"revoked"}}`; the relay tells the chat app which, with the date.
4. Receive `{id, method, path, headers, body}` envelopes. `body` is base64 bytes.
   Reply with matching `id`, HTTP `status`, `contentType` and base64 `body`.
5. `/sealed` uses X25519 and HKDF-SHA256, salt `ephemeralPublic || devicePublic`,
   info `marginalia-sealed-v1`, producing two 32-byte AES-GCM keys. Request/reply
   AAD is `marginalia-sealed-v1 request` / `marginalia-sealed-v1 reply`.
   See [sealed client](../packages/marginalia-connect/src/sealed.mjs).

The decrypted request contains `method`, `path`, `headers`, base64 `body`, `ts` and
`queued`. A real device must validate version, key/nonce lengths, authentication
tags, timestamps/replay rules, authentication and scopes before execution. The
exported `openRequest` is a fixture primitive; it supplies no authorization or
replay persistence.

OAuth pairing uses `POST /api/v1/pairings` with the sign-in's details, followed by
`GET /api/v1/pairings/<id>` carrying `x-pairing-secret`. The device must show
explicit consent, verify `x-marginalia-chat-proof` against its library secret and
return a separately scoped agent key only after approval. Never return the library secret.

The details are `name`, `clientId`, `redirect` (the exact address the person
returns to), `challenge` (the S256 PKCE challenge) and `scopes`. `client` is a sentence for the person, saying
that the relay can read what the app sends and receives; show it, or say the same, before they
approve. The device answers `id`,
`secret` and `nonce`: 256 fresh random bits, made after it has the details, as 64
lower-case hex digits, drawn again while a waiting request has the same code. Both sides then make the code themselves:

1. SHA-256 over `colophon/chat-sign-in/1`, a line feed, and the canonical JSON (RFC 8785) of
   `name`, `client` (the value of `clientId`, not the sentence), `redirect`, `challenge`, `scopes` (sorted, each once), `ends` (null here)
   and `nonce`.
2. The first 12 hex digits as a number, modulo 1,000,000, written `000-000`.

Hash `name` and `clientId` as sent. The relay sends a name without control characters, characters
that show nothing or a space around it, at most 120 bytes, and a return address of plain ASCII
without a backslash, user part, fragment or empty port, on https or the same computer.

A device that can't read the details answers 400; the page then says that the device and the relay
are on different versions.

The device shows that code and, as prominently, the return address: someone who sends a person
their own sign-in link gets a matching code too. The approved answer carries `state`,
`token`, `scopes` and `digest`, the hash above as 64 lower-case hex digits; the relay refuses
an approval with any other digest. A device that sends no `nonce` makes its own `code` and
returns no `digest`; the page then shows that code. A `nonce` the relay can't use is an error,
never a reason to show the device's `code`. None of this protects against a dishonest relay,
which draws the page.

The relay repeats well-formed `scopes` (dotted names, at most 16) to the
chat app in its token response, known or not, and gives nothing because of them. A chat app only suggests, and the person
accepts each change in their app. So an approval that names `library.save`, `library.add`, `insights.write` or
`reading.write`, or that has sections in `save`, connects nothing: the page says to remove it on the device and allow
suggestions only. A connection saved before the relay checked this is forgotten at its next use, and the chat app connects
again. The relay can't see leave that a device gives without naming it. OAuth and Node pairing have different provenance. Read the
[Worker](../packages/relay-worker/src/index.ts) and synthetic tests before
implementing compatibility.

Root MCP permits `search_library`, `knowledge_search`, `knowledge_open`, `get_item`,
`suggest_notes`, `get_suggestion`, plus
initialize/ping/initialized/list/call and a device's pages (below). Tools that change the library at once pass for a
signed-in chat app at no address: `collect_link`, `add_note`, `add_highlight`, `add_book`, `add_insight`, `import_book_history`,
`set_reading_state`, `set_book_plan` and `notebook_page_read`. A caller that brings a device's own key (`mrg_…`) to
`/t/<id>/mcp`, such as an agent on the person's computer, isn't a signed-in chat app: there the device's rules are the only limit. A different product must review this allowlist,
annotations, scopes, initialization instructions and consent pages together.
Per-tunnel/device surfaces have different policy and still require device checks.

## Pages

A device may bring pages that a chat app shows (MCP Apps). The relay passes on `resources/list`,
`resources/templates/list` and `resources/read` with their errors, and in the `initialize` answer `resources` and
`extensions["io.modelcontextprotocol/ui"]`. The address is `ui://<section>/<name>`, at most 200 characters. A page is
allowed and charged like a tool of that section (`<section>__page`): a list leaves out the others, and reading one is
answered with `-32002`, or at a library's own address with what the library has to pay for. The relay sees the address
only; which chat may read which page is the device's to decide. The tools, cards and limits themselves are Colophon's
(`docs/agent-access.md` and `crates/colophon-agent/cards.json` there), and the relay keeps no list of its own.

### A tool that names its section

An app's own tools can't carry a section of the library in their names (`links__send`). Such a tool may say in the device's
`tools/list` which one it works in: `_meta["colophon/section"]: "reading.saved"`. At `/mcp` and at a library's own address a
relay that charges then goes by that section in place of the one in the name. A page costs what the tools that name it cost,
all of them. The word is taken from the device's list only, never from a chat app. It is ignored for a tool whose name
belongs to an app's kind already, and when it names `library`, `library.purchases` or a section no purchase covers; the tool
then needs a rented home. It gives no access.

The section counts only while Colophon vouches for it: `capabilities.experimental["colophon/section"]: {}` in the device's
own `initialize` answer, which a program behind Colophon can't write (from its commit adb24224). Without that mark the relay
goes by the name alone and takes `colophon/section` off the tool list it passes on. It asks for the mark itself, with the
chat app's own key, at most once a connection and only when a list names a section that would count.

**Which list counts.** The last `tools/list` of each chat app, for that chat app alone. Its next page, asked for with the
`nextCursor` it was given, adds to it; a list with any other cursor or none replaces it. Colophon keeps the same list and holds a
page to it, so what is charged and what can be reached agree. What
the list doesn't name isn't passed on, whatever is paid for: the chat app is told that the tools have changed, and to list them again.

**When the device connects again** the mark and the lists are forgotten on both sides, and until a chat app has listed its
tools again a page gets nothing from the library. Ligature answers each message with one JSON answer and keeps no MCP
session, so it can't send `notifications/tools/list_changed`. In its place it sends `initialize` and `tools/list`, with that
chat app's key and every cursor to the end, before it passes on a call or page that may be a program's. It does the same after it slept. If
any part fails, nothing is passed on. The new list alone decides: a price that changed is asked for, and a page that only a
new tool names may be read.

**One at a time.** While a list of a chat app is unanswered, no call or page of that chat app that may be a program's goes on,
and no second list. So the list that was charged by is the one the device goes by when the page reaches it.

An answer through the tunnel may be just under 16 MiB, which holds a page of 1 MiB however it is written. The relay sets no
limit of its own; Cloudflare's for a received WebSocket message is 32 MiB. A chat app's request stays under 2 MB.

## Other device messages

| Device sends | Relay answers | Notes |
| --- | --- | --- |
| `{"type":"push-token","token":"<hex>","environment":"production"\|"development","topic":"<bundle ID>"}` | nothing | `topic` is kept only when the operator lists it in `APNS_TOPICS`; otherwise `APNS_TOPIC` applies. |
| `{"type":"push-test"}` | `{"type":"push-test","sent":true}` or `{"type":"push-test","reason":…}` | A silent push to this device only. |
| `{"type":"usage"}` | `{"type":"usage",…,"wake":true\|false}` | `wake` says whether this device can be woken. |
| `{"type":"entitlement","jws":"<proof> <proof>…"}` or `{"type":"entitlement","proofs":[…]}` (a `jws` proof is `tx` or `tx~renewal`; `renewalJWS` still works with one proof) | `{"type":"entitlement","active":bool,"code":…,"by":…,"until":…,"kinds":[…],"signIn":1,"checker"?}` | `code` as in step 3. Google Play proofs go in `proofs`. |

Queued writes need durable device command-ID deduplication, including across
restarts. Lost replies do not prove execution failed.
