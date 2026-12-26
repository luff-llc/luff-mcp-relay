# Device integration contract

The wire names stay Marginalia-compatible. There is no native app bundled. The
synthetic demo is not a production device server. [`ligature-device`](../packages/ligature-device)
implements this contract for one local stdio MCP server: sealed requests only, keys
it issues itself, and pairing that waits for a decision on the device.

1. Generate a high-entropy library secret and X25519 device/library key pair.
   Tunnel ID is the first 16 bytes of SHA-256(UTF-8(secret)), hex encoded.
2. Open `GET /v1/tunnels/<32-hex>/connect` as WebSocket, with
   `Authorization: Bearer <secret>`, `X-Marginalia-Device` (stable ID) and
   `X-Marginalia-Platform` (`macOS`, `iOS` etc.). The relay keeps a secret hash.
3. Send `{"type":"ready","key":"<base64url X25519 public key>"}`. Heartbeats
   are `{"type":"ping"}` / `{"type":"pong"}`. See source for pairing-code messages.
   An app's device adds `"app":"<key>"` to `ready` (`taupe`, `sepia`, `tawny` or
   `fawn`); the library is then that app's for good (the first app named keeps it)
   and answers chat apps only at `/<key>/mcp`. Each app keeps its own tunnel secret.
   The connect request carries `X-Colophon-Library: <library ID>`. One `entitlement` frame
   carries the purchase proofs from the library's `library.purchases` records: `jws` holds them
   separated by single spaces, each a transaction JWS optionally followed by `~` and its
   renewal JWS (at most 8). The relay passes them to LUFF's checker and answers once.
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

OAuth pairing uses `POST /api/v1/pairings` with name/client/scopes, followed by
`GET /api/v1/pairings/<id>` carrying `x-pairing-secret`. The device must show
explicit consent, verify `x-marginalia-chat-proof` against its library secret and
return a separately scoped agent key only after approval. Results include `id`,
`secret`, human verification `code`, `state`, `token`, `scopes`. Never return the
library secret. OAuth and Node pairing have different provenance. Read the
[Worker](../packages/relay-worker/src/index.ts) and synthetic tests before
implementing compatibility.

Root MCP permits `search_library`, `knowledge_search`, `knowledge_open`, `get_item`,
`add_note`, `add_insight`, `suggest_notes`, `get_suggestion`, plus
initialize/ping/initialized/list/call. `collect_link` is excluded until the device
enforces URL-fetch SSRF protection. A different product must review this allowlist,
annotations, scopes, initialization instructions and consent pages together.
Per-tunnel/device surfaces have different policy and still require device checks.

## Other device messages

| Device sends | Relay answers | Notes |
| --- | --- | --- |
| `{"type":"push-token","token":"<hex>","environment":"production"\|"development","topic":"<bundle ID>"}` | nothing | `topic` is kept only when the operator lists it in `APNS_TOPICS`; otherwise `APNS_TOPIC` applies. |
| `{"type":"push-test"}` | `{"type":"push-test","sent":true}` or `{"type":"push-test","reason":…}` | A silent push to this device only. |
| `{"type":"usage"}` | `{"type":"usage",…,"wake":true\|false}` | `wake` says whether this device can be woken. |
| `{"type":"entitlement","jws":"<proof> <proof>…"}` (a proof is `tx` or `tx~renewal`; `renewalJWS` still works with one proof) | `{"type":"entitlement","active":bool,"by":"app"\|"home"\|null,"until":<ms>\|null,"accepted":<n>}` or `{"active":false,"reason":…}` | `active` is whether the library is covered for this app's kind; `accepted` how many proofs the checker accepted for this library. Google Play proofs are not passed on yet. |

Queued writes need durable device command-ID deduplication, including across
restarts. Lost replies do not prove execution failed.
