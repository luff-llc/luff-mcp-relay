# Deploy your own Ligature

Local work needs no Cloudflare login. Production needs your own Workers account
and Durable Objects support. This cut has no Node server or Docker adapter.

## From source

```sh
npm ci
npm test
npm run build
cp packages/relay-worker/wrangler.toml packages/relay-worker/wrangler.production.toml
```

Edit that copy: choose an unused Worker name, set `RELAY_ORIGIN` to its exact public
HTTPS origin and optionally add your own custom-domain route. Keep all three
bindings and migrations. Never deploy the localhost config to production.
Account-specific configuration belongs outside public Git.

```sh
# Explicit operator actions after reviewing configuration:
npx wrangler login
npx wrangler deploy --config packages/relay-worker/wrangler.production.toml
```

Source `main` is `src/index.ts`, relative to its config. Migrations `v1`, `v2`,
`v3` create SQLite objects `Tunnel`, `Gateway`, `Codes`. Preserve binding names
and migration tags on upgrades; changes can orphan access state. Test upgrades and
rollback on a separate staging Worker with synthetic devices.

## From a tarball

Repository versions are currently unpublished. Build verified artifacts first:

```sh
npm run verify:packages
# In a separate Worker project:
npm init -y
npm install /path/to/luff-llc-ligature-0.1.0-dev.0.tgz
cp node_modules/@luff-llc/ligature/wrangler.example.toml wrangler.toml
```

Install compatible Wrangler locally (this repository pins `4.151.0`), update
the sample name/origin and run `npx wrangler deploy --dry-run`. The template loads
`node_modules/@luff-llc/ligature/dist/index.js`. You may instead re-export the
handler/classes from your Worker module. No private checkout is required.

## Optional adapters

Default configuration includes neither Workers AI nor APNs credentials. Legacy
hosted-agent code is Marginalia-specific and opt-in; enabling it changes what
content the operator processes. Review consent, model and limits before adding an
`AI` binding. It is unnecessary for OAuth.

Apple wake needs your own `APNS_TEAM_ID`, `APNS_TOPIC`, `APNS_KEY_ID` and
`APNS_KEY_P8`. Store key material with `wrangler secret put`, never source files.
No Apple production identity is supplied. Optional Directory verification uses
the `OPENAI_APPS_CHALLENGE` secret; it is unrelated to OAuth.

## The door (staging only)

The door is a pass-through MCP address at `/door/mcp`. A chat app holds a token
issued by an external identity service; the door checks it and forwards the call
to one upstream MCP address. It is off unless these public vars are all set and
valid:

- `DOOR_ISSUER`: the identity service origin, for example `https://id.example.com`.
- `DOOR_JWKS_URL`: its published keys address, on the same origin.
- `DOOR_UPSTREAM_MCP`: the one upstream MCP address.
- `DOOR_SCOPES` (optional): up to eight space-separated scope names to publish.

It needs no secret and no storage. The door is meant for staging only. That is the
operator's choice: the code does not enforce it, and the door is on wherever its three
variables are set. Keep the vars out of production config and out
of `wrangler.toml`; the sample lists them commented out. Metadata is at
`/.well-known/oauth-protected-resource/door/mcp`. `GET` and `DELETE` on `/door/mcp`
answer 405. Addresses are counted per IPv6 /64.

## The home route

The home route passes plain HTTP requests from `<origin>/home/<slot>/<rest>?<query>`
to `<HOME_UPSTREAM>/<slot>/<rest>?<query>`, a Colophon home that verifies every
request itself. It is not MCP. It is off unless the public var `HOME_UPSTREAM` is an
`https:` address with no credentials, query or fragment, on an origin other than
this Worker's own; a path is allowed, so `https://home.example/v1/libraries` sends
`/home/<slot>/x` to `https://home.example/v1/libraries/<slot>/x`. Otherwise `/home/...` answers the usual 404.
It needs no secret and no storage, and works with or without the door.

- Methods: `GET`, `HEAD`, `PUT`, `POST`, `DELETE`; others answer 405. `OPTIONS` gets
  the Worker's shared CORS preflight answer (204), like every route. A home's own
  answers get no CORS headers.
- The slot is the first path segment: 8 to 64 characters of `a-z` and `0-9`, else 404.
- Sent on, unchanged: `Authorization`, `Content-Type`, `If-Match`, `If-None-Match`,
  `Accept`, and the body as a stream. Ligature copies only these five headers;
  Cloudflare adds its own to a Worker's outgoing request, such as `CF-Worker`.
- Returned, unchanged: the status and body, with `Content-Type`, `WWW-Authenticate`,
  `Retry-After`, `ETag`, `Cache-Control` and `Content-Length`. Redirects are not
  followed and `Location` is not copied. A status outside 200 to 599 answers 502.
- Path rule: the path and query go on as the Worker received them, not decoded or
  re-encoded. Cloudflare's edge may normalise a URL before the Worker sees it, and
  the runtime resolves a literal `..`, so callers must send and sign canonical paths.
  After the slot, the path may hold only `A-Z a-z 0-9 - . _ ~ ! $ & ( ) * + , ; = : @ /`
  and `%XX` escapes, and the query only those characters plus `?`; every `%` needs
  two hex digits. A request is refused with 400, and nothing is sent, for anything
  else, and also for a `.` or `..` segment (also as `%2e`), an empty segment (`//`),
  a backslash or `%5c`, `%2f`, `%00`, or a `#`.
- Limit: 3000 requests a minute per address (IPv6 by /64), counted in memory; the
  optional var `HOME_PER_MINUTE` (digits, 1 to 100000) changes it, and any other value
  turns the route off. Beyond the limit the answer is 429 with `Retry-After: 60`. If
  the counter fails, the request goes on. This is a courtesy limit held in one
  in-memory object, and a caller with many IPv6 networks can exceed it; real abuse
  control belongs in a Cloudflare rate-limiting rule.
- If the home cannot be reached the answer is 502 `{"error":"home_unreachable"}`.
  Ligature's own answers carry `x-ligature: 1`; a home's never do.
- There is no timeout of Ligature's own, so Cloudflare's limits apply: about 100
  seconds to the first response byte, and request bodies of 100 MB on Cloudflare's
  Free and Pro plans, more on higher plans.

The operator can read what passes through. Keep the var out of production config
unless that is intended; the sample lists it commented out.

## A staging Worker from this repository

Keep staging as its own Worker with its own name, origin and Durable Objects.
Copy `packages/relay-worker/wrangler.toml` to `wrangler.staging.toml` beside it
(ignored by Git), then set the Worker name, `RELAY_ORIGIN`, the route and, to turn
the door on, the `DOOR_*` vars.

When the Worker already exists and was deployed from another checkout, the new
config must repeat its name, its three bindings and its migration tags exactly,
and list every var and binding the old config had. A deploy replaces vars and
bindings with what the config lists; secrets set with `wrangler secret put` stay.
Compare first, without deploying:

```sh
npx wrangler deploy --dry-run --config packages/relay-worker/wrangler.staging.toml
```

## Acceptance and operation

Verify health/discovery at your origin, approve a synthetic device, connect the
actual intended client and verify scope denial, revocation and isolation. See
[compatibility](compatibility.md). Continuous availability needs a persistent
compatible backend; this relay has no cloud library replica.

Restrict account access. Monitor latency, failures, pools, rate limits and storage.
Redact bodies, bearers and keys from logs. Establish deletion, restore and incident
procedures before paid hosting. No billing, SLA or deployed service is included.
