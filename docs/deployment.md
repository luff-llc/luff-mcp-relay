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
No Apple production identity is supplied. One relay can wake several apps: list
their bundle IDs in `APNS_TOPICS` (comma-separated; `APNS_TOPIC` is the default for
a device that names none). A device that names a topic listed in
`APNS_SCOPED_TOPICS` is woken only with that environment's own key pair
(`APNS_PRODUCTION_KEY_ID`/`_P8` or `APNS_SANDBOX_KEY_ID`/`_P8`).

### App gateways and Taupe Tunnel

Each LUFF app has its own OAuth gateway at `/<app>/mcp`: `taupe`, `sepia`, `tawny`,
`fawn` and `stockpea` (`APP_GATEWAYS` in the source). Each has its own metadata
(`/.well-known/oauth-protected-resource/<app>/mcp`), the app's name and its steps
for showing a pairing code on the sign-in pages, and the scopes a pairing asks for.
A library becomes an app's library once one of its devices names the app in
`ready` (the first app to do so keeps it), and then answers only on that app's
gateway; the root `/mcp` serves libraries that name no app. Taupe's gateway passes
only Taupe's read-only podcast tools. The others ask for `library.read` and
`library.propose` and pass the Colophon tools (`reading.books__setPlan`: dotted namespace, `__`, tool) the device lists,
which the device has already narrowed to what the pairing may use. Stockpea's tools have
plain names (`add_to_list`). Taupe's gateway
keeps its own Durable Object class (`TaupeGateway`); the others are named objects
(`app:<key>`) in `GATEWAY`, so adding one needs no migration.

Every hosted path is paid (December 2026: any access to hosted services needs paid access): chat
apps on every app's gateway and on the root `/mcp` (the `colophon` CLI), the sealed bridge and
the hosted agent. The relay charges unless it is set up for development with
`RELAY_FREE = "development"`, which serves every library free; there is no other way to turn
charging off. The relay asks LUFF's checker whether a library is covered for a kind of data: podcasts
(Taupe), books (Sepia), saved (Tawny), notes (Fawn), kitchen (Stockpea), or `*` for a rented home, which covers
every kind. One kind opens only its own tools, at a library's own address (`/t/<id>/mcp`) too; on an
app's gateway a section no purchase names counts as that app's. What goes through the sealed bridge is
closed to the relay, so there any one paid kind is enough. `RELAY_CHECK_URL` is the checker's `POST …/check` address and the secret
`RELAY_CHECK_TOKEN` its bearer. The relay verifies no purchase itself: it passes on the
proofs its device sent (`entitlement` frames) and keeps none.

The device names its library in the WebSocket header `X-Colophon-Library`. That is only the
device's claim, and a library ID isn't a secret, so the relay asks about a library only after
the checker accepted at least one of this tunnel's own proofs for it (`accepted` in the
answer; the checker matches a purchase's `appAccountToken`, the first 16 bytes of
SHA-256(`luff-library:` + library ID) as a UUID). A covered answer is kept until its end or
an hour, a refusal five minutes; an unreachable checker means not covered, and the device is
told so (`unchecked`). An app's gateway serves a library only while its own kind is covered (a
Taupe purchase alone does not open Sepia's gateway); the CLI's tunnel needs any kind. A path
lists and calls only tools whose namespace is a covered kind (`library__`
tools always; `library.purchases` tools never). A library with only a rented home proves its claim
with a member-signed Colophon call whose body names the library and the tunnel (`membership`); the
relay checks the names and the checker verifies the signature.

App Store Server Notifications (Version 2) that arrive at `/v1/appstore/notifications` go
on unchanged to `RELAY_NOTIFICATIONS_URL`. The `ENTITLEMENT_INDEX` binding and the empty
`EntitlementIndex` class stay so that migration `v4` holds. These need the `TAUPE_GATEWAY` and `ENTITLEMENT_INDEX`
bindings and migration `v4`. Without `RELAY_CHECK_URL` and `RELAY_CHECK_TOKEN` a charging relay
refuses every library (it can't check any). Optional Directory verification uses
the `OPENAI_APPS_CHALLENGE` secret; it is unrelated to OAuth.

To add an app, add its entry to `APP_GATEWAYS`; nothing else names it. Its `kind` must be known to
the checker before a charging relay runs with it, because every library is asked about every kind.
Until it is, the entry says `awaitsChecker: true`: a charging relay then answers 404 for that app and never
asks about its kind. Stockpea's entry says so, because the checker does not know `kitchen` yet. Remove the
line once it does.

`CHAT_START_APPS` (optional, off by default) names the app gateways a person can start from in a
chat, such as `tawny` or `stockpea`. The app's entry says what is shown (`start`); an app without one stays closed.
Without a bearer key such a gateway answers `initialize`, `tools/list` and, for Tawny, the
card resource and `links_to_save`; none of these reaches a device or stores anything. All other
calls get a 401. With a key, every library call still goes to the device, which decides.

`CHAT_ADD_PAGES` (optional, unset by default) names an app's own page that takes a list of links, such as
`tawny=https://tawny.example/add/`. While no library is connected, `links_to_save` then also offers that page with the
list in its address after the `#` (`#links=` and the percent-encoded addresses, one a line). The relay stores nothing,
and a browser does not send that part to the page's server. The person saves in the app, so this needs no hosted service.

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
