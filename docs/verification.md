# Initial extraction verification

Executed on 2026-10-16, macOS 27.0.1 arm64, Node 24.12.0 and npm 11.6.2.
The full candidate source was copied to a separate temporary directory; `npm ci`
installed the lockfile without using the private checkout.

- 18 Node client tests and 57 Worker regressions passed (75 total).
- Workers type generation and TypeScript build passed with Wrangler 4.151.0.
- Both npm archives passed exact file allowlists and packed-content checks.
- Both archives installed in a fresh consumer outside the source directory.
  That consumer installed its own public TypeScript/Node type dependencies.
- Client ESM and sealed-subpath imports, installed CLI help/version, strict NodeNext
  client declarations and strict Workers/Bundler declarations passed. No platform
  stub or disabled library checking was used for package declaration checks.
- Local Wrangler runtime demo passed configured-origin discovery, authenticated
  device connection, one-use pairing code, OAuth device approval/PKCE exchange,
  permitted sealed call, wrong-resource denial and device revocation.
- A publication-file text/path/credential-pattern/link audit passed. Focused source
  review checked OAuth audience/isolation, credential use, approval/code/refresh
  transactions, origin handling, bounded readers, retry/reconnect and package scope.
- `npm audit` reported zero known dependency advisories after development-tool
  updates. This is a registry snapshot, not an independent security certification.

Fixed during extraction: hardcoded relay origin, concurrent approval code issuance,
selector nonce ordering, unbounded tunnel body-read time, non-HTTP loopback client
URLs and inherited Apple identity/default configuration. The original private
checkout and its unrelated dirty work were left unchanged.

Artifacts (not committed): `artifacts/luff-llc-ligature-0.1.0-dev.0.tgz`,
`artifacts/marginalia-connect-0.4.0-dev.0.tgz`, JSON verification/audit reports,
and `artifacts/SHA256SUMS`. npm publication has not occurred. The existing npm
owner of `marginalia-connect` was verified as `mikelxc`; new versions still need
an explicit release decision.

Real ChatGPT/Claude/Grok installations, native device acceptance, hosted staging,
load, durable migration and restore tests remain outstanding. Device revocation
while offline and queued-write deduplication limits are documented in
[architecture](architecture.md). No provider enrollment, persistent credential,
production traffic, hosting deployment, billing or website change was performed.

## Read-later parity through a local Colophon Home

The opt-in Tawny journey checks the same member over the shared Colophon CLI
and over the Ligature MCP bridge. It creates a disposable Home, device, and
three members. The device publishes signed and encrypted synthetic articles,
one retained reader extraction, and a source-bound highlight with a personal
note. All servers listen on loopback.

The journey requires Bun, the Ligature dependencies (`npm ci`), the Colophon
checkout containing `rehearsal_owner seed-tawny`, its Home WASM module, and
the `colophon` and `rehearsal_owner` executables built with the
`colophon-cli/test-hooks` feature. Set the four paths to local artifacts, then
run this command from the Ligature checkout.

```sh
export COLOPHON_CHECKOUT=/path/to/colophon
export COLOPHON_BIN=/path/to/colophon-binary
export COLOPHON_REHEARSAL_OWNER=/path/to/rehearsal_owner
export COLOPHON_HOME_WASM=/path/to/colophon_home_wasm.wasm
LIGATURE_TAWNY_PARITY=1 node --test --test-name-pattern='Tawny read parity' \
  packages/ligature-device/test/relay.test.mjs
```

To check Concordance's form in the same session, set `CONCORDANCE_TAWNY_CHECK`
to the absolute path of its executable `tests/control_saved_home.py` and
`CONCORDANCE_BIN` to the matching Concordance executable. Run with the v1 MCP
Python SDK available on the host's `python3` path. The fixture invokes the form
check after enrollment and before the remote adapter opens the read-only member.
A nonzero exit fails the journey.

The reader follows every article page across Unread, Read, and Archive, reads the
selected extraction in chunks, and retrieves the highlight's exact quote and note.
The test compares its CLI and MCP results. It also checks that a member granted
only books cannot retrieve saved reading, a read-only member cannot change the
shelf, and a separate member granted `setState` can mark an item read. The
fixture device queries the updated shelf from Home. Each grant uses its own
adapter and member directory.

The relay uses Wrangler's local Workers runtime. Colophon's test-build transport
maps the signed fixture Home address to an ephemeral loopback port for this
process. The journey exercises the sealed bridge, Home synchronization and the
device-side projections used by Tawny. The existing OAuth relay journey and the
app's UI tests cover their respective interfaces separately.
