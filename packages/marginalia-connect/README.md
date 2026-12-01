# marginalia-connect

`marginalia-connect` connects an agent to one Marginalia library through a Marginalia Relay. The CLI can pair an agent, serve Marginalia's tools over stdio MCP, run a local HTTP proxy, answer reading requests with a chosen command, and import reading history. Requests and replies are encrypted for the library device; the relay forwards sealed bytes.

Requires Node.js **22.13 or newer**. This package is a Marginalia-specific adapter. It understands Marginalia's pairing, tool names, history format, and offline-write behavior; it is not a generic MCP relay client. The device must be online for reads and pairing approval. Supported writes can be held, still encrypted, until the device reconnects. A queued receipt means the write has **not yet been applied**.

## Run the CLI

For a development checkout, run `node bin/marginalia-connect.mjs --help` from this directory. To test the exact package artifact before publishing:

```sh
npm pack
npm exec --yes --package ./marginalia-connect-0.4.0-dev.0.tgz -- marginalia-connect --help
```

`npx marginalia-connect` without a local install resolves a version from the npm registry. It will not run this checkout or its newly built tarball unless that version has actually been published. This extraction is MIT licensed; no new npm release has been published.

## Pair with a local relay

Start a self-hosted relay and attach a compatible device implementing [the device contract](https://github.com/luff-llc/luff-mcp-relay/blob/main/docs/device-contract.md). This repository does not include a native app or a UI setting that retargets an installed Marginalia app; that integration is separate. With a compatible device showing its six-character pairing code, run:

```sh
node bin/marginalia-connect.mjs pair K7Q-2MF \
  --relay http://localhost:8787 \
  --name "Local agent" \
  --config ./local-agent.json
```

The code is illustrative. The CLI prints a request code and a safety code. Compare both with Marginalia before approving on the device. It saves the granted agent key in the config file with mode `0600`; keep that file private. A full library address ending in `#k=…` can be used in place of a pairing code. In that case, its embedded relay origin is used and `--relay` has no effect. Relay addresses require HTTPS, except HTTP on loopback for local development.

After pairing, expose the library's tools to an MCP host:

```sh
node bin/marginalia-connect.mjs mcp --config ./local-agent.json
```

For a local HTTP caller, use `proxy --config ./local-agent.json --port 18900`. The proxy listens on `127.0.0.1` and forwards each call through the sealed channel. `call --config ./local-agent.json GET /api/v1/items` makes a direct gateway call. `respond --config ./local-agent.json --run "claude -p" --once` answers currently pending text requests with the named local command; the command must already be installed and suitable for your data. See `--help` for every command and option.

A device run by [`ligature-device`](https://github.com/luff-llc/luff-mcp-relay/tree/main/packages/ligature-device) serves some other MCP server's tools. Pairing with it saves `"passthrough": true` in the config file (or pass `mcp --passthrough`): messages then go through as they are, without Marginalia's command ids or offline queueing for writes.

## Import reading history

`import-books` accepts a JSON file shaped for Marginalia's `import_book_history` tool. Each source record needs a stable key so rerunning a page does not duplicate it:

```json
{
  "source": "My reading list",
  "books": [
    {
      "key": "book-1",
      "title": "Example book",
      "readings": [{ "key": "read-1", "finished": "2025-01-01" }],
      "highlights": [{ "key": "quote-1", "quote": "Example passage" }]
    }
  ]
}
```

```sh
node bin/marginalia-connect.mjs import-books ./history.json \
  --config ./local-agent.json --report ./import-report.json
# After reviewing the dry-run totals and problems:
node bin/marginalia-connect.mjs import-books ./history.json \
  --config ./local-agent.json --apply --report ./applied-report.json
```

Import defaults to a dry run and sends pages directly, one receipt at a time. Source systems need their own mapping into this format; the package does not read a Notion, Kindle, or other service export automatically. Ambiguous matches and rejected records appear in the report.

## Node API

The package exports `SealedClient`, `pair`, `resolvePairingCode`, `loadConfig`, `pages`, `importHistory`, and responder helpers as ESM with TypeScript declarations. Cryptographic protocol helpers are available separately from `marginalia-connect/sealed` for integrations and testing. Preserve the sealed-channel framing and domain separators when implementing another client; the [protocol documentation](https://github.com/luff-llc/luff-mcp-relay/blob/main/docs/device-contract.md) describes the wire format.

```js
import { SealedClient, loadConfig } from 'marginalia-connect';

const client = new SealedClient(loadConfig('./local-agent.json'));
const result = await client.tool('get_item', { id: 'example-item' });
console.log(result);
```

## A shared reading shelf on the Mac mini

Use the Ligature Home participant branch based on Ligature #5. The Mac mini runs
`ligature-device run-home` with one admitted Colophon member per participant.
Build its Colophon CLI from `books-holding` (#147, `53bb25cd`), stacked on the
MCP surface in #145 (`agent-access-mcp`) and the member dispatcher in #134
(`agent-access-design`). The bounded compact shelf and ownership filter here
use #147. The participant needs only this client, its own paired config and
network access to the relay. Home setup and explicit participant approval are
in the [device guide](../ligature-device/README.md).

Give the reader `reading.books:read`. An editor may request `reading.books:write`
narrowed to `addBook`, `editBook` and `setPlan`, or `propose` for changes that
need human review. Each participant uses their own config. On the editor's
machine, these commands prepare a book entry locally, then submit it:

```sh
marginalia-connect reading status --config ./editor.json
marginalia-connect reading stage-add add-book.json --config ./editor.json \
  --id "$BOOK_ID" --title "$TITLE" --creator "$CREATOR"
marginalia-connect reading apply add-book.json --config ./editor.json
```

Choose a stable book ID when adding the entry. Staging creates a private file
with the inputs, member identity, offered effect and a fresh Colophon request
ID. Applying uses that exact intent. The server consults the member grant again.
A `written` receipt means the signed operation was published. A `proposed`
receipt awaits an authorized decision. A `stored-locally` receipt means the
Colophon member signed the operation or proposal but could not publish it.

On another participant's machine, use its reader profile to view the shelf and
the entry. A list returns `result.value.rows` and `result.value.next`; pass
that cursor with the same filters for another page. A changed shelf may return
`staleCursor`, which calls for a fresh first page.

```sh
marginalia-connect reading list --config ./reader.json --limit 20
marginalia-connect reading read --config ./reader.json --id "$BOOK_ID"
```

For an edit, read the book as the editor and take its `result.value.heads.metadata`.
For a change of reading status use `result.value.heads.plan`. Each update stages
the observed head as Colophon's `expect` so concurrent changes keep their
domain conflict semantics.

```sh
marginalia-connect reading read --config ./editor.json --id "$BOOK_ID"
marginalia-connect reading stage-plan start-reading.json --config ./editor.json \
  --id "$BOOK_ID" --expect "$PLAN_HEAD" --status reading
marginalia-connect reading apply start-reading.json --config ./editor.json
marginalia-connect reading stage-edit rename-book.json --config ./editor.json \
  --id "$BOOK_ID" --expect "$METADATA_HEAD" --title "$CORRECTED_TITLE"
marginalia-connect reading apply rename-book.json --config ./editor.json
```

A refusal includes the reason returned by the member or gateway. If the Mac
mini is offline or a reply is lost, the client reports that state and leaves
the intent with the editor. An uncertain outcome can be retried on the same
member using the original file and request ID while its Colophon receipt is
retained. After the receipt retention window, inspect the book before deciding
whether to make a new change. Reads from the other member show what has reached
its replica, including whether a proposed change has become visible.

### Record what another member can see

The writer can save the actual Home acknowledgment while applying the staged intent. Share the stage and its receipt through the participants' private channel. The stage contains reading data. A reader from the same account uses their own paired key to inspect the entry and export a portable project record.

```sh
marginalia-connect reading apply add-book.json --config ./editor.json --receipt-out writer-receipt.json
marginalia-connect reading observe add-book.json --receipt writer-receipt.json \
  --config ./reader.json --repository "$PROJECT_REPOSITORY_URL" --revision "$PROJECT_COMMIT" \
  --out-dir ./reading-observation
```

The observation compares the fields actually staged and the corresponding metadata or plan head against the writer's operation. A head that has since changed fails this current-state check even when the original write was visible earlier. An unpublished write, pending proposal, unavailable Home or missing reader grant yields a check that did not run. The reader does not retry or accept a proposal. If writing the receipt file fails after submission, the response preserves the Home's write outcome along with the local file error.

`project.json` opens in the Typeset desk. Concordance can import the `claims/` and `checks/` files. `observation.json` preserves field match results, digests of the source receipts and the read revision. The portable records omit book IDs, titles, creator names and pairing secrets. They identify the supplied project commit as context. This client authors both records and records the distinct member credential used for the read. An independently authored review and a Galley acceptance remain separate acts.

The motivating conversation was [Devin Demo Strategy](https://chatgpt.com/c/6b0e3d03-b8f8-83e9-99c0-fc1edc920e6e). Its phone-to-Mac-mini example included seeing the change in the library. This observation reads through the member API. A claim about a particular app screen would need an observation from that app.
