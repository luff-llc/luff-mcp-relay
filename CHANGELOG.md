# Changelog

## Unreleased developer preview

- A chat app only suggests, and the person accepts each change in their app. An approval that lets a chat app change the library
  directly (`library.save` and the like, or sections in `save`) connects nothing, and the token response no longer carries
  `save`. The tools of an earlier library app that change the library at once (`add_note`, `add_insight` and seven more) pass for
  a signed-in chat app at no address, and a sign-in no longer asks for `library.add` or `insights.write`. The instructions, tool titles and Tawny's
  card say that nothing changes until the person accepts; the card has no "Saved" any more. In `marginalia-connect`, `mcp` leaves those
  tools out and takes one message at a time, and a new key doesn't ask for leave to add things unless `--scopes` names it.
- Connections made before approvals were checked are forgotten at their next use, so **every chat app has to be connected once
  more after this update**. An older relay didn't keep what the device had allowed.
- The device gets a chat app's message as the relay read it, so a name given twice in it can't mean two things.
- Tawny's tools before sign-in have names every chat app takes (`reading_saved__items`): Claude refuses a whole connector
  for one name with a dot. The card asks for the device's tools under the same names, so it needs a device that offers them.
- When Tawny's card can't open an article, it still offers the original page and the way back to the list.
- Tawny's card follows Colophon's standard for cards (`docs/agent-access.md` 5.2 there). Only `links_to_save` names the
  card, because a chat app opens a new one at every call of a tool that does. A person can add a link, untick and Send. Send
  leaves suggestions (`send_links`, which replaces `save_links`), the person saves them in Tawny, and the answer always says
  `by: "agent"`. The list is only on the card, so the card tells the chat app what is ticked (`ui/update-model-context`).
- An app's own tool is charged by the library section it names in the device's tool list (`_meta["colophon/section"]`), and a
  page by the tools that name it, all of them. So a purchase for saved links opens `links__send` when it says `reading.saved`.
  It counts only for a tool whose name has no price of its own, and only for a section that has one; `library`, which every
  purchase opens, can't be named. It counts only while Colophon vouches for it, with
  `capabilities.experimental["colophon/section"]` in its own `initialize` answer; without that mark the name decides. Each chat
  app's own last tool list counts, as in Colophon: its next page adds to it, any other list replaces it. When the device
  connects again the mark and the lists are forgotten, and the relay lists the tools for a chat app before the first page or
  tool that may be a program's. A tool or page that the last list doesn't have isn't passed on: the chat app is told to list
  again. Nor is anything passed on while a list is unanswered, or when the relay's own list fails. The relay stores none of this.
- "Connect instead" on the card sends its message in the form MCP Apps asks for; before, a chat app could refuse it.
- A device's own pages (MCP Apps) pass through: `resources/list`, `resources/templates/list` and `resources/read` with their
  errors, `_meta.ui` in `tools/list`, and `resources` and the `io.modelcontextprotocol/ui` extension in the `initialize`
  answer. A page `ui://<section>/<name>` is charged like that section's tools, and a list leaves out the others. Taupe's
  fixed tool list has no pages. The door still takes its five methods. `npm run demo` sends the longest page Colophon
  passes, 14.2 MiB sealed, through the local Workers runtime.
- A code entered at the wrong address is answered with the address its library uses. When a device answers a sign-in with
  400, the page says the device and the relay are on different versions. The `entitlement` frame carries `signIn: 1`, the
  version of the sign-in details, so a device can tell an older relay, which sends none. Stockpea's pages name where
  Stockpea keeps its chat apps (Household).
- A library's own address (`/t/<id>/mcp`) follows the same paid rule as `/mcp`: an app's purchase opens the tools for its
  kind of data, and everything else needs a rented home. Before, any one paid kind opened every tool there. It takes one
  JSON-RPC message at a time and the methods the other addresses take, and never passes a tool for the library's receipts.
- The code a person compares while a chat app signs in is made from the sign-in itself: its name, client ID, return
  address, PKCE challenge and scopes, with a nonce from the device. `POST /api/v1/pairings` now carries those details, with
  the client ID in `clientId`; `client` is still the sentence that says the relay can read the traffic. An approval for another sign-in is refused. A device that sends no
  `nonce` still has its own code shown. The page names the address it returns to, and a return address that URL parsers
  read differently, or with a fragment, can't be registered. Names lose characters that show nothing.
  Both sides are held to the cases in `conformance/chat-sign-in.json`, Colophon's own file. See [the device contract](docs/device-contract.md).
- `CHAT_ADD_PAGES` (optional): without a connected library, Tawny's card and `links_to_save` offer the app's own page
  with the chosen links in its address, so a person can save them on their own device. The relay stores nothing.
- The token response repeats the scopes the device named after `library`, including ones the relay doesn't know,
  and a chat app may ask for them again. It offers no tool and allows no call because of a scope, and the device still
  checks every request.
- The relay starts again: it no longer exports a plain number, which the Workers runtime refuses.
- Starting from a chat (`CHAT_START_APPS="tawny"`, off by default): Tawny's gateway answers the
  handshake, its tool list, its card and `links_to_save` before anyone signs in, and every library
  call with a 401 that names the scope, so a chat app can offer to connect. The card (MCP Apps)
  shows links to save, saved articles and the reader. `send_links` runs the device's own search
  and capture for each link and reports each outcome. On this gateway an offline device or missing
  paid access is told as a tool result instead of an HTTP error.
- An app is one entry in `APP_GATEWAYS`: its wording, its kind of data and namespaces, and whether
  its device's tools have plain names (`plainTools`), which then count as that kind. `APP_KINDS`
  is gone. The device's tool hints pass through unchanged where the relay has no list of its own.
- Stockpea joins with its entry (`/stockpea/mcp`, kind `kitchen`, plain tool names). The paid-access checker
  does not know `kitchen` yet, so its entry has `awaitsChecker`: a charging relay has no gateway for it and never asks
  about its kind. Only a relay with `RELAY_FREE = "development"` serves it.
- What a chat sees before sign-in is part of an app's entry (`start`): instructions, the device tools to list, and
  optionally a card and tools of the relay's own. Tawny and Stockpea have a start; Stockpea's shows five of its
  device's tools and answers none of them. `CHAT_START_APPS` still turns each on.
- The sign-in page names the host it returns to; a loopback redirect matches on any port.
- A library covered only by a rented home can prove itself to the relay with a member-signed
  Colophon call (`membership: {headers, body}` in the `entitlement` frame, body `{library, tunnel}`).
  The relay checks the body names this tunnel and library and passes `{tunnel, headers, body}` to
  the checker, which verifies the signature.
- The paywall asks LUFF's checker (`RELAY_CHECK_URL`, `RELAY_CHECK_TOKEN`) by library and kind,
  passing on the device's proofs; the relay's own App Store verifier, its notification
  handling and the entitlement index are gone (notifications are forwarded to
  `RELAY_NOTIFICATIONS_URL`). A library claim counts only after the checker accepted one of
  that tunnel's own proofs for it.
- Every app gateway is paid: with the paywall on, Sepia, Tawny and Fawn libraries need coverage too.
- Coverage by library and kind: a path serves only tools of kinds the library is covered for.
- One gateway per app at `/<app>/mcp` for Taupe, Sepia, Tawny and Fawn, from one table: each
  app's name, code steps, scopes and metadata. Only Taupe is paid and only Taupe's tools are
  narrowed by the relay; the other apps' gateways (and the root) pass Colophon's
  `namespace__tool` tools, which the device narrows per pairing. The app on a forwarded request
  comes from the path only.
- One relay: merged the work Marginalia's copy gained after the extraction (Oct 25 to 26,
  through Marginalia `213a87fb`): Taupe's gateway at `/taupe`, Taupe Tunnel's App Store
  entitlement check with App Store Server Notifications, wake-ups under each app's own
  topic with scoped key pairs, and a hosted agent that stays quiet without an AI binding.
  APNs topics are operator settings (`APNS_TOPICS`, `APNS_SCOPED_TOPICS`), not built in.
  Pages for libraries other than Taupe's keep the neutral wording.
- Named the project Ligature; the Worker package is `@luff-llc/ligature` (unpublished). Wire and cryptographic identifiers are unchanged.
- Added the door, an off-by-default pass-through MCP address at `/door/mcp` for staging.
- Extracted the existing relay and Node bridge into a clean standalone history.
- Added configurable origin, sample-only deployment, package exports/types and
  external tarball checks.
- Fixed concurrent approval/selector handling and slow forwarded-body deadlines.
- Documented trust, device availability, policy boundaries and acceptance gaps.
- MIT approved by owner. No npm release or hosted deployment performed.
