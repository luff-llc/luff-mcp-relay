/// Tawny's card inside a chat app: one self-contained page (MCP Apps, `ui://`), with no library
/// and no network of its own. It shows a tool's result and asks the chat app to call tools; every
/// title and passage is set as text, because pages write them.
///
/// Inline it stays a card: at most five rows and two buttons. The whole list and the reader open in
/// the chat app's full view.
const STYLE = String.raw`
:root{color-scheme:light dark;--paper:#F8F4EC;--surface:#FFFDF8;--ink:#2B241C;--muted:#6A6155;--accent:#8E5A2B;--on-accent:#FFF8EE;--rule:rgba(43,36,28,.14);--hover:rgba(43,36,28,.06);--good:#3F6B3A;--serif:ui-serif,"New York",Georgia,serif;--sans:var(--font-sans,ui-sans-serif,-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif)}
:root[data-theme=dark]{color-scheme:dark;--paper:#1D1A17;--surface:#27231F;--ink:#EEE6DA;--muted:#B3A999;--accent:#E0B07A;--on-accent:#241A10;--rule:rgba(238,230,218,.16);--hover:rgba(238,230,218,.07);--good:#A3C79B}
:root[data-theme=light]{color-scheme:light}
*{box-sizing:border-box}
html,body{margin:0;background:transparent}
body{color:var(--ink);font:15px/1.45 var(--sans);-webkit-font-smoothing:antialiased}
#card{background:var(--paper);padding:16px;min-width:0}
[data-mode=fullscreen] #card{min-height:100vh;padding:20px max(20px,calc((100vw - 42rem)/2)) 96px}
header{display:flex;align-items:baseline;gap:8px;margin:0 0 4px}
h1{font:600 18px/1.3 var(--serif);margin:0;flex:1;min-width:0}
.from{color:var(--muted);font-size:13px;white-space:nowrap}
.say{color:var(--muted);margin:0 0 8px;font-size:14px}
ul{list-style:none;margin:0;padding:0}
li{border-top:1px solid var(--rule)}
li:first-child{border-top:0}
.row{display:flex;align-items:center;gap:12px;width:100%;min-height:52px;padding:8px 0;text-align:start;background:none;border:0;color:inherit;font:inherit}
button.row,label.row{cursor:pointer}
button.row:hover{background:var(--hover)}
.what{flex:1;min-width:0;display:block}
.title{display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;overflow-wrap:anywhere;font-weight:500}
.site{display:block;color:var(--muted);font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.state{color:var(--muted);font-size:13px;text-align:end;max-width:45%}
.state.saved{color:var(--good)}
input[type=checkbox]{width:20px;height:20px;margin:0;accent-color:var(--accent);flex:none}
.actions{display:flex;flex-wrap:wrap;gap:8px;margin-top:12px}
.actions button{min-height:44px;padding:0 18px;border-radius:999px;font:600 15px var(--sans);cursor:pointer;border:1px solid var(--rule);background:transparent;color:var(--ink)}
.actions .main{background:var(--accent);border-color:var(--accent);color:var(--on-accent)}
.add{display:flex;gap:8px;margin-top:8px}
.add input{flex:1;min-width:0;min-height:44px;padding:0 12px;border:1px solid var(--rule);border-radius:10px;background:var(--surface);color:var(--ink);font:16px var(--sans)}
.add button{min-height:44px;padding:0 16px;border:1px solid var(--rule);border-radius:999px;background:transparent;color:var(--ink);font:600 15px var(--sans);cursor:pointer}
button:disabled{opacity:.55;cursor:default}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px;border-radius:8px}
.note{color:var(--muted);font-size:13px;margin:12px 0 0}
.wait{height:14px;border-radius:7px;background:var(--hover);margin:14px 0}
.wait:nth-child(2n){width:62%}
article{font:18px/1.65 var(--serif)}
article h1{font-size:28px;line-height:1.2;margin:8px 0}
article h2{font-size:21px;line-height:1.3;margin:28px 0 8px}
article p{margin:0 0 18px;overflow-wrap:anywhere;white-space:pre-wrap}
.back{min-height:44px;padding:0;border:0;background:none;color:var(--accent);font:600 15px var(--sans);cursor:pointer}
@media(prefers-reduced-motion:no-preference){.wait{animation:breathe 1.6s ease-in-out infinite alternate}@keyframes breathe{to{opacity:.45}}}
`;

const SCRIPT = String.raw`
'use strict';
const card = document.getElementById('card');
const INLINE_ROWS = 5, MAX_LINKS = 20;
let host = {}, mode = 'inline', shelf = null, asked = {};

// The chat app, over postMessage (JSON-RPC, MCP Apps 2026-01-26).
let last = 0; const waiting = new Map();
const post = message => parent.postMessage(Object.assign({ jsonrpc: '2.0' }, message), '*');
const notify = (method, params) => post({ method, params: params || {} });
const request = (method, params) => new Promise((resolve, reject) => {
  const id = ++last; waiting.set(id, { resolve, reject }); post({ id, method, params });
});
addEventListener('message', event => {
  const message = event.data;
  if (event.source !== parent || !message || message.jsonrpc !== '2.0') return;
  if (message.method === undefined) {
    const call = waiting.get(message.id); if (!call) return;
    waiting.delete(message.id);
    if (message.error) call.reject(new Error(message.error.message || 'refused')); else call.resolve(message.result || {});
    return;
  }
  const params = message.params || {};
  if (message.method === 'ui/notifications/tool-input') asked = params.arguments || {};
  else if (message.method === 'ui/notifications/tool-result') show(valueOf(params));
  else if (message.method === 'ui/notifications/tool-cancelled') trouble('This was stopped before it finished.');
  else if (message.method === 'ui/notifications/host-context-changed') setHost(params);
  else if (message.id !== undefined) post(message.method === 'ping' || message.method === 'ui/resource-teardown'
    ? { id: message.id, result: {} } : { id: message.id, error: { code: -32601, message: 'Not supported' } });
});
function setHost(context) {
  host = Object.assign({}, host, context);
  const root = document.documentElement, dark = matchMedia('(prefers-color-scheme: dark)').matches;
  root.dataset.theme = host.theme === 'dark' || (!host.theme && dark) ? 'dark' : 'light';
  const fonts = host.styles && host.styles.variables;
  if (fonts && fonts['--font-sans']) root.style.setProperty('--font-sans', fonts['--font-sans']);
  const inset = host.safeAreaInsets;
  document.body.style.padding = inset ? [inset.top, inset.right, inset.bottom, inset.left].map(n => (Number(n) || 0) + 'px').join(' ') : '';
  const next = host.displayMode === 'fullscreen' ? 'fullscreen' : 'inline';
  const changed = next !== mode; mode = next; root.dataset.mode = mode;
  // Closing the full view goes back to the card it was opened from.
  if (changed && shelf) drawShelf();
}
const canExpand = () => (host.availableDisplayModes || []).includes('fullscreen');
async function expand() {
  if (mode === 'fullscreen' || !canExpand()) return;
  try { const got = await request('ui/request-display-mode', { mode: 'fullscreen' }); if (got.mode) setHost({ displayMode: got.mode }); } catch (e) { /* It stays a card. */ }
}
const callTool = async (name, args) => valueOf(await request('tools/call', { name, arguments: args }));
const say = text => request('ui/message', { role: 'user', content: [{ type: 'text', text }] }).catch(() => ({ isError: true }));

// What a tool answered: its structured value, or the same value from its text.
function valueOf(result) {
  let value = result && result.structuredContent;
  const text = ((result && result.content) || []).filter(part => part.type === 'text').map(part => part.text).join('\n');
  if (!value) { try { value = JSON.parse(text); } catch (e) { value = null; } }
  if (!value || typeof value !== 'object') value = { ok: false, detail: text };
  if (result && result.isError) value.ok = false;
  return value;
}

function el(tag, attributes, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes || {})) {
    if (name.startsWith('on')) node.addEventListener(name.slice(2), value);
    else if (value === true) node.setAttribute(name, ''); else if (value !== false && value != null) node.setAttribute(name, value);
  }
  node.append(...children.filter(child => child != null));
  return node;
}
const draw = (...nodes) => { card.replaceChildren(...nodes.filter(Boolean)); card.setAttribute('aria-busy', 'false'); };
const head = (title, from) => el('header', {}, el('h1', {}, title), from ? el('span', { class: 'from' }, from) : null);
const button = (label, act, main) => el('button', { type: 'button', class: main ? 'main' : '', onclick: act }, label);
const actions = (...buttons) => el('div', { class: 'actions' }, ...buttons.filter(Boolean));
const links = n => n === 1 ? '1 link' : n + ' links';
const siteOf = url => { try { return new URL(url).hostname.replace(/^www\./, ''); } catch (e) { return ''; } };
const openLink = url => request('ui/open-link', { url }).catch(() => {});
// The app's page with these links in its address, after the '#': the browser sends that part to nobody.
const addressWith = (page, picked) => page + '#links=' + encodeURIComponent(picked.map(link => link.url).join('\n'));
const busy = title => { draw(head(title, 'Tawny'), el('div', { class: 'wait' }), el('div', { class: 'wait' }), el('div', { class: 'wait' })); card.setAttribute('aria-busy', 'true'); };

function trouble(detail, again, row) {
  const original = row && /^https?:/.test(row.url) ? button('Open the original', () => openLink(row.url)) : null;
  draw(row && backToShelf(), head('Tawny can’t show this'), el('p', { class: 'say', role: 'status' }, detail || 'No answer came back from your library.'),
    again ? actions(button('Try again', again, true), original) : null);
}
const backToShelf = () => shelf ? el('button', { type: 'button', class: 'back', onclick: drawShelf }, '‹ Your saved articles') : null;

function show(value) {
  if (!value.ok) return trouble(value.detail || value.message);
  if (value.tool === 'links_to_save') return drawLinks(value);
  if (value.tool === 'send_links') return drawSent(value);
  const read = value.result && value.result.value && value.result.value.value, tool = String(value.tool).replaceAll('.', '_');
  if (tool === 'reading_saved__items' && read) {
    shelf = { rows: read.rows || [], next: read.next, total: read.total, query: asked.query };
    return drawShelf();
  }
  if (tool === 'reading_saved__text' && read) return drawArticle(read, asked.item);
  trouble('This card doesn’t know how to show that answer.');
}

// Links from the conversation, before anything is saved. The list is only on this card: the relay keeps none, so the chat
// is told what it holds (ui/update-model-context) and shows a changed list by opening a new card with the whole of it.
function drawLinks(value) {
  const list = value.links.slice(), chosen = new Set(list);
  // Without a connected library the list goes to Tawny on the person's own device. Either way they save it there.
  const opens = !value.connected && value.addPage;
  const main = button('', opens ? open : send, true);
  const connect = opens ? button('Connect instead', send) : null;
  const note = el('p', { class: 'note', role: 'status' }, value.connected
    ? 'Sending leaves these links as suggestions. You save them in Tawny.'
    : opens ? 'Tawny opens with this list, and you save it there, on your own device. We don’t keep the list.'
    : 'Sending asks you to connect a library first, and shows what this chat will be able to see.');
  const title = head('', 'Tawny'), rows = el('ul', {});
  const pickedLinks = () => list.filter(link => chosen.has(link)).map(link => ({ url: link.url, title: link.title }));
  const label = () => {
    title.firstChild.textContent = list.length === 1 ? 'Send this link to Tawny?' : 'Send these ' + links(list.length) + ' to Tawny?';
    main.textContent = 'Send' + (chosen.size !== list.length ? ' ' + chosen.size : chosen.size === 1 ? '' : ' all ' + chosen.size) + ' to Tawny';
    main.disabled = !chosen.size; if (connect) connect.disabled = !chosen.size;
  };
  const changed = () => {
    label();
    request('ui/update-model-context', { content: [{ type: 'text', text: 'Tawny’s card now has these links ticked. Nothing is sent or saved yet.\n'
      + pickedLinks().map(link => link.title + ' ' + link.url).join('\n') }] }).catch(() => {});
  };
  const row = link => {
    const box = el('input', { type: 'checkbox', onchange: () => { box.checked ? chosen.add(link) : chosen.delete(link); changed(); } });
    box.checked = true;
    rows.append(el('li', {}, el('label', { class: 'row' }, box, what(link.title, link.site))));
  };
  list.forEach(row);

  // Not a form: a chat app's frame may not allow one to be sent.
  const address = el('input', { type: 'text', inputmode: 'url', autocapitalize: 'off', autocomplete: 'off', onkeydown: event => { if (event.key === 'Enter') add(); }, 'aria-label': 'Web address', placeholder: 'Add a link', maxlength: 8192 });
  const adds = el('div', { class: 'add' }, address, button('Add', () => add()));
  function add() {
    const typed = address.value.trim();
    if (!typed) return;
    let url; try { url = new URL(/^[a-z][a-z0-9+.-]*:/i.test(typed) ? typed : 'https://' + typed); } catch (e) { url = null; }
    if (!url || !/^https?:$/.test(url.protocol) || url.username || url.password || !url.hostname.includes('.')) { note.textContent = 'That isn’t a web address.'; return; }
    if (list.some(link => link.url === url.href)) { note.textContent = 'That link is already on the list.'; return; }
    if (list.length >= MAX_LINKS) { note.textContent = 'This list takes ' + MAX_LINKS + ' links. Send these first.'; return; }
    const site = siteOf(url.href), link = { url: url.href, title: site + (url.pathname === '/' ? '' : url.pathname), site };
    list.push(link); chosen.add(link); row(link); address.value = '';
    note.textContent = 'Added. This chat can see the links you add.'; changed();
  }

  const lock = on => { card.querySelectorAll('input,button').forEach(part => { part.disabled = on; }); };
  // Whether they were saved is only known in Tawny, so the card never says they were.
  async function open() {
    try {
      const opened = await request('ui/open-link', { url: addressWith(value.addPage, pickedLinks()) });
      if (opened.isError) throw new Error();
      note.textContent = 'Finish in the page that opened. If none did, press Send again.';
    } catch (e) { note.textContent = 'This chat app didn’t open the page. Ask in the chat for the address that opens this list in Tawny.'; }
  }
  async function send() {
    const picked = pickedLinks();
    lock(true); const pressed = opens ? connect : main; pressed.textContent = 'Sending…';
    try {
      // Only the chat app can start a sign-in, and it does so for a call made in the conversation.
      if (!value.connected) {
        const asked = await say('Send ' + (picked.length === list.length ? 'these' : 'only these') + ' links to Tawny:\n' + picked.map(link => link.title + ' ' + link.url).join('\n'));
        if (asked.isError) throw new Error('This chat app didn’t pass that on. Ask in the chat to send these links to Tawny.');
        pressed.textContent = 'Asked in the chat';
        note.textContent = 'Continue in the conversation: connect Tawny there, and the links are sent right after.';
        return;
      }
      const sent = await callTool('send_links', { links: picked }).catch(() => ({ ok: false }));
      if (!sent.ok) throw new Error(sent.detail || '');
      drawSent(sent);
    } catch (error) {
      lock(false); label(); if (connect) connect.textContent = 'Connect instead';
      note.textContent = error.message || 'No answer came back. Look in Tawny before you send again.';
    }
  }
  label();
  draw(title, el('p', { class: 'say' }, 'Nothing is saved yet.' + (value.left ? ' ' + value.left + ' more didn’t fit in this list.' : '')),
    rows, adds, actions(main, connect), note);
}
const what = (title, site) => el('span', { class: 'what' }, el('span', { class: 'title', dir: 'auto' }, title || site || 'Untitled'), site ? el('span', { class: 'site' }, site) : null);

// What the library did with each link. A sent list is closed: a new one is a new card.
const STATES = { saved: 'Saved', already: 'Already in Tawny', waiting: 'Suggested', notAllowed: 'Not allowed yet', failed: 'Not sent', uncertain: 'No answer' };
function drawSent(value) {
  const has = state => value.links.filter(link => link.state === state).length;
  const saved = has('saved'), wait = has('waiting'), already = has('already'), rest = value.links.length - saved - wait - already;
  const title = rest === value.links.length ? 'Nothing was sent' : wait ? (wait === 1 ? '1 link waits in Tawny' : wait + ' links wait in Tawny') : saved ? 'Saved ' + links(saved) : 'Already in Tawny';
  const next = wait ? 'Not saved yet. To save ' + (wait === 1 ? 'it' : 'them') + ', open Tawny and accept ' + (wait === 1 ? 'it' : 'them') + ' in Settings › Library › Access.'
    : has('notAllowed') ? 'This chat can read your library but not suggest changes. Allow suggestions in Tawny: Settings › Library › Access.'
    : has('uncertain') ? 'Look in Tawny before you send the ones with no answer again.'
    : has('failed') ? 'Nothing was changed for the links that weren’t sent.' : 'They are in Unread on every device that has your library.';
  draw(head(title, 'Tawny'), el('p', { class: 'say', role: 'status' }, next),
    el('ul', {}, ...value.links.map(link => el('li', {}, el('div', { class: 'row' }, what(link.title, link.site),
      el('span', { class: 'state ' + link.state }, STATES[link.state] || link.state))))),
    actions(button('Show my list', openShelf)));
}

async function openShelf() {
  busy('Opening your list');
  try {
    const args = { limit: 20, query: { shelf: 'unread' } };
    const value = await callTool('reading_saved__items', args);
    asked = args; show(value);
  } catch (e) { trouble('No answer came back from your library.', openShelf); }
}
function drawShelf() {
  const full = mode === 'fullscreen';
  const shown = full ? shelf.rows : shelf.rows.slice(0, INLINE_ROWS);
  const search = shelf.query && shelf.query.search;
  if (!shelf.rows.length) return draw(head(search ? 'Nothing found' : 'Nothing here yet', 'Tawny'),
    el('p', { class: 'say' }, search ? 'No saved article matches “' + search + '”.' : 'Links you save show up here and in Tawny.'));
  const more = full ? shelf.next && button('Show more', moreRows) : shelf.rows.length > shown.length || shelf.next ? canExpand() && button('Open full list', expand, true) : null;
  draw(head(search ? 'Saved articles for “' + search + '”' : 'Your saved articles', 'Tawny'),
    el('p', { class: 'say' }, shown.length < shelf.total ? shown.length + ' of ' + shelf.total : String(shelf.total) + (shelf.total === 1 ? ' article' : ' articles')),
    el('ul', {}, ...shown.map(row => el('li', {}, el('button', { type: 'button', class: 'row', onclick: () => openArticle(row) },
      what(row.title, [row.creator, siteOf(row.url)].filter(Boolean).join(' · ')),
      el('span', { class: 'state' }, row.consumption === 'completed' ? 'Read' : row.consumption === 'inProgress' ? 'Reading' : row.sourceStatus === 'retained' ? '' : 'Link only'))))),
    more ? actions(more) : null);
}
async function moreRows(event) {
  event.target.disabled = true;
  try {
    const value = await callTool('reading_saved__items', Object.assign({ limit: 20, cursor: shelf.next }, shelf.query ? { query: shelf.query } : {}));
    if (!value.ok) throw new Error();
    const page = value.result.value.value;
    shelf.rows = shelf.rows.concat(page.rows); shelf.next = page.next; drawShelf();
  } catch (e) { event.target.disabled = false; event.target.textContent = 'Try again'; }
}

async function openArticle(row) {
  const from = shelf; busy(row.title || 'Opening');
  shelf = null; await expand(); shelf = from;
  try {
    const value = await callTool('reading_saved__text', { item: row.id, limit: 60 });
    if (!value.ok) return trouble(value.detail, () => openArticle(row), row);
    drawArticle(value.result.value.value, row.id, row);
  } catch (e) { trouble('No answer came back from your library.', () => openArticle(row), row); }
}
function drawArticle(article, item, row) {
  const back = backToShelf();
  const address = article.address || (row && row.url);
  const original = address && /^https?:/.test(address) ? button('Open the original', () => openLink(address)) : null;
  if (!article.passages) return draw(back, head((row && row.title) || 'No saved text yet', 'Tawny'),
    el('p', { class: 'say' }, 'Your library has the link but not the text. Tawny saves the text when it next opens on your phone or Mac.'), actions(original));
  const body = el('article', { dir: 'auto', lang: article.language || null }, el('h1', {}, article.title || 'Untitled'),
    el('p', { class: 'say' }, [article.byline, article.site || siteOf(address)].filter(Boolean).join(' · ')));
  const add = passages => passages.forEach(passage => body.append(el(passage.heading ? 'h2' : 'p', {}, passage.text)));
  // A card shows how it starts; the full view has all of it.
  const short = mode !== 'fullscreen' && canExpand();
  add(short ? article.passages.slice(0, 2) : article.passages);
  let next = article.next;
  const more = short ? button('Read it here', async () => { await expand(); drawArticle(article, item, row); }, true)
    : next && button('Keep reading', async event => {
      event.target.disabled = true;
      try {
        const value = await callTool('reading_saved__text', { item, limit: 60, cursor: next });
        if (!value.ok) throw new Error();
        const page = value.result.value.value; add(page.passages); next = page.next;
        event.target.disabled = false; if (!next) event.target.remove();
      } catch (e) { event.target.disabled = false; event.target.textContent = 'Try again'; }
    }, true);
  draw(back, body, actions(more, original));
}

busy('Tawny');
new ResizeObserver(() => notify('ui/notifications/size-changed', { width: Math.ceil(document.documentElement.scrollWidth), height: Math.ceil(card.getBoundingClientRect().height) })).observe(card);
setHost({});
request('ui/initialize', { protocolVersion: '2026-01-26', clientInfo: { name: 'Tawny', version: '1' }, appInfo: { name: 'Tawny', version: '1' },
  appCapabilities: { availableDisplayModes: ['inline', 'fullscreen'] } })
  .then(got => { setHost(got.hostContext || {}); notify('ui/notifications/initialized'); })
  .catch(() => trouble('This chat app didn’t answer the card.'));
`;

export const cardHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Tawny</title><style>${STYLE}</style></head>
<body><main id="card" aria-live="polite" aria-busy="true"></main><script>${SCRIPT}</script></body></html>`;
