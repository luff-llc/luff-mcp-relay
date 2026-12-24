import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

const source = ts.transpile(await readFile(new URL('./sign-in.ts', import.meta.url), 'utf8'), { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 });
const { chatName, codeOf, plainAddress, returnsTo, signInDigest } = await import(`data:text/javascript;base64,${Buffer.from(source).toString('base64')}`);
// Colophon's own file, copied unchanged (conformance/README.md): its devices are held to the same cases.
const shared = JSON.parse(await readFile(new URL('../../../conformance/chat-sign-in.json', import.meta.url), 'utf8'));

test('the page makes the digest and code that Colophon’s devices make', async () => {
  assert.ok(shared.cases.length >= 11);
  for (const { name, body: { clientId, ...body }, nonce, expect } of shared.cases) {
    const digest = await signInDigest({ ...body, client: clientId, nonce });
    assert.deepEqual([digest, codeOf(digest)], [expect.digest, expect.code], name);
    // An app's own scheme can't be registered here yet.
    assert.equal(plainAddress(body.redirect), !expect.toApp, name);
    if (!expect.toApp) assert.equal(returnsTo(body.redirect), expect.returnsTo, name);
  }
});

test('a name or return address that a device refuses is never sent to it', () => {
  let names = 0, addresses = 0;
  for (const { name, set } of shared.refused) {
    if (set.name) { names++; assert.notEqual(chatName(set.name), set.name, name); }
    if (set.redirect) { addresses++; assert.equal(plainAddress(set.redirect), false, name); }
  }
  assert.ok(names >= 13 && addresses >= 14, `${names} names, ${addresses} addresses`);
});
