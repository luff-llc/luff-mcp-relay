import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

const source = ts.transpile(await readFile(new URL('./sign-in.ts', import.meta.url), 'utf8'), { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 });
const { codeOf, signInDigest } = await import(`data:text/javascript;base64,${Buffer.from(source).toString('base64')}`);

// Expected values were worked out in Python from the written description, until Colophon's shared cases exist.
test('the digest and code match values worked out elsewhere', async () => {
  const base = { client: 'mcc_synthetic', redirect: 'https://chat.example/callback', challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
    scopes: ['library.read', 'library.propose', 'library.read'], nonce: '00112233445566778899aabbccddeeff' };
  const ends = '2027-01-31T00:00:00.000Z';
  for (const [name, end, digest, code] of [
    ['Claude', null, '2c253003122536effcaf8656d7cd3822ffe690cb91b3b93f4f9bc6df92f0c103', '919-717'],
    [' Claude ', ends, 'dc4834b51f257e81da813f2c282eb8a8df35e7378e724c9c165da09cd2ae8406', '041-253'],
    ['Café “研究” 🧪', null, 'ec368346229f5cbcc2132a4539f0d8c47333b774dcd4b9d98729fd7ecef2d959', '800-799'],
    ['Café “研究” 🧪', ends, 'f69235ef1d1a69db2c9ade2293f8a902b26143cd82d76e17ffe310b22b7b1166', '521-114'],
  ]) {
    const made = await signInDigest({ ...base, name, ends: end });
    assert.equal(made, digest);
    assert.equal(codeOf(made), code);
  }
});
