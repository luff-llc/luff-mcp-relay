import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

const source = ts.transpile(await readFile(new URL('./sign-in.ts', import.meta.url), 'utf8'), { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 });
const { codeOf, signInDigest } = await import(`data:text/javascript;base64,${Buffer.from(source).toString('base64')}`);

// Expected values were worked out in Python from the written description, until Colophon's shared cases exist.
test('the digest and code match values worked out elsewhere', async () => {
  const base = { client: 'mcc_synthetic', redirect: 'https://chat.example/callback', challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
    scopes: ['library.read', 'library.propose', 'library.read'], nonce: '00112233445566778899aabbccddeeff'.repeat(2) };
  const ends = '2027-01-31T00:00:00.000Z';
  for (const [name, end, digest, code] of [
    ['Claude', null, '202ba2719d2e4372d25cf2afb76c0278eac9ade39f2806f479d3e1c97c1268c6', '037-358'],
    ['Claude', ends, 'e1b093381f90d1ab66fa17d50d77d74553536467db49579e0bce41a2782a761b', '422-544'],
    ['Café “研究” 🧪', null, 'b9ca44c302959366dc01875b514f1cdc807b3c9f6626314bb5387ea177bde36b', '163-221'],
    ['Café “研究” 🧪', ends, 'c285c624dcc2a40e461f9e1d845c46261fa0b24b7cbafdbddc384fa9aeec8331', '743-490'],
  ]) {
    const made = await signInDigest({ ...base, name, ends: end });
    assert.equal(made, digest);
    assert.equal(codeOf(made), code);
  }
});
