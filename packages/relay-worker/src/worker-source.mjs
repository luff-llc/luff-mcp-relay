// The Worker as one file, for tests that load it from a data: URL: its own modules are put in place
// of the lines that import them.
import { readFile } from 'node:fs/promises';

const read = name => readFile(new URL(name, import.meta.url), 'utf8');
const IMPORT = name => new RegExp(`^import \\{[^}]*\\} from '\\./${name}\\.js';$`, 'm');

const inline = async name => { const text = await read(name); return () => text; };

export async function workerSource() {
  const start = (await read('./start.ts')).replace(IMPORT('card'), await inline('./card.ts'));
  const stockpea = (await read('./stockpea-start.ts')).replace(/^import type .*$/m, '');
  const signIn = await read('./sign-in.ts');
  return (await read('./index.ts')).replace(IMPORT('start'), () => start.replace(/^export /gm, ''))
    .replace(IMPORT('sign-in'), () => signIn.replace(/^export /gm, ''))
    .replace(IMPORT('stockpea-start'), () => stockpea.replace(/^export /gm, ''));
}
