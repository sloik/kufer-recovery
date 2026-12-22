// Node only (build and tests): the two frozen lists, and nothing else, ever.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

export const LIST_IDS = ['B108-EN-1', 'B108-PL-1'];
// From docs/legal/wordlist-provenance.md. A list is never edited: a change is a new list ID.
const SHA256 = {
  'B108-EN-1': '18586c092f641ecd1a471dd6ab35618ab69f0aa7483486424f7caf0996d06259',
  'B108-PL-1': 'a24798c431d1f85c2308a46a31d3909966e9157ada43e6ec9ed42e4d166c1d2a',
};

export function listTexts(dir = new URL('../../docs/format-vectors/wordlists/', import.meta.url)) {
  return Object.fromEntries(LIST_IDS.map((id) => {
    const text = readFileSync(new URL(`${id}.txt`, dir), 'utf8');
    if (createHash('sha256').update(text).digest('hex') !== SHA256[id]) throw new Error(`${id}.txt is not the frozen list`);
    return [id, text];
  }));
}
