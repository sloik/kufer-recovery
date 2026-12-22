import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import vm from 'node:vm';

import * as F from '../src/format.js';
import { Engine } from '../src/recover.js';
import { csv, safeName, uniqueName, zip, crc32 } from '../src/zip.js';
import { STRINGS } from '../src/i18n.js';
import { argon2id } from '../vendor/noble-hashes/argon2.js';
import { hkdf } from '../vendor/noble-hashes/hkdf.js';
import { sha256 } from '../vendor/noble-hashes/sha2.js';
import { build, MODULES, bundle, notices } from '../build.mjs';
import { listTexts } from '../lists-node.js';
import { pathToFileURL } from 'node:url';
import * as G from './make-vectors.mjs';

const read = (path) => readFileSync(new URL(path, import.meta.url), 'utf8');
const vectors = JSON.parse(read('../../../docs/format-vectors/v1.json'));
const texts = listTexts();
const lists = Object.fromEntries(Object.entries(texts).map(([id, text]) => [id, F.makeList(text)]));
const un = (s) => F.unhex(s);
const digest = (b) => createHash('sha256').update(b).digest('hex');
const codeOf = (name) => vectors.codes.find((c) => c.name === name);
const blob = (b) => new Blob([b]);
const phrase = (name) => codeOf(name).indices.map((i) => lists[codeOf(name).wordlist].words[i]).join(' ');
const kind = (expected) => (e) => e.kind === expected;

test('v1.json is what make-vectors writes today', () => {
  assert.deepEqual(vectors, JSON.parse(JSON.stringify(G.build())));
});

test('vendored files are the ones recorded in VENDORED.md', () => {
  const rows = [...read('../VENDORED.md').matchAll(/^\| `(vendor\/[^`]+)` \| `([0-9a-f]{64})` \|/gm)];
  assert.equal(rows.length, 14);
  for (const [, path, hash] of rows) assert.equal(digest(readFileSync(new URL(`../${path}`, import.meta.url))), hash, path);
  for (const path of MODULES.filter((p) => p.startsWith('vendor/'))) assert.ok(rows.some((r) => r[1] === path), path);
});

test('RFC 9106 Argon2id and RFC 5869 HKDF', () => {
  const a = vectors.argon2idRFC9106;
  const tag = argon2id(un(a.password), un(a.salt), { t: a.iterations, m: a.memoryKiB, p: a.lanes, dkLen: a.length, key: un(a.secret), personalization: un(a.associatedData) });
  assert.equal(F.hex(tag), a.tag);
  const h = vectors.hkdfRFC5869;
  assert.equal(F.hex(hkdf(sha256, un(h.ikm), un(h.salt), un(h.info), h.length)), h.okm);
});

test('code vectors: KDF input, Argon2id and wrapping key', () => {
  for (const c of vectors.codes) {
    const input = c.credential === 'generated' ? F.generatedInput(c.wordlist, c.indices) : F.customInput(c.passphrase);
    assert.equal(F.hex(input), c.kdfInput, c.name);
    const stretched = F.stretch(input, un(c.salt));
    assert.equal(F.hex(stretched), c.stretched, c.name);
    assert.equal(F.hex(F.wrappingKey(stretched)), c.wrappingKey, c.name);
  }
  for (const o of vectors.objectKeys) assert.equal(F.hex(F.derive(un(o.epochKey), un(o.salt), 'kufer/v1/object')), o.objectKey);
});

test('word lists: sizes, unique after folding, and the list the vectors were made with', () => {
  for (const [id, info] of Object.entries(vectors.wordLists)) {
    assert.equal(info.temporary, false);
    assert.equal(digest(texts[id]), info.sha256, 'regenerate the vectors');
    assert.equal(lists[id].words.length, id === 'B108-EN-1' ? 7772 : 7776);
  }
});

test('typed six words', () => {
  for (const { code, typed } of vectors.typed) {
    const c = codeOf(code);
    const match = F.matchWords(typed, lists[c.wordlist]);
    assert.deepEqual([match.count, match.unknown.length, match.indices], [6, 0, c.indices], JSON.stringify(typed));
  }
  for (const { list, typed, error } of vectors.typedErrors) {
    let got = 'none';
    try {
      const match = F.matchWords(typed, lists[list]);
      got = match.count !== 6 ? 'wordCount' : match.unknown.length ? 'unknownWord' : 'none';
    } catch (e) { got = e.kind; }
    assert.equal(got, error, JSON.stringify(typed));
  }
});

test('parser names the unknown word and offers near matches', () => {
  const words = phrase('generated-en').split(' ');
  const wanted = words[2];
  words[2] = `${wanted.slice(0, -1)}x`;
  const match = F.matchWords(words.join(' '), lists['B108-EN-1']);
  assert.equal(match.unknown.length, 1);
  assert.equal(match.unknown[0].position, 3);
  assert.ok(match.unknown[0].near.length > 0 && match.unknown[0].near.length <= 3);
});

test('passphrases: a reader only maps space separators and applies NFC', () => {
  for (const { typed, code } of vectors.passphrases) assert.equal(F.hex(F.customInput(typed)), codeOf(code).kdfInput);
  for (const { typed, kdfInput } of vectors.passphraseInputs) assert.equal(F.hex(F.customInput(typed)), kdfInput, JSON.stringify(typed));
});

const openKey = (bytes, codeName) => F.openKeyFile(F.parseKeyFile(bytes), un(codeOf(codeName).stretched));

test('key file and object vectors, including 1 MiB and 1 MiB + 1', async () => {
  assert.equal(F.hex(openKey(un(vectors.keyFile.bytes), vectors.keyFile.code)), vectors.epochKey);
  for (const o of vectors.objects) {
    const plaintext = G.seeded(o.plaintext.seed, o.plaintext.length);
    const bytes = o.bytes ? un(o.bytes) : G.object({ ...o, salt: Buffer.from(o.salt, 'hex'), epochKey: Buffer.from(vectors.epochKey, 'hex'), plaintext });
    assert.equal(digest(bytes), o.sha256, o.name);
    const parts = [];
    const out = await F.decryptObject(blob(bytes), un(vectors.epochKey), { vaultID: vectors.vaultID, epoch: 0, type: o.type }, (c) => parts.push(c));
    assert.equal(out.sha256, o.sha256);
    assert.equal(digest(F.concat(...parts)), o.plaintextSHA256, o.name);
  }
});

function mutate(bytes, ops) {
  let b = Buffer.from(bytes);
  for (const op of ops) {
    if ('flip' in op) b[op.flip] ^= op.mask;
    else if ('set' in op) b.set(un(op.hex), op.set);
    else if ('truncate' in op) b = b.subarray(0, op.truncate);
    else if ('append' in op) b = Buffer.concat([b, un(op.append)]);
    else if ('swap' in op) {
      const [a, n, c, m] = op.swap;
      b = Buffer.concat([b.subarray(0, a), b.subarray(c, c + m), b.subarray(a + n, c), b.subarray(a, a + n), b.subarray(c + m)]);
    } else if ('rehash' in op) b.set(createHash('sha256').update(b.subarray(0, -32)).digest(), b.length - 32);
    else assert.fail(`unknown op ${JSON.stringify(op)}`);
  }
  return b;
}

test('every negative vector fails with its stated kind', async () => {
  const objectBytes = (name) => {
    const o = vectors.objects.find((x) => x.name === name);
    return G.object({ ...o, salt: Buffer.from(o.salt, 'hex'), epochKey: Buffer.from(vectors.epochKey, 'hex'), plaintext: G.seeded(o.plaintext.seed, o.plaintext.length) });
  };
  for (const n of vectors.negative) {
    if (n.base === 'keyFile' || (!n.base && n.bytes)) {
      const bytes = n.bytes ? un(n.bytes) : mutate(un(vectors.keyFile.bytes), n.ops);
      assert.throws(() => openKey(bytes, n.code ?? vectors.keyFile.code), kind(n.expect), n.name);
    } else {
      const expect = { vaultID: n.expectVaultID ?? vectors.vaultID, epoch: n.expectEpoch ?? 0 };
      await assert.rejects(F.decryptObject(blob(mutate(objectBytes(n.base), n.ops)), un(vectors.epochKey), expect, () => {}), kind(n.expect), n.name);
    }
  }
});

// ---- End to end, through the calls the page makes ----

const backup = vectors.backup;
const files = (entries) => entries.map(([path, bytes]) => ({ path, blob: blob(bytes) }));
const folder = () => [
  [`b/${backup.vaultID}/snapshots/00000007-ab12.kufersnapshot`, un(backup.snapshot)],
  ...backup.objects.map((o) => [`b/${backup.vaultID}/objects/${o.objectID}.kuferobject`, un(o.bytes)]),
];

async function open(entries, codeName = backup.code) {
  const engine = new Engine(lists);
  const summary = await engine.scan(files(entries));
  const result = await engine.unlock(summary.groups[0].id, phrase(codeName));
  return { engine, summary, result };
}

async function check(engine, documents) {
  for (const d of documents.filter((x) => !x.reason)) {
    const { blob: out } = await engine.extract(d.id);
    const want = backup.files.find((f) => f.title === d.title);
    assert.equal(digest(Buffer.from(await out.arrayBuffer())), want.sha256, d.title);
  }
}

const zipNames = async (bytes) => {
  const dir = mkdtempSync(join(tmpdir(), 'kufer-zip-'));
  try {
    const path = join(dir, 'a.zip');
    writeFileSync(path, bytes);
    assert.match(execFileSync('unzip', ['-t', path], { encoding: 'utf8' }), /No errors detected/);
    return JSON.parse(execFileSync('python3', ['-I', '-c',
      'import zipfile,json,sys\nz=zipfile.ZipFile(sys.argv[1])\nassert z.testzip() is None\nprint(json.dumps(z.namelist()))', path], { encoding: 'utf8' }));
  } finally { rmSync(dir, { recursive: true, force: true }); }
};
const bytesOf = async (b) => Buffer.from(await b.arrayBuffer());

for (const [name, entries] of [['archive', () => [['copy.kufer', un(backup.archive)]]], ['folder', folder]]) {
  test(`recovers every document from a ${name}`, async () => {
    const { engine, result } = await open(entries());
    assert.equal(result.status, 'open');
    assert.equal(result.suggested, 0);
    assert.deepEqual([result.snapshots[0].sequence, result.snapshots[0].documents, result.snapshots[0].deleted, result.snapshots[0].missing], [7, 3, 1, 0]);
    const listing = await engine.documents(0);
    assert.equal(listing.incomplete, false);
    assert.deepEqual(listing.problems, []);
    assert.equal(listing.documents.length, 4);
    assert.equal(listing.documents[0].category, 'Dokumenty osobiste');
    await check(engine, listing.documents);
    const all = await engine.saveAll(listing.documents.map((d) => d.id));
    assert.equal(all.saved, 4);
    const names = await zipNames(await bytesOf(all.blob));
    assert.deepEqual(names, ['skan.pdf', 'skan (2).pdf', '_.._CON.txt', 'umowa.docx', 'kufer-contents.csv']);
  });
}

test('a wrong or mistyped code opens nothing and is not called wrong', async () => {
  const engine = new Engine(lists);
  const summary = await engine.scan(files(folder()));
  const other = lists['B108-EN-1'].words.slice(10, 16).join(' ');
  assert.deepEqual(await engine.unlock(summary.groups[0].id, other), { status: 'notOpened' });
  assert.equal((await engine.unlock(summary.groups[0].id, 'qqqqqqq')).status, 'badWords');
  assert.equal((await engine.unlock(summary.groups[0].id, `${other}!`)).status, 'badCharacter');
  for (const lang of ['en', 'pl']) assert.doesNotMatch(STRINGS[lang].notOpened, /wrong code|błędny kod|zły kod/i);
});

test('custom passphrase vault', async () => {
  const c = G.code({ name: 'e2e-custom', credential: 'custom', passphrase: 'zielony słoń tańczy na bardzo długim moście' });
  const v = G.vault({ code: c, name: 'custom', docs: [{ title: 'A', filename: 'a.txt', data: Buffer.from('a') }] });
  const engine = new Engine(lists);
  const summary = await engine.scan(files([['x.kufer', v.archive]]));
  assert.equal(summary.groups[0].credential, 'custom');
  const result = await engine.unlock(summary.groups[0].id, c.passphrase.normalize('NFD'));
  assert.equal(result.status, 'open');
  assert.equal((await engine.documents(0)).documents.length, 1);
});

test('a damaged object is named, never offered, and the rest is saved as incomplete', async () => {
  const entries = folder();
  entries[1][1][120] ^= 1;
  const { engine } = await open(entries);
  const listing = await engine.documents(0);
  await check(engine, listing.documents.slice(1));
  await assert.rejects(engine.extract(0), kind('authentication'));
  const all = await engine.saveAll(listing.documents.map((d) => d.id));
  assert.deepEqual([all.saved, all.failed], [3, [{ title: 'Paszport', reason: 'authentication' }]]);
  const names = await zipNames(await bytesOf(all.blob));
  assert.equal(names.length, 4);
});

test('a missing or cut object makes the copy incomplete', async () => {
  const entries = folder();
  entries.splice(1, 1);
  entries[1][1] = entries[1][1].subarray(0, -1);
  const { engine, result } = await open(entries);
  assert.equal(result.snapshots[0].missing, 2);
  const listing = await engine.documents(0);
  assert.equal(listing.incomplete, true);
  assert.deepEqual(listing.documents.map((d) => d.reason), ['missing', 'damaged', '', '']);
  assert.ok(listing.problems.some((p) => p.code === 'object' && p.kind === 'length'));
});

test('unreadable list of documents: the rest is found one by one and labelled incomplete', async () => {
  const entries = folder();
  entries[0][1][entries[0][1].length - 1] ^= 1;
  const { engine, result } = await open(entries);
  assert.deepEqual([result.snapshots.length, result.suggested], [0, 'salvage']);
  assert.ok(result.problems.some((p) => p.code === 'manifest' && p.kind === 'authentication'));
  const listing = await engine.documents('salvage');
  assert.equal(listing.incomplete, true);
  assert.equal(listing.documents.length, 4);
  await check(engine, listing.documents);
});

test('an archive with a broken length field is searched object by object', async () => {
  const bytes = Buffer.from(backup.archive, 'hex');
  const second = 18 + un(backup.snapshot).length + 8 + backup.objects[0].bytes.length / 2;
  assert.equal(bytes.readBigUInt64BE(second), BigInt(backup.objects[1].bytes.length / 2), 'the test points at a length field');
  bytes[second] = 0x7f;
  const { engine, summary } = await open([['x.kufer', bytes]]);
  assert.ok(summary.problems.length > 0);
  const listing = await engine.documents(0);
  assert.equal(listing.documents.filter((d) => !d.reason).length, 4);
  await check(engine, listing.documents);
});

test('an archive with a broken snapshot length is searched object by object', async () => {
  const bytes = Buffer.from(backup.archive, 'hex');
  bytes[10] = 0x7f;
  const { engine, summary, result } = await open([['x.kufer', bytes]]);
  assert.ok(summary.problems.some((p) => p.code === 'archive'));
  assert.equal(result.suggested, 0);
  const listing = await engine.documents(0);
  assert.equal(listing.documents.filter((d) => !d.reason).length, 4);
  await check(engine, listing.documents);
});

test('a cut-off archive keeps what it still holds', async () => {
  const bytes = un(backup.archive);
  const { engine, summary } = await open([['x.kufer', bytes.subarray(0, bytes.length - 40)]]);
  assert.ok(summary.problems.some((p) => p.code === 'archiveCut'));
  const listing = await engine.documents(0);
  assert.equal(listing.documents.filter((d) => !d.reason).length, 3);
  await check(engine, listing.documents);
});

test('an authentic object that is not the listed version is not offered as that copy', async () => {
  const c = G.code({ name: 'generated-en', credential: 'generated', wordlist: 'B108-EN-1', indices: codeOf('generated-en').indices });
  const make = (data) => G.vault({ code: c, name: 'same', docs: [{ title: 'A', filename: 'a', data }] });
  const older = make(Buffer.from('old'));
  const newer = make(Buffer.from('new'));
  const engine = new Engine(lists);
  const summary = await engine.scan(files([['s.kufersnapshot', newer.snapshot], ['o.kuferobject', older.objects[0].bytes]]));
  await engine.unlock(summary.groups[0].id, phrase('generated-en'));
  await engine.documents(0);
  await assert.rejects(engine.extract(0), kind('otherVersion'));
});

test('two codes in one folder are two choices, newest first', async () => {
  const c = G.code({ name: 'generated-pl', credential: 'generated', wordlist: 'B108-PL-1', indices: codeOf('generated-pl').indices });
  const later = G.vault({ code: c, name: 'vectors-backup', epoch: 1, generation: 1, sequence: 8, createdAt: 1797990000, label: 'ABCD', docs: [{ title: 'N', filename: 'n', data: Buffer.from('n') }] });
  const engine = new Engine(lists);
  const summary = await engine.scan(files([...folder(), ['new.kufersnapshot', later.snapshot]]));
  assert.deepEqual(summary.groups.map((g) => [g.label, g.wordlist, g.snapshots]), [['ABCD', 'B108-PL-1', 1], ['K7QM', 'B108-EN-1', 1]]);
  const result = await engine.unlock(summary.groups[1].id, phrase('generated-en'));
  assert.deepEqual(result.snapshots.map((s) => s.sequence), [7]);
});

test('a manifest that disagrees with its key file is not listed', async () => {
  for (const n of vectors.negativeSnapshots) {
    const { result } = await open([['x.kufersnapshot', un(n.bytes)]]);
    assert.deepEqual(result.snapshots, [], n.name);
    assert.ok(result.problems.some((p) => p.code === 'manifest' && p.kind === n.expect), n.name);
  }
});

test('the build accepts only the two frozen lists', () => {
  const dir = mkdtempSync(join(tmpdir(), 'kufer-lists-'));
  const url = pathToFileURL(`${dir}/`);
  try {
    assert.throws(() => listTexts(url), /ENOENT/);
    for (const id of Object.keys(texts)) writeFileSync(join(dir, `${id}.txt`), texts[id]);
    assert.deepEqual(listTexts(url), texts);
    writeFileSync(join(dir, 'B108-PL-1.txt'), texts['B108-PL-1'].replace('\n', '\r\n'));
    assert.throws(() => listTexts(url), /not the frozen list/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('the page shows the attribution and the whole SGJP notice', () => {
  const { html } = build();
  const shown = html.match(/<pre lang="en">([\s\S]*?)<\/pre>/)[1];
  for (const part of ['Electronic Frontier Foundation', 'creativecommons.org/licenses/by/4.0/', 'the four hyphenated entries', 'N-grams of the National Corpus of Polish',
    'Marcin Woliński', 'Redistributions in binary form must reproduce', 'EVEN IF ADVISED OF']) assert.ok(shown.includes(part), part);
  assert.throws(() => notices('nothing here'), /attribution not found/);
});

test('iCloud placeholders are reported', async () => {
  const engine = new Engine(lists);
  const summary = await engine.scan(files([['v/objects/.abc.kuferobject.icloud', Buffer.from('x')]]));
  assert.equal(summary.problems[0].code, 'iCloud');
});

// ---- ZIP, names, CSV ----

test('ZIP with UTF-8 names passes unzip -t and python zipfile', async () => {
  const data = ['zażółć', '', 'x'].map((s) => Buffer.from(s));
  const names = ['Zaświadczenie łódź.pdf', 'pusty', 'a b.txt'];
  const out = zip(data.map((d, i) => ({ name: names[i], blob: blob(d), crc: crc32(d) })));
  assert.deepEqual(await zipNames(await bytesOf(out)), names);
});

test('safe and unique file names', () => {
  assert.equal(safeName('../../etc/passwd'), '_.._etc_passwd');
  assert.equal(safeName('a<b>:c"d|e?f*.pdf'), 'a_b__c_d_e_f_.pdf');
  assert.equal(safeName('nul.txt'), '_nul.txt');
  assert.equal(safeName('..'), 'document');
  assert.equal(safeName('raport\u202efdp.exe'), 'raportfdp.exe');
  assert.ok(Buffer.byteLength(safeName(`${'ą'.repeat(300)}.pdf`)) <= 180);
  const taken = new Set();
  assert.deepEqual(['Łódź.pdf', 'łódź.pdf', 'Łódź.pdf'].map((n) => uniqueName(n, taken)), ['Łódź.pdf', 'łódź (2).pdf', 'Łódź (3).pdf']);
});

test('CSV quotes, defuses formulas and starts with a byte order mark', () => {
  const out = Buffer.from(csv([['=1+1', 'a,"b"\nc', 'ł']])).toString('utf8');
  assert.equal(out, '\uFEFF\'=1+1,"a,""b""\nc",ł\r\n');
});

test('both languages have the same strings and placeholders', () => {
  assert.deepEqual(Object.keys(STRINGS.pl).sort(), Object.keys(STRINGS.en).sort());
  for (const key of Object.keys(STRINGS.en)) {
    const slots = (s) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();
    assert.deepEqual(slots(STRINGS.pl[key]), slots(STRINGS.en[key]), key);
  }
  assert.doesNotMatch(JSON.stringify(STRINGS), /revoke|military|unbreakable|100% secure/i);
  const page = read('../src/page.html') + read('../src/ui.js') + read('../src/recover.js');
  for (const [, key] of page.matchAll(/(?:data-t="|\bt\(')(\w+)/g)) assert.ok(STRINGS.en[key], key);
});

// ---- The built page ----

/** What would let a built page reach the network. Returns what it found. */
function networkUses(html) {
  const found = [];
  const csp = html.match(/http-equiv="Content-Security-Policy" content="([^"]*)"/)?.[1] ?? '';
  if (!csp.startsWith("default-src 'none';")) found.push('CSP default');
  if (/connect-src|https?:|\*|unsafe/.test(csp)) found.push('CSP source');
  for (const [name, pattern] of Object.entries({
    fetch: /\bfetch\s*\(/, xhr: /XMLHttpRequest/, socket: /WebSocket|EventSource|sendBeacon|RTCPeerConnection/, importScripts: /importScripts|\bimport\s*\(/,
    attribute: /\b(src|href|action)\s*=\s*["']?(https?:)?\/\//i, cssUrl: /url\(\s*["']?(https?:)?\/\/|@import/i, assigned: /\.(src|href)\s*=\s*["'`](https?:)?\/\//,
    element: /<(img|iframe|link|object|embed|audio|video|base)\b|createElement\('(img|script|iframe|link)'/i,
  })) if (pattern.test(html)) found.push(name);
  return found;
}

test('the built page cannot load anything, and the check can fail', () => {
  const { html } = build();
  assert.deepEqual(networkUses(html), []);
  assert.doesNotMatch(html, /style="/);
  for (const [planted, label] of [['fetch("x")', 'fetch'], ['<img src=x>', 'element'], ['<a href="https://x.example">', 'attribute'], ['body{background:url(//x/y)}', 'cssUrl'], ['new WebSocket(u)', 'socket']]) {
    assert.ok(networkUses(html + planted).includes(label), planted);
  }
  assert.ok(networkUses(html.replace("default-src 'none';", "default-src 'none'; connect-src https:;")).includes('CSP source'));
});

test('CSP hashes match the inlined script and style', () => {
  const { html } = build();
  for (const [tag, directive] of [['script', 'script-src'], ['style', 'style-src']]) {
    const body = html.match(new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`))[1];
    assert.ok(html.includes(`${directive} 'sha256-${createHash('sha256').update(body).digest('base64')}'`), tag);
  }
});

test('the build is deterministic and dist is current', () => {
  const first = build().html;
  assert.equal(build().html, first);
  assert.equal(read('../dist/kufer-recovery.html'), first, 'run node tools/recovery/build.mjs');
});

test('the bundler stops on anything it cannot rewrite', () => {
  assert.throws(() => bundle([['a.js', 'export default 1;']]), /could not be bundled/);
  assert.throws(() => bundle([['a.js', 'export const a = 1;'], ['b.js', "import { b } from './a.js';"]]), /does not export/);
});

test('the built script recovers a backup when run as a worker', async () => {
  const { script } = build();
  const waiting = new Map();
  let ready;
  const started = new Promise((r) => { ready = r; });
  const self = { postMessage: (m) => (m.ready ? ready() : m.progress ? null : waiting.get(m.id)(m)) };
  const context = vm.createContext({ self, TextEncoder, TextDecoder, Blob, setTimeout });
  vm.runInContext(script, context);
  await started;
  let id = 0;
  // Arguments are built inside the context so that they are its own arrays and objects.
  const call = (method, args) => new Promise((ok) => { waiting.set(++id, ok); self.onmessage({ data: { id, method, args } }); })
    .then((m) => { assert.equal(m.error, undefined); return m.result; });
  const summary = await call('scan', [[{ path: 'x.kufer', blob: blob(un(backup.archive)) }]]);
  const opened = await call('unlock', [summary.groups[0].id, phrase(backup.code)]);
  assert.equal(opened.status, 'open');
  const listing = await call('documents', [0]);
  const all = await call('saveAll', [Array.from(listing.documents, (d) => d.id)]);
  assert.equal(all.saved, 4);
  assert.equal((await zipNames(await bytesOf(all.blob))).length, 5);
});
