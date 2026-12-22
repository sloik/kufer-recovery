// Writes docs/format-vectors/v1.json from fixed inputs and fixed "randomness":  node tools/recovery/test/make-vectors.mjs
// It encodes with node:crypto (OpenSSL) and shares no code with src/, so the reader is checked against a second encoder.
import { argon2Sync, createCipheriv, createHash, hkdfSync } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { listTexts, LIST_IDS } from '../lists-node.js';

const CHUNK = 1048576;
export const hex = (b) => Buffer.from(b).toString('hex');
const utf8 = (s) => Buffer.from(s, 'utf8');
export const sha = (b) => createHash('sha256').update(b).digest();
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
export const fixed = (label, n) => sha(`kufer-vector/${label}`).subarray(0, n);
export function seeded(seed, length) {
  const blocks = [];
  for (let j = 0; j * 32 < length; j++) blocks.push(sha(Buffer.concat([utf8(seed), u32(j)])));
  return Buffer.concat(blocks).subarray(0, length);
}
const hkdf = (ikm, salt, info) => Buffer.from(hkdfSync('sha256', ikm, salt, utf8(info), 32));
function gcm(key, nonce, plain, aad) {
  const c = createCipheriv('aes-256-gcm', key, nonce);
  c.setAAD(aad);
  return Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);
}
export const stretch = (input, salt) =>
  argon2Sync('argon2id', { message: input, nonce: salt, parallelism: 4, tagLength: 32, memory: 65536, passes: 3 });

export function code({ name, credential, wordlist, indices, passphrase }) {
  const input = credential === 'generated'
    ? Buffer.concat([utf8(wordlist), Buffer.of(0), ...indices.map(u16)])
    : Buffer.concat([utf8('B108-PW-1'), Buffer.of(0), utf8(passphrase.replace(/\p{Zs}/gu, ' ').normalize('NFC'))]);
  const salt = fixed(`salt/${name}`, 16);
  const stretched = Buffer.from(stretch(input, salt));
  return { name, credential, wordlist, indices, passphrase, input, salt, stretched, wrappingKey: hkdf(stretched, Buffer.alloc(0), 'kufer/v1/wrap') };
}

export function keyFile({ code: c, vaultID, epoch = 0, generation = 0, label = 'K7QM', createdAt = 1797890000, epochKey, kdf = {}, nonceLabel = c.name }) {
  const header = utf8(JSON.stringify({
    vaultID, generation, epoch, label, credential: c.credential, ...(c.wordlist ? { wordlist: c.wordlist } : {}),
    kdf: { name: 'argon2id', version: 19, memoryKiB: 65536, iterations: 3, lanes: 4, salt: hex(c.salt), ...kdf }, createdAt,
  }));
  const nonce = fixed(`nonce/${nonceLabel}/${epoch}`, 12);
  const aad = Buffer.concat([utf8('KUFERKEY'), u16(1), u32(header.length), header]);
  const body = Buffer.concat([aad, nonce, gcm(c.wrappingKey, nonce, epochKey, aad)]);
  return Buffer.concat([body, sha(body)]);
}

export function object({ type, vaultID, objectID, epoch = 0, revision = 1, epochKey, plaintext, salt = fixed(`object-salt/${objectID}/${revision}`, 32) }) {
  const header = Buffer.concat([utf8('KUFEROBJ'), u16(1), Buffer.of(type), Buffer.from(vaultID, 'hex'), Buffer.from(objectID, 'hex'),
    u32(epoch), u32(revision), salt, u32(CHUNK), u64(plaintext.length)]);
  const key = hkdf(epochKey, salt, 'kufer/v1/object');
  const count = Math.max(1, Math.ceil(plaintext.length / CHUNK));
  const chunks = Array.from({ length: count }, (_, i) => {
    const nonce = Buffer.concat([Buffer.alloc(7), u32(i), Buffer.of(i === count - 1 ? 1 : 0)]);
    return gcm(key, nonce, plaintext.subarray(i * CHUNK, (i + 1) * CHUNK), header);
  });
  return Buffer.concat([header, ...chunks]);
}

export function documentPlaintext(meta, file) {
  const json = utf8(JSON.stringify(meta));
  return Buffer.concat([u32(json.length), json, file]);
}

export const snapshot = (kf, manifestObject) => Buffer.concat([u32(kf.length), kf, manifestObject]);
export const archive = (snap, objects) =>
  Buffer.concat([utf8('KUFERARC'), u16(1), u64(snap.length), snap, ...objects.flatMap((o) => [u64(o.length), o]), u64(0)]);

/** A whole small vault: docs = [{title, filename, data, deletedAt?, category?, notes?, tags?}] */
export function vault({ code: c, docs, sequence = 7, epoch = 0, generation = 0, createdAt = 1797890000, label = 'K7QM', name = 'vault' }) {
  const vaultID = hex(fixed(`vault/${name}`, 16));
  const epochKey = fixed(`epoch-key/${name}/${epoch}`, 32);
  const kf = keyFile({ code: c, vaultID, epoch, generation, label, createdAt, epochKey, nonceLabel: name });
  const categories = [{ id: hex(fixed('category/1', 16)), name: 'Dokumenty osobiste', symbol: 'person' }];
  const objects = [];
  const documents = docs.map((d, i) => {
    const id = hex(fixed(`document/${name}/${i}`, 16));
    const objectID = hex(fixed(`object/${name}/${epoch}/${i}`, 16));
    const meta = { id, title: d.title, filename: d.filename, type: 'public.data', importedAt: createdAt };
    const bytes = object({ type: 1, vaultID, objectID, epoch, epochKey, plaintext: documentPlaintext(meta, d.data) });
    objects.push({ objectID, bytes });
    return {
      id, title: d.title, filename: d.filename, type: 'public.data', size: d.data.length, category: d.category ?? categories[0].id,
      tags: d.tags ?? [], notes: d.notes ?? '', importedAt: createdAt, modifiedAt: createdAt, deletedAt: d.deletedAt ?? null,
      object: objectID, objectSHA256: hex(sha(bytes)), revision: 1, text: null, textSHA256: null,
    };
  });
  const manifest = JSON.stringify({ format: 1, vaultID, lineage: hex(fixed('lineage', 16)), sequence, parent: null, createdAt,
    generation, epoch, documents, categories, tombstones: [] });
  const manifestObject = object({ type: 3, vaultID, objectID: hex(fixed(`manifest/${name}/${sequence}`, 16)), epoch, epochKey, plaintext: utf8(manifest) });
  const snap = snapshot(kf, manifestObject);
  return { vaultID, epochKey, keyFile: kf, manifest, documents, objects, snapshot: snap, archive: archive(snap, objects.map((o) => o.bytes)) };
}

export function build() {
  const texts = listTexts();
  const lists = Object.fromEntries(LIST_IDS.map((id) => [id, texts[id].split('\n').filter(Boolean)]));
  // The frozen list sizes, not the size of whatever list is present: these vectors must not move when the lists land.
  const LAST = { 'B108-EN-1': 7771, 'B108-PL-1': 7775 };
  const last = (id) => LAST[id];
  const en = code({ name: 'generated-en', credential: 'generated', wordlist: 'B108-EN-1', indices: [0, 1, 255, 256, 4000, last('B108-EN-1')] });
  const pl = code({ name: 'generated-pl', credential: 'generated', wordlist: 'B108-PL-1', indices: [last('B108-PL-1'), 7, 11, 77, 1234, 0] });
  const nfc = 'Zażółć gęślą jaźń przy kominku w Łodzi'.normalize('NFC');
  const custom = code({ name: 'custom-pl', credential: 'custom', passphrase: nfc });
  const customRaw = 'Zażółć gęślą jaźń przy kominku w Łodzi'.normalize('NFD').replace(' ', '\u00a0').replace(' ', '\u3000');
  const customEn = code({ name: 'custom-en', credential: 'custom', passphrase: '  Two  spaces kept, Case Kept, ﬁ ligature kept  ' });
  const codes = [en, pl, custom, customEn];

  const upper = (w) => w.toUpperCase();
  const typed = [];
  for (const c of [en, pl]) {
    const words = c.indices.map((i) => lists[c.wordlist][i]);
    typed.push(
      { code: c.name, typed: words.join(' ') },
      { code: c.name, typed: `  ${words.map(upper).join(' - ')}.\n` },
      { code: c.name, typed: words.join(',\t') },
      { code: c.name, typed: words.join(' ').normalize('NFD') },
      // Every kind of separator: CR LF, semicolon, Zs (no-break, ideographic), Pd (en dash) and the minus sign.
      { code: c.name, typed: `${words[0]}\r\n${words[1]};${words[2]}\u00a0${words[3]}\u3000${words[4]}\u2013\u2212${words[5]};` },
    );
  }
  const good = en.indices.map((i) => lists['B108-EN-1'][i]);
  const typedErrors = [
    { list: 'B108-EN-1', typed: good.slice(0, 5).join(' '), error: 'wordCount' },
    { list: 'B108-EN-1', typed: [...good, good[0]].join(' '), error: 'wordCount' },
    { list: 'B108-EN-1', typed: [...good.slice(0, 5), 'qqqqqqq'].join(' '), error: 'unknownWord' },
    { list: 'B108-EN-1', typed: good.join('\u2028'), error: 'badCharacter' },
    { list: 'B108-EN-1', typed: `${good[0]}\u0301\u0301 ${good.slice(1).join(' ')}`, error: 'badCharacter' },
    { list: 'B108-EN-1', typed: good.join('_'), error: 'badCharacter' },
    { list: 'B108-EN-1', typed: good.join(' ') + '1', error: 'badCharacter' },
    { list: 'B108-EN-1', typed: '\u0301' + good.join(' '), error: 'badCharacter' },
  ];
  const passphrases = [
    { typed: customRaw, code: custom.name },
    { typed: nfc, code: custom.name },
    { typed: customEn.passphrase, code: customEn.name },
  ];
  // What the app would refuse to create, a reader still only normalises.
  const passphraseInputs = [' a\tb ', 'a\nb', 'a\u0085', 'a\ue000', 'a\u00a0\u3000b', 'a\u200db', 'e\u0301'].map((typed) => ({
    typed, kdfInput: hex(Buffer.concat([utf8('B108-PW-1'), Buffer.of(0), utf8(typed.replace(/\p{Zs}/gu, ' ').normalize('NFC'))])),
  }));

  const vaultID = hex(fixed('vault/vectors', 16));
  const otherVault = hex(fixed('vault/other', 16));
  const epochKey = fixed('epoch-key/vectors', 32);
  const base = { code: en, vaultID, epochKey };
  const kf = keyFile(base);
  const headerLength = kf.readUInt32BE(10);

  const objects = [0, 1, CHUNK, CHUNK + 1].map((length) => {
    const seed = `plaintext-${length}`;
    const spec = { type: 5, vaultID, objectID: hex(fixed(`object/${length}`, 16)), epoch: 0, revision: 1 };
    const plaintext = seeded(seed, length);
    const bytes = object({ ...spec, epochKey, plaintext });
    return {
      name: `object-${length}`, ...spec, salt: hex(bytes.subarray(51, 83)), plaintext: { seed, length }, plaintextSHA256: hex(sha(plaintext)),
      length: bytes.length, sha256: hex(sha(bytes)), ...(length <= 1 ? { bytes: hex(bytes) } : {}),
    };
  });

  const docs = [
    { title: 'Paszport', filename: 'skan.pdf', data: seeded('doc-1', 300), tags: ['ważne'], notes: 'Ważny do 2031, "oryginał" w szafie' },
    { title: 'Zaświadczenie o zameldowaniu', filename: 'skan.pdf', data: seeded('doc-2', 41) },
    { title: '=cmd', filename: '../../CON.txt', data: utf8('hello') },
    { title: 'Stara umowa', filename: 'umowa.docx', data: seeded('doc-4', 64), deletedAt: 1797900000 },
  ];
  const v = vault({ code: en, docs, name: 'vectors-backup' });

  const kfCase = (name, expect, ops) => ({ name, base: 'keyFile', ops, expect });
  const mid = 14 + headerLength;
  const flip = (at, mask = 1) => ({ flip: at, mask });
  const rehash = { rehash: true };
  const negative = [
    kfCase('key-magic', 'notKufer', [flip(0)]),
    kfCase('key-version', 'unsupportedVersion', [flip(9)]),
    kfCase('key-header-length', 'damaged', [flip(13)]),
    kfCase('key-header-stale-checksum', 'damaged', [flip(kf.indexOf('K7QM'))]),
    kfCase('key-nonce-stale-checksum', 'damaged', [flip(mid)]),
    kfCase('key-checksum', 'damaged', [flip(kf.length - 1)]),
    kfCase('key-truncated', 'damaged', [{ truncate: kf.length - 1 }]),
    kfCase('key-appended', 'damaged', [{ append: '00' }]),
    kfCase('key-header-altered', 'authentication', [flip(kf.indexOf('K7QM')), rehash]),
    kfCase('key-nonce-altered', 'authentication', [flip(mid), rehash]),
    kfCase('key-sealed-altered', 'authentication', [flip(mid + 12), rehash]),
    kfCase('key-tag-altered', 'authentication', [flip(mid + 12 + 47), rehash]),
    { name: 'key-wrong-code', base: 'keyFile', ops: [], code: pl.name, expect: 'authentication' },
    ...[['iterations', 2], ['memoryKiB', 32768], ['lanes', 1], ['version', 16], ['name', 'argon2i']].map(([k, x]) =>
      ({ name: `key-kdf-${k}`, bytes: hex(keyFile({ ...base, kdf: { [k]: x } })), expect: 'unsupportedKDF' })),
  ];
  const one = 'object-1';
  const two = `object-${CHUNK + 1}`;
  const full = CHUNK + 16;
  const objCase = (name, base_, expect, ops, extra = {}) => ({ name, base: base_, ops, expect, ...extra });
  negative.push(
    objCase('object-magic', one, 'notKufer', [flip(0)]),
    objCase('object-version', one, 'unsupportedVersion', [flip(9)]),
    objCase('object-type', one, 'malformed', [flip(10, 0x80)]),
    objCase('object-vaultID', one, 'wrongVault', [flip(11)]),
    objCase('object-objectID', one, 'authentication', [flip(27)]),
    objCase('object-epoch', one, 'wrongEpoch', [flip(46)]),
    objCase('object-revision', one, 'authentication', [flip(50)]),
    objCase('object-salt', one, 'authentication', [flip(51)]),
    objCase('object-chunkSize', one, 'malformed', [flip(86)]),
    objCase('object-plaintextLength', one, 'length', [flip(94, 2)]),
    objCase('object-ciphertext', one, 'authentication', [flip(95)]),
    objCase('object-tag', one, 'authentication', [flip(111)]),
    objCase('object-truncated', one, 'length', [{ truncate: 111 }]),
    objCase('object-appended', one, 'length', [{ append: '00' }]),
    objCase('object-second-chunk', two, 'authentication', [flip(95 + full)]),
    objCase('object-swapped-chunks', two, 'authentication', [{ swap: [95, full, 95 + full, 17] }]),
    objCase('object-last-chunk-removed', two, 'authentication', [{ truncate: 95 + full }, { set: 87, hex: hex(u64(CHUNK)) }]),
    objCase('object-expected-other-vault', one, 'wrongVault', [], { expectVaultID: otherVault }),
    objCase('object-expected-other-epoch', one, 'wrongEpoch', [], { expectEpoch: 1 }),
  );

  return {
    version: 1,
    seedRule: 'bytes = SHA-256(UTF8(seed) || u32be(0)) || SHA-256(UTF8(seed) || u32be(1)) || ... cut to length',
    argon2idRFC9106: {
      password: '01'.repeat(32), salt: '02'.repeat(16), secret: '03'.repeat(8), associatedData: '04'.repeat(12),
      iterations: 3, memoryKiB: 32, lanes: 4, length: 32, tag: '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659',
    },
    hkdfRFC5869: {
      ikm: '0b'.repeat(22), salt: '000102030405060708090a0b0c', info: 'f0f1f2f3f4f5f6f7f8f9', length: 42,
      okm: '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865',
    },
    wordLists: Object.fromEntries(LIST_IDS.map((id) => [id, { temporary: false, count: lists[id].length, sha256: hex(sha(utf8(texts[id]))) }])),
    codes: codes.map((c) => ({
      name: c.name, credential: c.credential, ...(c.wordlist ? { wordlist: c.wordlist, indices: c.indices } : { passphrase: c.passphrase }),
      kdfInput: hex(c.input), salt: hex(c.salt), stretched: hex(c.stretched), wrappingKey: hex(c.wrappingKey),
    })),
    typed, typedErrors, passphrases, passphraseInputs,
    objectKeys: objects.map((o) => ({ epochKey: hex(epochKey), salt: o.salt, objectKey: hex(hkdf(epochKey, Buffer.from(o.salt, 'hex'), 'kufer/v1/object')) })),
    vaultID, epoch: 0, epochKey: hex(epochKey),
    keyFile: { code: en.name, bytes: hex(kf) },
    objects,
    backup: {
      code: en.name, vaultID: v.vaultID, epochKey: hex(v.epochKey), manifest: v.manifest, snapshot: hex(v.snapshot), archive: hex(v.archive),
      objects: v.objects.map((o) => ({ objectID: o.objectID, bytes: hex(o.bytes) })),
      files: docs.map((d) => ({ title: d.title, filename: d.filename, deleted: !!d.deletedAt, size: d.data.length, sha256: hex(sha(d.data)) })),
    },
    negative,
    // Validly sealed snapshots whose manifest disagrees with the key file (section 5).
    negativeSnapshots: [['other-vault', { vaultID: otherVault }, 'wrongVault'], ['other-epoch', { epoch: 1 }, 'wrongEpoch'],
      ['other-generation', { generation: 1 }, 'wrongGeneration']].map(([name, change, expect]) => {
      const manifestObject = object({ type: 3, vaultID: v.vaultID, objectID: hex(fixed(`manifest/${name}`, 16)), epoch: 0,
        epochKey: v.epochKey, plaintext: utf8(JSON.stringify({ ...JSON.parse(v.manifest), ...change })) });
      return { name: `manifest-${name}`, bytes: hex(snapshot(v.keyFile, manifestObject)), expect };
    }),
  };
}

// Not under `node --test`, which runs every file in test/: the vectors must not rewrite themselves there.
if (process.argv[1] === fileURLToPath(import.meta.url) && !process.env.NODE_TEST_CONTEXT) {
  const dir = new URL('../../../docs/format-vectors/', import.meta.url);
  mkdirSync(dir, { recursive: true });
  writeFileSync(new URL('v1.json', dir), JSON.stringify(build(), null, 1) + '\n');
}
