// docs/format.md, version 1. Written from the document alone.
import { argon2id } from '../vendor/noble-hashes/argon2.js';
import { hkdf } from '../vendor/noble-hashes/hkdf.js';
import { sha256 } from '../vendor/noble-hashes/sha2.js';
import { gcm } from '../vendor/noble-ciphers/aes.js';

export const CHUNK = 1048576;
export const META_LIMIT = 1048576;
export const TAG = 16;
export const OBJECT_HEADER = 95;
export const KDF = { name: 'argon2id', version: 19, memoryKiB: 65536, iterations: 3, lanes: 4 };
export const TYPE = { document: 1, index: 2, manifest: 3, text: 4, draft: 5 };

export class KuferError extends Error {
  constructor(kind, detail = '') { super(detail ? `${kind}: ${detail}` : kind); this.kind = kind; }
}

const utf8 = new TextEncoder();
export const ascii = (s) => utf8.encode(s);
export const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
export function unhex(s) {
  if (typeof s !== 'string' || s.length % 2 || !/^[0-9a-f]*$/.test(s)) throw new KuferError('malformed', 'hex');
  return Uint8Array.from({ length: s.length / 2 }, (_, i) => parseInt(s.substr(2 * i, 2), 16));
}
export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}
export const readU16 = (b, at) => (b[at] << 8) | b[at + 1];
export const readU32 = (b, at) => ((b[at] << 24) | (b[at + 1] << 16) | (b[at + 2] << 8) | b[at + 3]) >>> 0;
export function readU64(b, at) {
  const n = readU32(b, at) * 2 ** 32 + readU32(b, at + 4);
  if (!Number.isSafeInteger(n)) throw new KuferError('malformed', 'length too large');
  return n;
}
export const hasMagic = (b, magic, at = 0) => b.length >= at + magic.length && [...magic].every((c, i) => b[at + i] === c.charCodeAt(0));
export const readBytes = async (blob, from = 0, to = blob.size) => new Uint8Array(await blob.slice(from, to).arrayBuffer());
export function parseJSON(bytes) {
  let value;
  try { value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)); } catch { throw new KuferError('malformed', 'JSON'); }
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new KuferError('malformed', 'JSON');
  return value;
}

export const derive = (ikm, salt, info) => hkdf(sha256, ikm, salt, ascii(info), 32);

export function gcmOpen(key, nonce, sealed, aad) {
  try { return gcm(key, nonce, aad).decrypt(sealed); } catch { throw new KuferError('authentication'); }
}

// ---- Codes (section 1) ----

const POLISH = { 'ą': 'a', 'ć': 'c', 'ę': 'e', 'ł': 'l', 'ń': 'n', 'ó': 'o', 'ś': 's', 'ź': 'z', 'ż': 'z' };
const FOLD = new Map();
for (let c = 97; c <= 122; c++) {
  const s = String.fromCharCode(c);
  FOLD.set(s, s);
  FOLD.set(s.toUpperCase(), s);
}
for (const [from, to] of Object.entries(POLISH)) { FOLD.set(from, to); FOLD.set(from.toUpperCase(), to); }
const SEPARATOR = /^[\t\n\r\p{Zs}\p{Pd}\u2212,;.]$/u;
const MARKS = new Set(['\u0301', '\u0328', '\u0307']);

export function splitWords(input) {
  const words = [];
  let word = '';
  let afterLetter = false;
  for (const ch of input) {
    const letter = FOLD.get(ch);
    if (letter) { word += letter; afterLetter = true; continue; }
    if (MARKS.has(ch) && afterLetter) { afterLetter = false; continue; }
    if (!SEPARATOR.test(ch)) throw new KuferError('badCharacter', ch);
    if (word) words.push(word);
    word = '';
    afterLetter = false;
  }
  if (word) words.push(word);
  return words;
}

export const foldWord = (w) => splitWords(w).join('');

export function makeList(text) {
  const words = text.split('\n').map((w) => w.replace(/\r$/, ''));
  if (words[words.length - 1] === '') words.pop();
  const folded = words.map(foldWord);
  const index = new Map(folded.map((w, i) => [w, i]));
  if (index.size !== words.length) throw new KuferError('malformed', 'word list is not unique after folding');
  return { words, folded, index };
}

function distance(a, b) {
  let before = null;
  let prev = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const row = [i];
    for (let j = 1; j <= b.length; j++) {
      let d = Math.min(prev[j] + 1, row[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      if (before && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d = Math.min(d, before[j - 2] + 1);
      row.push(d);
    }
    before = prev;
    prev = row;
  }
  return prev[b.length];
}

export function nearWords(word, list, max = 3) {
  return list.folded
    .map((w, i) => [Math.abs(w.length - word.length) > 2 ? 9 : distance(word, w), i])
    .filter(([d]) => d <= 2)
    .sort((a, b) => a[0] - b[0] || a[1] - b[1])
    .slice(0, max)
    .map(([, i]) => list.words[i]);
}

export function matchWords(input, list) {
  const words = splitWords(input);
  const unknown = [];
  const indices = words.map((w, position) => {
    const i = list.index.get(w);
    if (i === undefined) unknown.push({ position: position + 1, word: w, near: nearWords(w, list) });
    return i;
  });
  return { count: words.length, unknown, indices };
}

export function generatedInput(listID, indices) {
  return concat(ascii(listID), [0], ...indices.map((i) => [i >> 8, i & 255]));
}

// A reader only normalises. Refusing what the app would not accept today could lock someone out of an old backup.
export const normalisePassphrase = (s) => s.replace(/\p{Zs}/gu, ' ').normalize('NFC');

export const customInput = (s) => concat(ascii('B108-PW-1'), [0], utf8.encode(normalisePassphrase(s)));

// ---- Key derivation and key file (sections 2 and 3) ----

export function stretch(input, salt, onProgress) {
  const options = { t: KDF.iterations, p: KDF.lanes, m: KDF.memoryKiB, version: KDF.version, dkLen: 32, onProgress };
  try { return argon2id(input, salt, options); } catch (e) {
    if (e instanceof RangeError || /memory|allocation/i.test(e.message)) throw new KuferError('outOfMemory', e.message);
    throw e;
  }
}

export const wrappingKey = (stretched) => derive(stretched, new Uint8Array(0), 'kufer/v1/wrap');

const isID = (s) => typeof s === 'string' && /^[0-9a-f]{32}$/.test(s);
const isUInt = (n) => Number.isInteger(n) && n >= 0 && n <= 0xffffffff;

export function parseKeyFile(bytes) {
  if (!hasMagic(bytes, 'KUFERKEY')) throw new KuferError('notKufer');
  if (bytes.length < 14) throw new KuferError('damaged', 'key file too short');
  if (readU16(bytes, 8) !== 1) throw new KuferError('unsupportedVersion');
  const headerLength = readU32(bytes, 10);
  if (headerLength > 65536 || bytes.length !== 14 + headerLength + 12 + 48 + 32) throw new KuferError('damaged', 'key file length');
  const end = bytes.length - 32;
  if (hex(sha256(bytes.subarray(0, end))) !== hex(bytes.subarray(end))) throw new KuferError('damaged', 'key file checksum');
  const header = parseJSON(bytes.subarray(14, 14 + headerLength));
  const { kdf } = header;
  if (!kdf || Object.entries(KDF).some(([k, v]) => kdf[k] !== v) || !/^[0-9a-f]{32}$/.test(kdf.salt)) throw new KuferError('unsupportedKDF');
  if (!isID(header.vaultID) || !isUInt(header.epoch) || !isUInt(header.generation)) throw new KuferError('malformed', 'key file header');
  if (header.credential !== 'generated' && header.credential !== 'custom') throw new KuferError('malformed', 'credential');
  if (header.credential === 'generated' && header.wordlist !== 'B108-EN-1' && header.wordlist !== 'B108-PL-1') throw new KuferError('malformed', 'word list');
  const at = 14 + headerLength;
  return { header, salt: unhex(kdf.salt), aad: bytes.slice(0, at), nonce: bytes.slice(at, at + 12), sealed: bytes.slice(at + 12, end) };
}

export const openKeyFile = (key, stretched) => gcmOpen(wrappingKey(stretched), key.nonce, key.sealed, key.aad);

// ---- Object file (section 4) ----

export function parseObjectHeader(bytes) {
  if (!hasMagic(bytes, 'KUFEROBJ')) throw new KuferError('notKufer');
  if (bytes.length < OBJECT_HEADER) throw new KuferError('length', 'object header truncated');
  if (readU16(bytes, 8) !== 1) throw new KuferError('unsupportedVersion');
  const h = {
    type: bytes[10], vaultID: hex(bytes.subarray(11, 27)), objectID: hex(bytes.subarray(27, 43)), epoch: readU32(bytes, 43),
    revision: readU32(bytes, 47), salt: bytes.slice(51, 83), chunkSize: readU32(bytes, 83), plaintextLength: readU64(bytes, 87),
    raw: bytes.slice(0, OBJECT_HEADER),
  };
  if (h.type < 1 || h.type > 5) throw new KuferError('malformed', 'object type');
  if (h.chunkSize !== CHUNK) throw new KuferError('malformed', 'chunk size');
  return h;
}

export const chunkCount = (h) => Math.max(1, Math.ceil(h.plaintextLength / CHUNK));
export const objectLength = (h) => OBJECT_HEADER + h.plaintextLength + TAG * chunkCount(h);

export function chunkNonce(i, last) {
  return Uint8Array.of(0, 0, 0, 0, 0, 0, 0, i >>> 24, (i >>> 16) & 255, (i >>> 8) & 255, i & 255, last ? 1 : 0);
}

/**
 * Decrypts one object, chunk by chunk. `sink` receives plaintext before the later chunks are checked,
 * so the caller must throw away everything it collected if this function throws.
 */
export async function decryptObject(blob, epochKey, expect, sink) {
  const h = parseObjectHeader(await readBytes(blob, 0, OBJECT_HEADER));
  if (h.vaultID !== expect.vaultID) throw new KuferError('wrongVault');
  if (h.epoch !== expect.epoch) throw new KuferError('wrongEpoch');
  if (expect.type && h.type !== expect.type) throw new KuferError('wrongType');
  if (blob.size !== objectLength(h)) throw new KuferError('length');
  const key = derive(epochKey, h.salt, 'kufer/v1/object');
  const hash = sha256.create().update(h.raw);
  const count = chunkCount(h);
  let at = OBJECT_HEADER;
  for (let i = 0; i < count; i++) {
    const last = i === count - 1;
    const size = (last ? h.plaintextLength - i * CHUNK : CHUNK) + TAG;
    const sealed = await readBytes(blob, at, at + size);
    at += size;
    hash.update(sealed);
    await sink(gcmOpen(key, chunkNonce(i, last), sealed, h.raw), i + 1, count);
  }
  return { header: h, sha256: hex(hash.digest()) };
}

// ---- Snapshot and archive (sections 5 and 7) ----

export async function splitSnapshot(blob) {
  const head = await readBytes(blob, 0, 4);
  if (head.length < 4) throw new KuferError('length', 'snapshot truncated');
  const n = readU32(head, 0);
  if (n > 65536 + 106 || 4 + n > blob.size) throw new KuferError('damaged', 'key file length');
  return { keyFile: await readBytes(blob, 4, 4 + n), manifest: blob.slice(4 + n) };
}

/** Calls nothing on failure: returns what could be delimited and whether the archive is whole. */
export async function splitArchive(blob) {
  const out = { snapshot: null, objects: [], complete: false };
  const head = await readBytes(blob, 0, 18);
  if (!hasMagic(head, 'KUFERARC')) throw new KuferError('notKufer');
  if (head.length < 18) throw new KuferError('length', 'archive truncated');
  if (readU16(head, 8) !== 1) throw new KuferError('unsupportedVersion');
  let n = readU64(head, 10);
  let at = 18;
  out.snapshot = blob.slice(at, at + n);
  at += n;
  for (;;) {
    const length = await readBytes(blob, at, at + 8);
    if (length.length < 8) return out;
    // A damaged length ends the walk; the caller then searches for the objects.
    n = readU32(length, 0) * 2 ** 32 + readU32(length, 4);
    at += 8;
    if (n === 0) break;
    if (at + n > blob.size) { out.objects.push(blob.slice(at)); return out; }
    out.objects.push(blob.slice(at, at + n));
    at += n;
  }
  out.complete = at === blob.size;
  return out;
}

export function parseManifest(bytes) {
  const m = parseJSON(bytes);
  if (m.format !== 1) throw new KuferError('unsupportedVersion', 'manifest format');
  if (!isID(m.vaultID) || !isUInt(m.epoch) || !Array.isArray(m.documents) || !Number.isSafeInteger(m.sequence)) throw new KuferError('malformed', 'manifest');
  return m;
}
