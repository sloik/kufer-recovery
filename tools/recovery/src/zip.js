// Uncompressed ZIP (APPNOTE 4.3), no ZIP64: enough for a document folder and readable everywhere.
import { KuferError, concat, ascii } from './format.js';

const TABLE = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});

export function crc32(bytes, crc = 0) {
  let c = ~crc;
  for (let i = 0; i < bytes.length; i++) c = TABLE[(c ^ bytes[i]) & 255] ^ (c >>> 8);
  return ~c >>> 0;
}

export const LIMIT = 0xffffffff;
const le16 = (n) => [n & 255, (n >>> 8) & 255];
const le32 = (n) => [n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255];

function dosTime(date) {
  const year = Math.min(2107, Math.max(1980, date.getFullYear()));
  return [...le16((date.getHours() << 11) | (date.getMinutes() << 5) | (date.getSeconds() >> 1)),
    ...le16(((year - 1980) << 9) | ((date.getMonth() + 1) << 5) | date.getDate())];
}

/** entries: [{name, blob, crc, date}] */
export function zip(entries) {
  if (entries.length > 0xfffe) throw new KuferError('zipTooBig');
  const parts = [];
  const central = [];
  let offset = 0;
  for (const { name, blob, crc, date = new Date() } of entries) {
    const n = ascii(name);
    if (offset + blob.size + 30 + n.length > LIMIT) throw new KuferError('zipTooBig');
    // flag 0x0800: names are UTF-8
    const common = [...le16(20), ...le16(0x0800), ...le16(0), ...dosTime(date), ...le32(crc), ...le32(blob.size), ...le32(blob.size), ...le16(n.length), ...le16(0)];
    parts.push(concat([0x50, 0x4b, 3, 4], common, n), blob);
    central.push(concat([0x50, 0x4b, 1, 2], le16(20), common, le16(0), le16(0), le16(0), le32(0), le32(offset), n));
    offset += 30 + n.length + blob.size;
  }
  const size = central.reduce((s, c) => s + c.length, 0);
  if (offset + size > LIMIT) throw new KuferError('zipTooBig');
  const end = concat([0x50, 0x4b, 5, 6], le16(0), le16(0), le16(entries.length), le16(entries.length), le32(size), le32(offset), le16(0));
  return new Blob([...parts, ...central, end], { type: 'application/zip' });
}

const RESERVED = /^(con|prn|aux|nul|com\d|lpt\d)(\.|$)/i;

/** A name that is safe to create on Windows, macOS and Linux and cannot leave its folder. */
export function safeName(raw, fallback = 'document') {
  let name = String(raw ?? '').normalize('NFC')
    .replace(/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/gu, '')
    .replace(/[<>:"/\\|?*]/g, '_')
    .replace(/^[.\s]+|[.\s]+$/g, '');
  if (!name) name = fallback;
  if (RESERVED.test(name)) name = `_${name}`;
  // Most file systems allow 255 bytes; leave room for " (2)".
  const dot = name.lastIndexOf('.');
  let ext = dot > 0 && name.length - dot <= 12 ? name.slice(dot) : '';
  const stem = [...name.slice(0, name.length - ext.length)];
  while (ascii(stem.join('') + ext).length > 180 && stem.length) stem.pop();
  return stem.join('') + ext;
}

export function uniqueName(name, taken) {
  const dot = name.lastIndexOf('.');
  const [stem, ext] = dot > 0 ? [name.slice(0, dot), name.slice(dot)] : [name, ''];
  let out = name;
  for (let i = 2; taken.has(out.toLowerCase()); i++) out = `${stem} (${i})${ext}`;
  taken.add(out.toLowerCase());
  return out;
}

export function csv(rows) {
  const cell = (v) => {
    let s = String(v ?? '');
    // A spreadsheet would run a cell that starts like a formula.
    if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
    return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  return ascii('\uFEFF' + rows.map((r) => r.map(cell).join(',')).join('\r\n') + '\r\n');
}
