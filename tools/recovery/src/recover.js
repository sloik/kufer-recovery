// Everything the page does with a backup, without the page. Runs in a Worker, on the main thread, or in node.
import * as F from './format.js';
import { crc32, csv, safeName, uniqueName, zip, LIMIT } from './zip.js';
import { sha256 } from '../vendor/noble-hashes/sha2.js';

const { KuferError, hex } = F;
const WINDOW = 4 * 1048576;

/** Offsets of an ASCII magic anywhere in a blob: used only when an archive is damaged. */
async function find(blob, magic) {
  const found = [];
  for (let from = 0; from < blob.size; from += WINDOW) {
    const bytes = await F.readBytes(blob, from, from + WINDOW + magic.length - 1);
    for (let i = bytes.indexOf(magic.charCodeAt(0)); i >= 0 && i < WINDOW; i = bytes.indexOf(magic.charCodeAt(0), i + 1)) {
      if (F.hasMagic(bytes, magic, i)) found.push(from + i);
    }
  }
  return found;
}

const groupID = (header, salt) => `${header.vaultID}/${header.epoch}/${hex(salt)}`;

export class Engine {
  constructor(lists) {
    this.lists = lists;
    this.reset();
  }

  reset() {
    this.groups = new Map();
    this.snapshots = [];
    this.objects = new Map();
    this.problems = [];
    this.seen = new Set();
    this.session = null;
  }

  problem(code, name, kind = '') {
    if (!this.problems.some((p) => p.code === code && p.name === name && p.kind === kind)) this.problems.push({ code, name, kind });
  }

  addKey(bytes, name) {
    try {
      const key = F.parseKeyFile(bytes);
      const id = groupID(key.header, key.salt);
      if (!this.groups.has(id)) this.groups.set(id, { id, key });
      return this.groups.get(id);
    } catch (e) {
      this.problem('keyFile', name, e.kind);
      return null;
    }
  }

  async addObject(blob, name, fallbackID) {
    let header = null;
    let error = '';
    try {
      header = F.parseObjectHeader(await F.readBytes(blob, 0, F.OBJECT_HEADER));
      if (blob.size !== F.objectLength(header)) error = 'length';
    } catch (e) {
      error = e.kind || 'unreadable';
    }
    if (error) this.problem('object', name, error);
    const id = header?.objectID ?? fallbackID;
    if (!id) return !error;
    if (!this.objects.has(id)) this.objects.set(id, []);
    this.objects.get(id).push({ blob, name, header, error });
    return !error;
  }

  async addSnapshot(blob, name) {
    try {
      const digest = hex(sha256(await F.readBytes(blob)));
      if (this.seen.has(digest)) return true;
      const { keyFile, manifest } = await F.splitSnapshot(blob);
      const group = this.addKey(keyFile, name);
      const header = F.parseObjectHeader(await F.readBytes(manifest, 0, F.OBJECT_HEADER));
      this.seen.add(digest);
      this.snapshots.push({ name, manifest, header, group: group?.id ?? null });
      return true;
    } catch (e) {
      this.problem('snapshot', name, e.kind);
      return false;
    }
  }

  async addArchive(blob, name) {
    let whole = false;
    try {
      const parts = await F.splitArchive(blob);
      whole = await this.addSnapshot(parts.snapshot, name) && parts.complete;
      for (const [i, part] of parts.objects.entries()) whole = await this.addObject(part, `${name} #${i + 1}`) && whole;
      if (!parts.complete) this.problem('archiveCut', name);
    } catch (e) {
      this.problem('archive', name, e.kind);
    }
    if (whole) return;
    // Section 8: every object authenticates by itself, so anything that can still be located may be tried.
    for (const at of await find(blob, 'KUFERKEY')) {
      const head = await F.readBytes(blob, at, at + 14);
      const n = head.length === 14 ? F.readU32(head, 10) : Infinity;
      if (n <= 65536) this.addKey(await F.readBytes(blob, at, at + 106 + n), name);
    }
    for (const at of await find(blob, 'KUFEROBJ')) {
      try {
        const header = F.parseObjectHeader(await F.readBytes(blob, at, at + F.OBJECT_HEADER));
        const part = blob.slice(at, at + F.objectLength(header));
        if (part.size !== F.objectLength(header)) continue;
        // A list of documents whose snapshot could not be delimited is still a list of documents.
        if (header.type !== F.TYPE.manifest) await this.addObject(part, `${name} @${at}`);
        else if (!this.snapshots.some((s) => s.header.objectID === header.objectID)) {
          this.snapshots.push({ name: `${name} @${at}`, manifest: part, header, group: null });
        }
      } catch (e) {
        this.problem('object', `${name} @${at}`, e.kind);
      }
    }
  }

  /** files: [{path, blob}] */
  async scan(files, progress = () => {}) {
    this.reset();
    let done = 0;
    for (const { path, blob } of files) {
      progress({ stage: 'scan', done: ++done, total: files.length });
      const name = path.split('/').pop();
      if (name.endsWith('.icloud')) { this.problem('iCloud', path); continue; }
      try {
        const head = await F.readBytes(blob, 0, 12);
        if (F.hasMagic(head, 'KUFERARC') || name.endsWith('.kufer')) await this.addArchive(blob, path);
        else if (F.hasMagic(head, 'KUFERKEY', 4) || name.endsWith('.kufersnapshot')) await this.addSnapshot(blob, path);
        else if (F.hasMagic(head, 'KUFEROBJ') || name.endsWith('.kuferobject')) {
          await this.addObject(blob, path, name.match(/^([0-9a-f]{32})\.kuferobject$/)?.[1]);
        }
      } catch (e) {
        this.problem('file', path, e.kind || 'unreadable');
      }
    }
    return this.summary();
  }

  summary() {
    const groups = [...this.groups.values()].map(({ id, key: { header } }) => ({
      id, vaultID: header.vaultID, label: String(header.label ?? ''), credential: header.credential, wordlist: header.wordlist,
      generation: header.generation, createdAt: header.createdAt, snapshots: this.snapshots.filter((s) => s.group === id).length,
    }));
    groups.sort((a, b) => (b.createdAt ?? 0) - (a.createdAt ?? 0) || b.generation - a.generation);
    return { groups, problems: [...this.problems], snapshots: this.snapshots.length, objects: this.objects.size };
  }

  words(listID, text) {
    return F.matchWords(text, this.lists[listID]);
  }

  async unlock(id, text, progress = () => {}) {
    this.session = null;
    const group = this.groups.get(id);
    const { header, salt } = group.key;
    let input;
    try {
      if (header.credential === 'generated') {
        const match = this.words(header.wordlist, text);
        if (match.count !== 6 || match.unknown.length) return { status: 'badWords', count: match.count, unknown: match.unknown };
        input = F.generatedInput(header.wordlist, match.indices);
      } else {
        input = F.customInput(text);
      }
    } catch (e) {
      // Only the word path can get here.
      if (e.kind === 'badCharacter') return { status: 'badCharacter', character: e.message.split(': ')[1] ?? '' };
      throw e;
    }
    const stretched = F.stretch(input, salt, (p) => progress({ stage: 'key', done: Math.floor(p * 100), total: 100 }));
    let epochKey;
    try { epochKey = F.openKeyFile(group.key, stretched); } catch { return { status: 'notOpened' }; }

    const views = [];
    for (const s of this.snapshots) {
      if (s.header.vaultID !== header.vaultID || s.header.epoch !== header.epoch) continue;
      try {
        const chunks = [];
        await F.decryptObject(s.manifest, epochKey, { vaultID: header.vaultID, epoch: header.epoch, type: F.TYPE.manifest }, (c) => chunks.push(c));
        const manifest = F.parseManifest(F.concat(...chunks));
        if (manifest.vaultID !== header.vaultID) throw new KuferError('wrongVault');
        if (manifest.epoch !== header.epoch) throw new KuferError('wrongEpoch');
        if (manifest.generation !== header.generation) throw new KuferError('wrongGeneration');
        const documents = manifest.documents.filter((d) => d && typeof d === 'object');
        const missing = documents.filter((d) => !this.candidates(d.object, header).length).length;
        views.push({ name: s.name, manifest, documents, missing });
      } catch (e) {
        this.problem('manifest', s.name, e.kind || 'unreadable');
      }
    }
    views.sort((a, b) => b.manifest.sequence - a.manifest.sequence || (b.manifest.createdAt ?? 0) - (a.manifest.createdAt ?? 0));
    this.session = { header, epochKey, views, current: null };
    return {
      status: 'open',
      snapshots: views.map((v, i) => ({
        id: i, name: v.name, sequence: v.manifest.sequence, createdAt: v.manifest.createdAt, label: String(header.label ?? ''),
        documents: v.documents.filter((d) => !d.deletedAt).length, deleted: v.documents.filter((d) => d.deletedAt).length, missing: v.missing,
      })),
      // The newest complete one; else the newest readable; else whatever opens by itself.
      suggested: views.length ? Math.max(0, views.findIndex((v) => !v.missing)) : 'salvage',
      problems: [...this.problems],
    };
  }

  candidates(objectID, header) {
    return (this.objects.get(objectID) ?? []).filter((o) =>
      !o.error && o.header.vaultID === header.vaultID && o.header.epoch === header.epoch && o.header.type === F.TYPE.document);
  }

  /** Decrypts a whole document object. Nothing is returned unless every chunk authenticated. */
  async open(candidate, onChunk = () => {}) {
    const { header, epochKey } = this.session;
    let head = new Uint8Array(0);
    let meta = null;
    let parts = [];
    let crc = 0;
    const take = (bytes) => { crc = crc32(bytes, crc); parts.push(new Blob([bytes])); };
    const result = await F.decryptObject(candidate.blob, epochKey, { vaultID: header.vaultID, epoch: header.epoch, type: F.TYPE.document },
      (chunk, i, count) => {
        onChunk(i, count);
        if (meta) return take(chunk);
        head = F.concat(head, chunk);
        if (head.length < 4) return;
        const n = F.readU32(head, 0);
        if (n > F.META_LIMIT || n > candidate.header.plaintextLength - 4) throw new KuferError('malformed', 'metadata length');
        if (head.length < 4 + n) return;
        meta = F.parseJSON(head.subarray(4, 4 + n));
        take(head.subarray(4 + n));
        head = null;
      });
    if (!meta) throw new KuferError('malformed', 'no metadata');
    const blob = new Blob(parts, { type: 'application/octet-stream' });
    parts = null;
    return { blob, meta, crc, sha256: result.sha256, header: result.header };
  }

  async documents(view, progress = () => {}) {
    const session = this.session;
    const list = [];
    const unreadable = [];
    if (view === 'salvage') {
      const all = [...this.objects.values()].flat().filter((o) =>
        !o.error && o.header.type === F.TYPE.document && o.header.vaultID === session.header.vaultID && o.header.epoch === session.header.epoch);
      const best = new Map();
      for (const [n, candidate] of all.entries()) {
        progress({ stage: 'read', done: n + 1, total: all.length });
        try {
          const { blob, meta, header } = await this.open(candidate);
          const key = String(meta.id ?? header.objectID);
          if (best.has(key) && best.get(key).revision >= header.revision) continue;
          best.set(key, {
            revision: header.revision, candidates: [candidate], title: String(meta.title ?? ''), filename: String(meta.filename ?? ''),
            category: '', size: blob.size, importedAt: meta.importedAt, modifiedAt: null, deletedAt: null, tags: [], notes: '',
          });
        } catch (e) {
          unreadable.push({ title: candidate.name, reason: e.kind || 'unreadable' });
        }
      }
      list.push(...best.values());
    } else {
      const { manifest, documents } = session.views[view];
      const categories = new Map((Array.isArray(manifest.categories) ? manifest.categories : []).map((c) => [c?.id, c?.name]));
      for (const d of documents) {
        list.push({
          candidates: this.candidates(d.object, session.header), object: d.object, objectSHA256: d.objectSHA256,
          title: String(d.title ?? ''), filename: String(d.filename ?? ''), category: String(categories.get(d.category) ?? d.category ?? ''),
          size: d.size, importedAt: d.importedAt, modifiedAt: d.modifiedAt, deletedAt: d.deletedAt ?? null,
          tags: Array.isArray(d.tags) ? d.tags.map(String) : [], notes: String(d.notes ?? ''),
        });
      }
    }
    const missing = list.filter((d) => !d.candidates.length).length;
    session.current = list.map((d, id) => ({
      ...d, id, reason: d.candidates.length ? '' : (this.objects.has(d.object) ? 'damaged' : 'missing'),
    }));
    // A salvage result is never complete: it has no list of what should be there.
    const incomplete = view === 'salvage' || missing > 0 || unreadable.length > 0 || this.problems.length > 0;
    return { documents: session.current.map(({ candidates, object, objectSHA256, ...d }) => d), unreadable, incomplete, problems: [...this.problems] };
  }

  async extractOne(d, progress) {
    let failure = new KuferError(d.reason || 'missing');
    for (const candidate of d.candidates) {
      try {
        const out = await this.open(candidate, progress);
        if (d.object && out.header.objectID !== d.object) throw new KuferError('otherVersion');
        if (d.objectSHA256 && out.sha256 !== d.objectSHA256) throw new KuferError('otherVersion');
        return out;
      } catch (e) {
        failure = e.kind ? e : new KuferError('unreadable', e.message);
      }
    }
    throw failure;
  }

  fileName(d) {
    return safeName(d.filename || d.title, 'document');
  }

  async extract(id, progress = () => {}) {
    const d = this.session.current[id];
    const { blob } = await this.extractOne(d, (done, total) => progress({ stage: 'decrypt', done, total }));
    return { name: this.fileName(d), blob };
  }

  /** ids: the documents to put in the ZIP. */
  async saveAll(ids, progress = () => {}) {
    const chosen = ids.map((i) => this.session.current[i]);
    if (chosen.reduce((s, d) => s + (Number(d.size) || 0), 0) > LIMIT) throw new KuferError('zipTooBig');
    const taken = new Set(['kufer-contents.csv']);
    const entries = [];
    const failed = [];
    const rows = [['file', 'title', 'category', 'tags', 'notes', 'size', 'imported', 'modified', 'deleted', 'status']];
    const date = (s) => (Number.isFinite(s) && Math.abs(s) < 1e11 ? new Date(s * 1000).toISOString() : '');
    for (const [n, d] of chosen.entries()) {
      progress({ stage: 'zip', done: n + 1, total: chosen.length });
      let file = '';
      let size = d.size;
      let status = 'saved';
      try {
        const { blob, crc } = await this.extractOne(d);
        file = uniqueName(this.fileName(d), taken);
        size = blob.size;
        entries.push({ name: file, blob, crc, date: new Date((d.modifiedAt ?? d.importedAt ?? 0) * 1000 || Date.now()) });
      } catch (e) {
        status = `NOT SAVED (${e.kind})`;
        failed.push({ title: d.title || d.filename, reason: e.kind });
      }
      rows.push([file, d.title, d.category, d.tags.join('; '), d.notes, size, date(d.importedAt), date(d.modifiedAt), date(d.deletedAt), status]);
    }
    const table = csv(rows);
    entries.push({ name: 'kufer-contents.csv', blob: new Blob([table]), crc: crc32(table) });
    return { blob: zip(entries), saved: entries.length - 1, failed };
  }
}
