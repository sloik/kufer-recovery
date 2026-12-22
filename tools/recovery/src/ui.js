// The page. Text from a backup reaches the DOM through textContent only.
import { fill } from './i18n.js';

export function start(connect) {
  const $ = (id) => document.getElementById(id);
  let lang = /^pl\b/i.test(navigator.language || '') ? 'pl' : 'en';
  const t = (key, values) => fill(lang, key, values);
  const state = { engine: connect(), summary: null, unlocked: null, listing: null, view: null, message: null, status: null, busy: false };

  const el = (tag, props = {}, ...children) => {
    const node = document.createElement(tag);
    Object.assign(node, props);
    node.append(...children.filter((c) => c !== null && c !== undefined && c !== false));
    return node;
  };
  const day = (s) => (Number.isFinite(s) && Math.abs(s) < 1e11 ? new Date(s * 1000).toLocaleString(lang, { dateStyle: 'medium', timeStyle: 'short' }) : '?');
  const bytes = (n) => {
    if (!Number.isFinite(n)) return '?';
    const i = n < 1024 ? 0 : Math.min(3, Math.floor(Math.log(n) / Math.log(1024)));
    return `${(n / 1024 ** i).toLocaleString(lang, { maximumFractionDigits: i ? 1 : 0 })} ${['B', 'KB', 'MB', 'GB'][i]}`;
  };
  const why = (kind) => t(`r_${kind}`);

  function setStatus(key, values, progress) {
    state.status = key ? { key, values, progress } : null;
    const box = $('status');
    box.hidden = !key;
    $('status-text').textContent = key ? t(key, values) : '';
    const bar = $('progress');
    bar.hidden = progress === undefined;
    if (progress !== undefined) bar.value = progress;
  }

  function onProgress({ stage, done, total }) {
    const key = { scan: 'scanning', key: 'key', read: 'reading', decrypt: 'decrypting', zip: 'zipping' }[stage];
    setStatus(key, { done, total }, total ? done / total : undefined);
  }

  async function run(job) {
    if (state.busy) return;
    state.busy = true;
    document.body.classList.add('busy');
    for (const b of document.querySelectorAll('button, input, select')) b.disabled = true;
    try {
      await job(await state.engine);
    } catch (e) {
      say(() => [e.kind === 'zipTooBig' ? why(e.kind) : t('failed', { why: e.kind ? why(e.kind) : e.message })], 'bad');
    } finally {
      state.busy = false;
      document.body.classList.remove('busy');
      setStatus(null);
      for (const b of document.querySelectorAll('button, input, select')) b.disabled = false;
    }
  }

  /** A message is a function so that it can be drawn again in the other language. */
  function say(lines, tone = 'info', where = 'message') {
    state.message = lines ? { lines, tone, where } : null;
    for (const id of ['message', 'code-message']) {
      const box = $(id);
      const here = lines && id === where;
      box.hidden = !here;
      box.className = `note ${here ? tone : ''}`;
      box.replaceChildren(...(here ? lines().map((s) => el('p', { textContent: s })) : []));
      if (here) box.scrollIntoView({ block: 'nearest' });
    }
  }

  function download(name, blob) {
    const url = URL.createObjectURL(blob);
    const a = el('a', { href: url, download: name });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 600000);
  }

  // ---- step 1 ----

  const load = (files) => run(async (engine) => {
    if (!files.length) return;
    Object.assign(state, { summary: null, unlocked: null, listing: null, view: null });
    say(null);
    drawAll();
    setStatus('scanning');
    state.summary = await engine.call('scan', [files], onProgress);
    if (!state.summary.groups.length) say(() => [t('nothing')], 'bad');
    drawAll();
  });

  const fromInput = (input) => Array.from(input.files, (f) => ({ path: f.webkitRelativePath || f.name, blob: f }));

  async function walk(entry, path, out) {
    if (entry.isFile) {
      out.push({ path: path + entry.name, blob: await new Promise((ok, no) => entry.file(ok, no)) });
    } else {
      const reader = entry.createReader();
      // readEntries returns at most 100 at a time; an empty batch means the end.
      for (;;) {
        const batch = await new Promise((ok, no) => reader.readEntries(ok, no));
        if (!batch.length) break;
        for (const child of batch) await walk(child, `${path}${entry.name}/`, out);
      }
    }
  }

  async function dropped(data) {
    const entries = Array.from(data.items || [], (i) => i.webkitGetAsEntry?.()).filter(Boolean);
    const plain = Array.from(data.files, (f) => ({ path: f.name, blob: f }));
    if (!entries.some((e) => e.isDirectory)) return load(plain);
    const out = [];
    try {
      for (const entry of entries) await walk(entry, '', out);
    } catch (e) {
      return say(() => [t('failed', { why: e.message || e.name })], 'bad');
    }
    return load(out);
  }

  // ---- step 2 ----

  const group = () => state.summary?.groups[Number($('group').value) || 0];

  function drawCode() {
    const groups = state.summary?.groups ?? [];
    $('code-step').hidden = !groups.length;
    if (!groups.length) return;
    const chosen = Number($('group').value) || 0;
    $('group').replaceChildren(...groups.map((g, i) => el('option', {
      value: String(i),
      textContent: `${t('card', { label: g.label || '?' })}: ${t('madeOn', { date: day(g.createdAt) })}, ${t('saved', { n: g.snapshots })}`,
    })));
    $('group').value = String(chosen < groups.length ? chosen : 0);
    const generated = group().credential === 'generated';
    $('code-label').textContent = t(generated ? 'words' : 'passphrase');
    $('code-hint').textContent = t(generated ? 'wordsHint' : 'passphraseHint');
  }

  const unlock = () => run(async (engine) => {
    const hidden = $('hide').checked;
    say(null);
    setStatus('key', {}, 0);
    await new Promise((ok) => setTimeout(ok, 30));
    const result = await engine.call('unlock', [group().id, $('code').value], onProgress);
    Object.assign(state, { unlocked: null, listing: null, view: null });
    if (result.status === 'badWords') {
      say(() => [
        ...(result.count !== 6 ? [t('wordCount', { n: result.count })] : []),
        ...result.unknown.map((u) => (hidden ? t('unknownHidden', u)
          : `${t('unknownWord', u)}${u.near.length ? ` ${t('near', { list: u.near.join(', ') })}` : ''}`)),
      ], 'bad', 'code-message');
    } else if (result.status === 'badCharacter') {
      say(() => [hidden ? t('badCharacterHidden') : t('badCharacter', { c: result.character })], 'bad', 'code-message');
    } else if (result.status === 'notOpened') {
      say(() => [t('notOpened')], 'bad', 'code-message');
    } else {
      $('code').value = '';
      state.unlocked = result;
      await list(engine, result.suggested);
    }
    drawAll();
  });

  async function list(engine, view) {
    state.view = view;
    state.listing = await engine.call('documents', [view], onProgress);
  }

  // ---- step 3 ----

  const saveOne = (d) => run(async (engine) => {
    say(null);
    try {
      const { name, blob } = await engine.call('extract', [d.id], onProgress);
      download(name, blob);
      say(() => [t('done', { n: 1 })]);
    } catch (e) {
      if (!e.kind) throw e;
      say(() => [t('cannot', { why: `${d.title || d.filename}: ${why(e.kind)}` })], 'bad');
    }
  });

  const saveAll = (ids, name) => run(async (engine) => {
    say(null);
    const { blob, saved, failed } = await engine.call('saveAll', [ids], onProgress);
    download(name, blob);
    say(() => [failed.length
      ? t('partly', { n: saved, m: failed.length, list: failed.map((f) => `${f.title} (${why(f.reason)})`).join('; ') })
      : t('done', { n: saved })], failed.length ? 'bad' : 'info');
  });

  function table(documents) {
    const rows = documents.map((d) => {
      const button = el('button', { type: 'button', textContent: t('save'), onclick: () => saveOne(d) });
      button.setAttribute('aria-label', `${t('save')}: ${d.title || d.filename}`);
      return el('li', {},
        el('div', { className: 'what' },
          el('strong', { textContent: d.title || d.filename || '?' }),
          el('span', { textContent: [d.category, bytes(d.size), day(d.modifiedAt ?? d.importedAt)].filter(Boolean).join(' · ') }),
          d.reason ? el('span', { className: 'bad-text', textContent: t('cannot', { why: why(d.reason) }) }) : null),
        d.reason ? null : button);
    });
    return el('ul', { className: 'documents' }, ...rows);
  }

  function drawDocuments() {
    const { unlocked, listing } = state;
    $('documents-step').hidden = !unlocked;
    const box = $('documents');
    box.replaceChildren();
    if (!unlocked) return;
    const options = unlocked.snapshots.map((s) => el('option', {
      value: String(s.id),
      textContent: `${t('versionLine', { sequence: s.sequence, date: day(s.createdAt), n: s.documents })}${s.missing ? ` ${t('versionMissing', { n: s.missing })}` : ''}`,
    }));
    options.push(el('option', { value: 'salvage', textContent: t('salvage') }));
    $('view').replaceChildren(...options);
    $('view').value = String(state.view);
    if (!listing) return;
    if (listing.incomplete) {
      box.append(el('div', { className: 'note bad' }, el('p', { textContent: t('incomplete') }),
        state.view === 'salvage' ? el('p', { textContent: t('salvageNote') }) : null));
    }
    const current = listing.documents.filter((d) => !d.deletedAt);
    const deleted = listing.documents.filter((d) => d.deletedAt);
    const all = (list, key, name) => {
      const ids = list.filter((d) => !d.reason).map((d) => d.id);
      return ids.length ? el('button', { type: 'button', className: 'primary', textContent: t(key, { n: ids.length }), onclick: () => saveAll(ids, name) }) : null;
    };
    box.append(...[
      all(current, 'saveAll', 'kufer-documents.zip'),
      current.length ? table(current) : el('p', { textContent: t('none') }),
      deleted.length ? el('h3', { textContent: t('deletedTitle') }) : null,
      deleted.length ? all(deleted, 'saveAllDeleted', 'kufer-recently-deleted.zip') : null,
      deleted.length ? table(deleted) : null,
    ].filter(Boolean));
  }

  function drawProblems() {
    const found = state.listing?.problems ?? state.unlocked?.problems ?? state.summary?.problems ?? [];
    const lines = [
      ...found.map((p) => `${t(`p_${p.code}`)}: ${p.name}${p.kind ? ` (${why(p.kind)})` : ''}`),
      ...(state.listing?.unreadable ?? []).map((u) => `${u.title}: ${why(u.reason)}`),
    ];
    $('problems').hidden = !lines.length;
    $('problem-list').replaceChildren(...lines.map((s) => el('li', { textContent: s })));
  }

  function drawAll() {
    document.documentElement.lang = lang;
    for (const node of document.querySelectorAll('[data-t]')) node.textContent = t(node.dataset.t);
    for (const b of document.querySelectorAll('[data-lang]')) b.setAttribute('aria-pressed', String(b.dataset.lang === lang));
    $('found').textContent = state.summary?.groups.length ? t('found', { n: state.summary.objects + state.summary.snapshots }) : '';
    drawCode();
    drawDocuments();
    drawProblems();
    if (state.message) say(state.message.lines, state.message.tone, state.message.where);
    if (state.status) setStatus(state.status.key, state.status.values, state.status.progress);
    if (state.busy) for (const b of document.querySelectorAll('button, input, select')) b.disabled = true;
  }

  for (const b of document.querySelectorAll('[data-lang]')) b.onclick = () => { lang = b.dataset.lang; drawAll(); };
  $('pick-file').onclick = () => $('file').click();
  $('pick-folder').onclick = () => $('folder').click();
  for (const id of ['file', 'folder']) $(id).onchange = (e) => { const files = fromInput(e.target); e.target.value = ''; load(files); };
  for (const type of ['dragover', 'drop']) {
    window.addEventListener(type, (e) => {
      e.preventDefault();
      if (type === 'drop' && !state.busy) dropped(e.dataTransfer);
    });
  }
  $('group').onchange = () => { say(null); drawCode(); };
  $('hide').onchange = () => { $('code').type = $('hide').checked ? 'password' : 'text'; };
  $('unlock').onclick = unlock;
  $('code').onkeydown = (e) => { if (e.key === 'Enter') unlock(); };
  $('view').onchange = () => run(async (engine) => {
    say(null);
    const v = $('view').value;
    await list(engine, v === 'salvage' ? v : Number(v));
    drawAll();
  });
  $('again').onclick = () => location.reload();
  drawAll();
}
