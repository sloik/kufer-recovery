// node tools/recovery/build.mjs  ->  dist/kufer-recovery.html, same input, same bytes. No packages.
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { posix } from 'node:path';
import { fileURLToPath } from 'node:url';
import { listTexts } from './lists-node.js';

const read = (path) => readFileSync(new URL(path, import.meta.url), 'utf8');

export const MODULES = [
  ...['utils', '_u64', '_md', '_blake', 'blake2', 'argon2', 'hmac', 'hkdf', 'sha2'].map((n) => `vendor/noble-hashes/${n}.js`),
  ...['utils', '_polyval', 'aes'].map((n) => `vendor/noble-ciphers/${n}.js`),
  ...['format', 'zip', 'recover', 'words', 'i18n', 'ui', 'main'].map((n) => `src/${n}.js`),
];

/** Each module becomes its own function scope; anything this cannot rewrite stops the build. */
export function bundle(sources) {
  const exported = new Map();
  const out = ["'use strict';", 'const __m = {};'];
  for (const [path, source] of sources) {
    const names = [];
    let code = source.replace(/^import\s*\{([^}]*)\}\s*from\s*'([^']+)';/gm, (_, list, from) => {
      const target = posix.join(posix.dirname(path), from);
      const bound = list.split(',').map((s) => s.trim()).filter(Boolean).map((s) => s.split(/\s+as\s+/));
      for (const [name] of bound) {
        if (!exported.get(target)?.includes(name)) throw new Error(`${path}: ${target} does not export ${name}`);
      }
      return `const { ${bound.map(([name, as]) => (as ? `${name}: ${as}` : name)).join(', ')} } = __m['${target}'];`;
    });
    code = code.replace(/^export\s+((?:async\s+)?function\*?|const|let|class)\s+([A-Za-z_$][\w$]*)/gm, (_, kind, name) => {
      names.push([name, name]);
      return `${kind} ${name}`;
    });
    code = code.replace(/^export\s*\{([^}]*)\};?/gm, (_, list) => {
      for (const item of list.split(',').map((s) => s.trim()).filter(Boolean)) {
        const [name, as] = item.split(/\s+as\s+/);
        names.push([as ?? name, name]);
      }
      return '';
    });
    code = code.replace(/^import\s*\*\s*as\s+([\w$]+)\s+from\s*'([^']+)';/gm, (_, as, from) => {
      const target = posix.join(posix.dirname(path), from);
      if (!exported.has(target)) throw new Error(`${path}: ${target} is not bundled before it`);
      return `const ${as} = __m['${target}'];`;
    });
    if (/^\s*(import|export)\b/m.test(code)) throw new Error(`${path}: an import or export could not be bundled`);
    exported.set(path, names.map(([as]) => as));
    out.push(`__m['${path}'] = (() => {`, code.trimEnd(), `return { ${names.map(([as, name]) => (as === name ? as : `${as}: ${name}`)).join(', ')} };`, '})();');
  }
  return out.join('\n') + '\n';
}

const cspHash = (text) => `'sha256-${createHash('sha256').update(text, 'utf8').digest('base64')}'`;

/** The text the word lists' licences require on this page, taken from the record so the two cannot drift. */
export function notices(provenance) {
  const attribution = provenance.split('## Attribution')[1]?.split('\n').filter((l) => l.startsWith('>'))
    .map((l) => l.replace(/^> ?/, '').replace(/\*\*/g, '')).join('\n');
  const sgjp = provenance.split('### SGJP notice')[1]?.match(/```text\n([\s\S]*?)```/)?.[1];
  if (!attribution || !sgjp) throw new Error('word list attribution not found');
  // Single line breaks in the record are only wrapping.
  return `${attribution.replace(/([^\n])\n(?!\n)/g, '$1 ')}\n\nSGJP\n\n${sgjp.trim()}`;
}

const escapeHTML = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;');

export function build() {
  const words = `export const WORDS = ${JSON.stringify(listTexts())};\n`;
  const licences = ['noble-hashes', 'noble-ciphers']
    .map((n) => `/*! ${n}\n${read(`vendor/${n}/LICENSE`).trim()}\n*/`).join('\n');
  const script = `\n${licences}\n${bundle(MODULES.map((path) => [path, path === 'src/words.js' ? words : read(path)]))}`.replace(/\r\n/g, '\n');
  const style = `\n${read('src/style.css')}`;
  if (/<\/script|<!--/i.test(script) || /<\/style/i.test(style)) throw new Error('inlined text would end its own element');
  const csp = `default-src 'none'; script-src ${cspHash(script)}; style-src ${cspHash(style)}; worker-src blob:; base-uri 'none'; form-action 'none'`;
  const parts = { CSP: csp, STYLE: style, SCRIPT: script, NOTICES: escapeHTML(notices(read('../../docs/legal/wordlist-provenance.md'))) };
  return { html: read('src/page.html').replace(/\{\{(CSP|STYLE|SCRIPT|NOTICES)\}\}/g, (_, k) => parts[k]), script };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { html } = build();
  mkdirSync(new URL('dist/', import.meta.url), { recursive: true });
  writeFileSync(new URL('dist/kufer-recovery.html', import.meta.url), html);
  console.log(`${createHash('sha256').update(html).digest('hex')}  dist/kufer-recovery.html (${Buffer.byteLength(html)} bytes)`);
}
