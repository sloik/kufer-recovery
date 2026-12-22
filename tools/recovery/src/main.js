// The one script of the page. The same text is started again as a Worker from a Blob.
import { Engine } from './recover.js';
import { makeList } from './format.js';
import { WORDS } from './words.js';
import { start } from './ui.js';

const newEngine = () => new Engine(Object.fromEntries(Object.entries(WORDS).map(([id, text]) => [id, makeList(text)])));
const source = typeof document === 'undefined' ? '' : document.currentScript.textContent;

function serve(port) {
  const engine = newEngine();
  port.onmessage = async ({ data: { id, method, args } }) => {
    try {
      const progress = (p) => port.postMessage({ id, progress: p });
      port.postMessage({ id, result: await engine[method](...args, progress) });
    } catch (e) {
      port.postMessage({ id, error: { kind: e.kind, message: e.message } });
    }
  };
  port.postMessage({ ready: true });
}

const direct = () => {
  const engine = newEngine();
  return { mode: 'main', call: async (method, args, progress) => engine[method](...args, progress) };
};

function connect() {
  return new Promise((resolve) => {
    let worker;
    const fallBack = () => { clearTimeout(timer); worker?.terminate(); resolve(mark(direct())); };
    const mark = (engine) => { document.documentElement.dataset.engine = engine.mode; return engine; };
    const timer = setTimeout(fallBack, 15000);
    try {
      worker = new Worker(URL.createObjectURL(new Blob([source], { type: 'text/javascript' })));
    } catch {
      return fallBack();
    }
    const waiting = new Map();
    let next = 0;
    worker.onerror = fallBack;
    worker.onmessage = ({ data }) => {
      if (data.ready) {
        clearTimeout(timer);
        worker.onerror = (e) => { for (const w of waiting.values()) w.no(new Error(e.message || 'worker stopped')); waiting.clear(); };
        return resolve(mark({
          mode: 'worker',
          call: (method, args, progress) => new Promise((ok, no) => {
            waiting.set(++next, { ok, no, progress });
            worker.postMessage({ id: next, method, args });
          }),
        }));
      }
      const w = waiting.get(data.id);
      if (!w) return;
      if (data.progress) return w.progress?.(data.progress);
      waiting.delete(data.id);
      if (data.error) w.no(Object.assign(new Error(data.error.message), { kind: data.error.kind }));
      else w.ok(data.result);
    };
  });
}

if (typeof document === 'undefined') serve(self);
else start(connect);
