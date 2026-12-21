import {pathToFileURL} from 'node:url';

const root = process.argv[2];
const events = [];
let reduced = false;
const mediaListeners = [];
const store = new Map();
globalThis.localStorage = {
  getItem: key => store.has(key) ? store.get(key) : null,
  setItem: (key, value) => { store.set(key, String(value)); },
  removeItem: key => { store.delete(key); },
};
globalThis.matchMedia = () => ({
  get matches() { return reduced; },
  addEventListener: (name, fn) => mediaListeners.push(fn),
});
globalThis.CustomEvent = class {
  constructor(type, init) { this.type = type; this.detail = init?.detail ?? null; }
};
globalThis.window = {
  addEventListener: () => {},
  dispatchEvent: event => { events.push(event); return true; },
};
globalThis.document = {documentElement: {dataset: {}}};
const url = suffix => pathToFileURL(root + '/app/static/ui/' + suffix).href;
const settings = await import(url('shared/settings-preferences.mjs'));
const before = settings.motionReduced();
reduced = true;
for (const listener of mediaListeners) listener();
const out = {
  before,
  afterChange: settings.motionReduced(),
  eventKeys: events.map(event => event.detail?.key),
  dataset: document.documentElement.dataset.motion,
};
console.log(JSON.stringify(out));
