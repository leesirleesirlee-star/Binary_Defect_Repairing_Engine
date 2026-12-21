import {pathToFileURL} from 'node:url';

const root = process.argv[2];
const events = [];
const store = new Map();
globalThis.localStorage = {
  getItem: key => store.has(key) ? store.get(key) : null,
  setItem: (key, value) => { store.set(key, String(value)); },
  removeItem: key => { store.delete(key); },
};
const mediaListeners = [];
globalThis.matchMedia = () => ({
  matches: false,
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
const keys = await import(url('chat/composer-keys.mjs'));
const scroll = await import(url('chat/scroll-follow.mjs'));
const out = {};
out.defaults = settings.getSettings();
out.initialMotionReduced = settings.motionReduced();
settings.setSetting('motion', 'reduce');
out.reduceMotion = settings.motionReduced();
out.datasetMotion = document.documentElement.dataset.motion;
settings.setSetting('density', 'compact');
out.datasetDensity = document.documentElement.dataset.density;
settings.setSetting('fontSize', 'large');
out.datasetFont = document.documentElement.dataset.fontSize;
settings.setSetting('timestamps', false);
out.datasetTimestamps = document.documentElement.dataset.timestamps;
settings.setSetting('enterToSend', false);
out.enterSetting = settings.getSetting('enterToSend');
out.invalidRejected = [
  settings.setSetting('density', 'huge'),
  settings.getSetting('density'),
];
out.importInvalid = settings.importSettings({density: 'huge', enterToSend: 'yes'});
out.importMixed = settings.importSettings({
  density: 'comfortable',
  autoScroll: false,
  bogus: true,
});
out.afterImport = {
  density: settings.getSetting('density'),
  autoScroll: settings.getSetting('autoScroll'),
  bogus: settings.getSetting('bogus') ?? null,
};
out.exported = settings.getSettings();
out.eventKeys = events.map(event => event.detail?.key ?? null);
settings.resetSettings();
out.afterReset = settings.getSettings();
settings.setSetting('motion', 'system');
out.settingChanged = events.length;
const e = (patch = {}) => ({
  key: 'Enter',
  shiftKey: false,
  ctrlKey: false,
  metaKey: false,
  altKey: false,
  isComposing: false,
  keyCode: 13,
  repeat: false,
  ...patch,
});
out.enterTrue = {
  plain: keys.shouldSubmitOnEnter(e(), true),
  shift: keys.shouldSubmitOnEnter(e({shiftKey: true}), true),
  ctrl: keys.shouldSubmitOnEnter(e({ctrlKey: true}), true),
  composing: keys.shouldSubmitOnEnter(e({isComposing: true}), true),
  repeat: keys.shouldSubmitOnEnter(e({repeat: true}), true),
  notEnter: keys.shouldSubmitOnEnter(e({key: 'a'}), true),
};
out.enterFalse = {
  plain: keys.shouldSubmitOnEnter(e(), false),
  ctrl: keys.shouldSubmitOnEnter(e({ctrlKey: true}), false),
  meta: keys.shouldSubmitOnEnter(e({metaKey: true}), false),
  shift: keys.shouldSubmitOnEnter(e({shiftKey: true}), false),
  ctrlShift: keys.shouldSubmitOnEnter(e({ctrlKey: true, shiftKey: true}), false),
};
out.scroll = {
  near: scroll.isNearBottom({scrollTop: 500, scrollHeight: 1000, clientHeight: 460}),
  far: scroll.isNearBottom({scrollTop: 200, scrollHeight: 1000, clientHeight: 460}),
  follow: scroll.shouldFollowUpdate({scrollTop: 500, scrollHeight: 1000, clientHeight: 460}, true),
  off: scroll.shouldFollowUpdate({scrollTop: 500, scrollHeight: 1000, clientHeight: 460}, false),
  reading: scroll.shouldFollowUpdate({scrollTop: 100, scrollHeight: 1000, clientHeight: 460}, true),
};
console.log(JSON.stringify(out));
