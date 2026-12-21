// Default Chat entry for the general S1 workflow. It keeps the old Chat
// implementation pattern: rail, conversation column with composer, and an
// execution/details pane on the right. General S1's four stages replace the
// old v1–v4 cards in that right pane; the legacy engine is never loaded here.
import {el} from '../shared/dom.mjs?v=20261120au';
import {icon} from '../shared/icons.mjs?v=20261213a-mc10';
import {getTheme, setTheme} from '../shared/theme.mjs?v=20261120au';
import {saveLanguage, takeDraft} from '../shared/handoff.mjs?v=20261120au';
import {LANGUAGE_CODES, isLanguage} from '../shared/languages.mjs?v=20261120au';
import {applySettings, getSetting, motionReduced} from '../shared/settings-preferences.mjs?v=20261125c';
import {
  mountWorkspace, openWorkspaceJob, resetWorkspace,
} from '../workspaces/workspaces.mjs?v=20261220d';
import {label} from './chat-copy.mjs?v=20261213a-mc10';
import {openModel, openSettings} from './chat-dialogs.mjs?v=20261213a-mc10';
import {appMark} from './chat-nav.mjs?v=20261213a-mc10';
import {shouldSubmitOnEnter} from './composer-keys.mjs?v=20261221a';
import {shouldFollowUpdate} from './scroll-follow.mjs?v=20261221a';
import {createMessageIdFactory, messageRenderSignature, planTranscriptRows} from './transcript-store.mjs?v=20261221a';

const app = document.getElementById('app');
const params = new URLSearchParams(location.search);
const requestedJob = params.get('job');
const handoffDraft = takeDraft();
const storedLanguage = (() => {
  try { return localStorage.getItem('binaryrepair.chat.language'); } catch { return null; }
})();
let locale = LANGUAGE_CODES.includes(storedLanguage) ? storedLanguage : 'zh-Hans';
const isChinese = () => locale === 'zh-Hans' || locale === 'zh-Hant';
const text = (zh, en) => isChinese() ? zh : en;
const t = (key, count) => label(locale, key, count);
let model = 'default';
try { model = localStorage.getItem('binaryrepair.chat.model') || 'default'; } catch { /* default */ }

document.documentElement.lang = locale;
document.title = 'BinaryRepair · ' + text('通用修复', 'General repair');
getTheme();
applySettings();

let csrf = '';
let workspace = null;
let chat = [];
let lastJobId = null;
let lastLifecycle = null;
let waitingReply = false;
let binaryFile = null;
let caseFiles = [];
let contractFile = null;
let busy = false;
const nextMessageId = createMessageIdFactory('msg');
const transcriptNodes = new Map();

function preference(key, value) {
  if (key === 'theme') { setTheme(value); return; }
  if (key === 'model') {
    model = value;
    try { localStorage.setItem('binaryrepair.chat.model', value); } catch { /* retain for this tab */ }
  }
  if (key === 'language') {
    if (!isLanguage(value)) return;
    saveLanguage(value);
    if (value === locale) return;
    locale = value;
    try { localStorage.setItem('binaryrepair.chat.language', value); } catch { /* storage is optional */ }
    /* Rebuild every static label, placeholder and aria-label from the shared
     * language catalogue; the current job stays in the URL across the reload. */
    window.location.reload();
  }
}

function errorText(error) {
  const detail = error?.detail;
  return (detail && (detail.code || detail.error || detail.message)) || error?.message || String(error);
}

async function apiFetch(path, options = {}) {
  const headers = {'x-csrf-token': csrf, ...(options.headers || {})};
  let body = options.body;
  if (body !== undefined && typeof body !== 'string') {
    headers['content-type'] = 'application/json';
    body = JSON.stringify(body);
  }
  const response = await fetch(path, {credentials: 'same-origin', cache: 'no-store', ...options, headers, body});
  let payload = null;
  try { payload = await response.json(); } catch { payload = null; }
  if (!response.ok) {
    const error = new Error('http_' + response.status);
    error.status = response.status;
    error.detail = payload?.detail ?? payload;
    throw error;
  }
  return payload;
}

function fileBase64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result).split(',')[1] || '');
    reader.onerror = () => reject(reader.error || new Error('file_read_failed'));
    reader.readAsDataURL(file);
  });
}

// ---------------------------------------------------------------------------
// Sidebar rail — same classes and spring behaviour as the old conversation UI.
// ---------------------------------------------------------------------------
const status = el('span', {class: 'general-connection', 'data-state': 'checking', role: 'status'},
  el('span', {class: 'general-dot', 'aria-hidden': 'true'}),
  el('span', {class: 'general-connection-text'}, text('正在检查连接…', 'Checking connections…')));

const railButton = (title, glyph, onclick, extraClass = '') => el('button', {
  type: 'button', class: 'control nav-control ' + extraClass, title, 'aria-label': title, onclick,
}, icon(glyph, 17), el('span', {}, title));

const railLink = (title, glyph, href, extraClass = '') => el('a', {
  class: 'control nav-control ' + extraClass, href, title, 'aria-label': title,
}, icon(glyph, 17), el('span', {}, title));

const headerMark = appMark('brand-icon');
const headerLogo = el('button', {
  type: 'button', class: 'control general-header-logo', 'aria-controls': 'general-rail',
  'aria-expanded': 'false', 'aria-label': text('展开侧栏', 'Open sidebar'),
  title: text('展开侧栏', 'Open sidebar'),
}, headerMark);
const railMark = appMark('brand-icon');
const railLogo = el('button', {
  type: 'button', class: 'brand-home general-rail-brand',
  'aria-label': text('收起侧栏', 'Collapse sidebar'),
  title: text('收起侧栏', 'Collapse sidebar'),
}, railMark, el('strong', {}, 'BinaryRepair'));

const RAIL_EASE = 'cubic-bezier(.32, .72, 0, 1)';
const RAIL_MS = 200;
const RAIL_PUSH_OPEN_MS = 460;
const RAIL_PUSH_CLOSE_MS = 420;
const SUMMARY_MS = 440;
const SUMMARY_FADE_MS = 220;
let railOpen = false;
let railMotion = null;
let railFinish = null;
let logoMotion = null;
let logoGhost = null;
let railToken = 0;
let rail = null;
let shell = null;
let summaryTransition = null;
let summaryFades = [];
let summaryToggleBusy = false;
const overlayQuery = window.matchMedia ? window.matchMedia('(max-width: 1279px)') : null;
const railIsOverlay = () => Boolean(overlayQuery && overlayQuery.matches);
let railModal = false;
let railTrigger = null;

function cancelLogoFlight() {
  if (logoMotion) {
    logoMotion.onfinish = null;
    logoMotion.oncancel = null;
    logoMotion.cancel();
  }
  logoMotion = null;
  if (logoGhost) logoGhost.remove();
  logoGhost = null;
}

function cancelRailMotion() {
  if (!railMotion) return;
  const motion = railMotion;
  railMotion = null;
  railFinish = null;
  motion.onfinish = null;
  motion.oncancel = null;
  motion.cancel();
}

/* If the user asks for reduced motion while an animation is in flight, jump
 * to the already-decided final state instead of letting the motion finish. */
function settleRailMotion() {
  if (!railMotion) return;
  const finish = railFinish;
  cancelRailMotion();
  if (finish) finish();
}

function cancelSummaryMotion() {
  for (const motion of summaryFades) {
    motion.onfinish = null;
    motion.oncancel = null;
    try { motion.cancel(); } catch { /* already settled */ }
  }
  summaryFades = [];
  if (!summaryTransition) return;
  const transition = summaryTransition;
  summaryTransition = null;
  for (const motion of transition.motions) {
    motion.onfinish = null;
    motion.oncancel = null;
    try { motion.cancel(); } catch { /* already settled */ }
  }
  transition.shell?.classList.remove('summary-transitioning');
  summaryToggleBusy = false;
}

/* The rail is its own paint layer: only translateX and opacity are animated.
 * On desktop it is pushed into a static column; below 1280px it slides in as
 * an overlay drawer and never changes the chat column width. */
function railOffTransform() {
  return railIsOverlay() ? 'translate3d(-100%, 0, 0)' : 'translate3d(-0.75rem, 0, 0)';
}
function setRailModal(active) {
  railModal = Boolean(active);
  const content = main && main.closest ? main.closest('#conversation') : null;
  if (railModal) {
    rail.setAttribute('role', 'dialog');
    rail.setAttribute('aria-modal', 'true');
    if (main) main.inert = true;
    if (content) content.inert = true;
  } else {
    rail.removeAttribute('role');
    rail.removeAttribute('aria-modal');
    if (main) main.inert = false;
    if (content) content.inert = false;
  }
}
function animateRail(opening, token) {
  if (!rail || !rail.animate) return null;
  const off = railOffTransform();
  const from = opening
    ? {opacity: 0, transform: off}
    : {opacity: 1, transform: 'translate3d(0, 0, 0)'};
  const to = opening
    ? {opacity: 1, transform: 'translate3d(0, 0, 0)'}
    : {opacity: 0, transform: off};
  return rail.animate([from, to], {duration: RAIL_MS, easing: RAIL_EASE, fill: 'both'});
}

function flyLogoRect(from, to, token, duration) {
  if (motionReduced() || !from.width || !to.width) return;
  const ghost = el('div', {class: 'general-logo-fly', 'aria-hidden': 'true'}, appMark('brand-icon'));
  ghost.style.left = from.left + 'px';
  ghost.style.top = from.top + 'px';
  ghost.style.width = from.width + 'px';
  ghost.style.height = from.height + 'px';
  document.body.append(ghost);
  logoGhost = ghost;
  const dx = to.left - from.left + (to.width - from.width) / 2;
  const dy = to.top - from.top + (to.height - from.height) / 2;
  logoMotion = ghost.animate([
    {transform: 'translate3d(0, 0, 0) scale(1)', opacity: 1},
    {transform: `translate3d(${dx}px, ${dy}px, 0) scale(${to.width / from.width}, ${to.height / from.height})`, opacity: 1},
  ], {duration, easing: RAIL_EASE, fill: 'both'});
  /* Keep the landed ghost in place until the rail motion also finishes, so
   * the hand-off to the real rail logo is atomic (no one-frame logo gap). */
  logoMotion.onfinish = () => {
    if (token !== railToken) return;
    logoMotion = null;
  };
  logoMotion.oncancel = () => ghost.remove();
}

function openRail() {
  if (railOpen) return;
  railOpen = true;
  railTrigger = document.activeElement && document.activeElement !== document.body
    ? document.activeElement : headerLogo;
  const overlay = railIsOverlay();
  const token = ++railToken;
  cancelLogoFlight();
  cancelRailMotion();
  shell.classList.remove('rail-closing', 'rail-logo-pending');
  const fromRect = headerMark.getBoundingClientRect();
  const fromCols = overlay ? '' : getComputedStyle(shell).gridTemplateColumns;
  headerLogo.setAttribute('aria-expanded', 'true');
  rail.inert = overlay ? false : true;
  if (overlay) rail.removeAttribute('aria-hidden');
  else rail.setAttribute('aria-hidden', 'true');
  shell.classList.add('rail-open');
  setRailModal(overlay);
  const toRect = railMark.getBoundingClientRect();
  const animateLogo = !motionReduced() && Boolean(fromRect.width && toRect.width);
  if (animateLogo) shell.classList.add('rail-logo-pending');
  const finish = () => {
    if (token !== railToken) return;
    railFinish = null;
    cancelLogoFlight();
    shell.classList.remove('rail-logo-pending', 'rail-closing');
    rail.inert = false;
    rail.removeAttribute('aria-hidden');
    try { railLogo.focus({preventScroll: true}); } catch { /* focus is best effort */ }
  };
  if (motionReduced() || !rail || !rail.animate) { finish(); return; }
  railFinish = finish;
  if (overlay) {
    /* Below 1280px the rail is a modal overlay: only transform + opacity
     * animate, and the chat column stays put. */
    if (animateLogo) flyLogoRect(fromRect, toRect, token, RAIL_MS);
    railMotion = animateRail(true, token);
  } else {
    /* Desktop keeps the final tuned choreography: the real grid track grows
     * from 0 to the rail width (revealing fixed-width content left-to-right
     * and pushing the chat column right), while the logo ghost is carried on
     * the same 460ms curve into the reserved, still-empty rail logo slot. */
    const toCols = getComputedStyle(shell).gridTemplateColumns;
    if (animateLogo) flyLogoRect(fromRect, toRect, token, RAIL_PUSH_OPEN_MS);
    railMotion = shell.animate([
      {gridTemplateColumns: fromCols},
      {gridTemplateColumns: toCols},
    ], {duration: RAIL_PUSH_OPEN_MS, easing: RAIL_EASE, fill: 'both'});
  }
  if (!railMotion) { finish(); return; }
  railMotion.onfinish = () => {
    if (token !== railToken) return;
    const done = railFinish;
    cancelRailMotion();
    if (done) done();
  };
}

function closeRail(restoreFocus = false) {
  if (!railOpen) return;
  if (!railIsOverlay() && (railMotion || logoMotion)) return;
  railOpen = false;
  const overlay = railIsOverlay();
  const wasModal = railModal;
  const token = ++railToken;
  cancelLogoFlight();
  cancelRailMotion();
  shell.classList.remove('rail-logo-pending');
  const fromRect = railMark.getBoundingClientRect();
  const fromCols = overlay ? '' : getComputedStyle(shell).gridTemplateColumns;
  rail.inert = true;
  shell.classList.add('rail-logo-pending', 'rail-closing');
  if (!overlay) shell.classList.remove('rail-open');
  const toRect = headerMark.getBoundingClientRect();
  const animateLogo = !motionReduced() && Boolean(fromRect.width && toRect.width);
  if (!animateLogo) shell.classList.remove('rail-logo-pending');
  const finish = () => {
    if (token !== railToken) return;
    railFinish = null;
    cancelLogoFlight();
    /* Remove the rail-open column and both transition markers together, so
     * the chat column reflows exactly once at the end of the exit motion. */
    shell.classList.remove('rail-open', 'rail-closing', 'rail-logo-pending');
    setRailModal(false);
    rail.inert = true;
    rail.setAttribute('aria-hidden', 'true');
    headerLogo.setAttribute('aria-expanded', 'false');
    if (restoreFocus || wasModal) {
      const target = railTrigger && railTrigger.isConnected ? railTrigger : headerLogo;
      try { target.focus({preventScroll: true}); } catch { /* focus is best effort */ }
    }
  };
  if (motionReduced() || !rail || !rail.animate) { finish(); return; }
  railFinish = finish;
  if (overlay) {
    if (animateLogo) flyLogoRect(fromRect, toRect, token, RAIL_MS);
    railMotion = animateRail(false, token);
  } else {
    const toCols = getComputedStyle(shell).gridTemplateColumns;
    if (animateLogo) flyLogoRect(fromRect, toRect, token, RAIL_PUSH_CLOSE_MS);
    railMotion = shell.animate([
      {gridTemplateColumns: fromCols},
      {gridTemplateColumns: toCols},
    ], {duration: RAIL_PUSH_CLOSE_MS, easing: RAIL_EASE, fill: 'both'});
  }
  if (!railMotion) { finish(); return; }
  railMotion.onfinish = () => {
    if (token !== railToken) return;
    const done = railFinish;
    cancelRailMotion();
    if (done) done();
  };
}

headerLogo.addEventListener('click', () => openRail());
railLogo.addEventListener('click', () => closeRail(true));
document.addEventListener('pointerdown', event => {
  if (!railOpen) return;
  if (event.target === railScrim) { closeRail(true); return; }
  if (rail.contains(event.target)) return;
  if (event.target.closest && event.target.closest('dialog, .popup')) return;
  closeRail(railIsOverlay());
}, true);
document.addEventListener('keydown', event => {
  if (event.key === 'Tab' && railOpen && railModal) {
    /* The overlay drawer is modal below 1280px: Tab stays inside it and
     * focus returns to the opener after Escape/scrim/close. */
    const focusables = [...rail.querySelectorAll('a[href], button:not([disabled])')]
      .filter(node => !node.hidden);
    if (!focusables.length) { event.preventDefault(); return; }
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    const active = document.activeElement;
    if (event.shiftKey && (active === first || !rail.contains(active))) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && (active === last || !rail.contains(active))) {
      event.preventDefault();
      first.focus();
    }
    return;
  }
  if (event.key !== 'Escape' || !railOpen) return;
  if (document.querySelector('dialog[open]')) return;
  closeRail(true);
});
if (overlayQuery && overlayQuery.addEventListener) {
  overlayQuery.addEventListener('change', () => {
    if (!railOpen) return;
    setRailModal(railIsOverlay());
  });
}

let newRepair = () => {};
let railJobList = null;
let railSignature = '';

const settingsTrigger = el('button', {
  type: 'button', class: 'control nav-control general-settings-trigger',
  'aria-haspopup': 'dialog',
  title: text('设置', 'Settings'),
  'aria-label': text('设置', 'Settings'),
}, icon('menu', 17), el('span', {}, text('设置', 'Settings')));

/* One full Settings dialog for every entry: the shared dialog already owns
 * language, theme, density, font size, motion, chat behaviour, model, data,
 * GitHub, shortcuts and about. No second preference store is created here. */
function openGeneralSettings(initialSection = 'general') {
  settingsTrigger.focus();
  openSettings({
    t, locale, theme: getTheme(), preference, getTheme,
    getModel: () => model,
    setModel: value => preference('model', value),
    clearDrafts: () => {
      input.value = '';
      paintComposer();
      try { sessionStorage.removeItem('binaryrepair.welcome.draft'); } catch { /* ignore */ }
    },
    openModel: () => openModel({t, model, preference}),
    initialSection,
  });
}

/* The bottom-left settings button opens the shared Settings dialog directly;
 * the old intermediate flyout menu duplicated entries that already live
 * inside that dialog and has been removed. */
settingsTrigger.addEventListener('click', () => openGeneralSettings('general'));

rail = el('aside', {class: 'desktop-nav glass', id: 'general-rail', 'aria-label': text('导航', 'Navigation')},
  el('div', {class: 'source-list'},
    el('header', {class: 'source-head'},
      railLogo),
    el('div', {class: 'source-actions'},
      (() => {
        const active = railButton(t('general'), 'layers', () => closeRail(true));
        active.setAttribute('aria-current', 'page');
        return active;
      })(),
      railButton(t('newRepair'), 'plus', () => { void newRepair(); closeRail(false); }, 'new-chat'),
      railLink(t('archive'), 'tasks', '/ui/'),
    ),
    el('nav', {'aria-label': text('最近通用任务', 'Recent general tasks')},
      el('div', {class: 'source-label'}, text('最近通用任务', 'Recent general tasks')),
      railJobList = el('div', {class: 'conversation-list'})),
    el('footer', {}, settingsTrigger)));
rail.inert = true;
rail.setAttribute('aria-hidden', 'true');
const railScrim = el('div', {class: 'general-rail-scrim', 'aria-hidden': 'true'});

// ---------------------------------------------------------------------------
// Conversation column: hero -> transcript -> old-style composer.
// ---------------------------------------------------------------------------
const hero = el('section', {class: 'empty-chat', id: 'general-hero'},
  appMark('hero-mark'),
  el('h2', {}, text('开始通用修复', 'Start general repair')),
  el('p', {}, text('添加 ELF、正确用例与错误用例，发送后在同一对话里查看四个阶段。', 'Attach the ELF, valid case and failing case; the four stages stay beside this conversation.')),
  el('div', {class: 'hero-actions'},
    el('button', {type: 'button', class: 'control primary hero-attach', onclick: () => binaryInput.click()},
      icon('file', 16), text('添加二进制', 'Attach binary')),
    el('button', {type: 'button', class: 'control sample', onclick: () => casesInput.click()},
      icon('file', 16), text('添加用例 JSON', 'Attach case JSON'))));

const transcript = el('div', {class: 'transcript general-transcript', role: 'log', 'aria-live': 'polite'});
const chatScroll = el('div', {class: 'chat-scroll general-scroll', tabindex: '0'}, hero, transcript);

const binaryInput = el('input', {type: 'file', hidden: true, accept: '.elf,.bin', onchange: () => {
  binaryFile = binaryInput.files[0] || null;
  binaryInput.value = '';
  paintComposer();
}});
const casesInput = el('input', {type: 'file', hidden: true, multiple: true, accept: '.json', onchange: () => {
  caseFiles = [...casesInput.files];
  casesInput.value = '';
  paintComposer();
}});
const contractInput = el('input', {type: 'file', hidden: true, accept: '.json', onchange: () => {
  contractFile = contractInput.files[0] || null;
  contractInput.value = '';
  paintComposer();
}});

const attached = el('div', {class: 'attached general-attached', hidden: true});
const feedback = el('p', {class: 'composer-feedback', role: 'status'});
const input = el('textarea', {rows: '1', maxlength: '6000', 'aria-label': text('描述漏洞或向修复助手提问', 'Describe the defect or ask the repair assistant'),
  oninput: () => paintComposer(),
  onkeydown: event => {
    if (!shouldSubmitOnEnter(event, getSetting('enterToSend'))) return;
    event.preventDefault();
    event.currentTarget.form.requestSubmit();
  }});
if (handoffDraft) input.value = handoffDraft;

const attachBinary = el('button', {type: 'button', class: 'control general-attach-option',
  onclick: () => binaryInput.click()},
  icon('plus', 15), text('二进制', 'Binary'));
const attachCases = el('button', {type: 'button', class: 'control general-attach-option',
  onclick: () => casesInput.click()},
  icon('plus', 15), text('用例', 'Cases'));
const attachContract = el('button', {type: 'button', class: 'control general-attach-option',
  title: text('修复合同 JSON（S1 策略与执行需要）', 'Repair contract JSON (required for S1 authoring and execution)'),
  onclick: () => contractInput.click()},
  icon('plus', 15), text('合同', 'Contract'));
const attachPeek = el('button', {type: 'button', class: 'general-attach-peek',
  'aria-expanded': 'false', 'aria-controls': 'general-attach-options',
  title: text('展开材料选项', 'Show attachment options')},
  icon('plus', 15), el('span', {}, text('添加材料', 'Add files')), icon('chevron', 14));
const attachOptions = el('div', {class: 'general-attach-options', id: 'general-attach-options',
  'aria-hidden': 'true'}, attachBinary, attachCases, attachContract);
attachOptions.inert = true;
const attachTray = el('div', {class: 'general-attach-tray', 'data-open': 'false'}, attachPeek, attachOptions);
let attachTrayOpen = false;
let attachTrayMotion = null;

function cancelAttachTrayMotion() {
  if (!attachTrayMotion) return;
  const motion = attachTrayMotion;
  attachTrayMotion = null;
  motion.onfinish = null;
  motion.oncancel = null;
  try { motion.cancel(); } catch { /* already settled */ }
}

function setAttachTrayOpen(next) {
  if (attachTrayOpen === next) return;
  attachTrayOpen = next;
  attachTray.dataset.open = String(next);
  attachPeek.setAttribute('aria-expanded', String(next));
  attachPeek.title = next ? text('收起材料选项', 'Hide attachment options') : text('展开材料选项', 'Show attachment options');
  attachOptions.inert = !next;
  attachOptions.setAttribute('aria-hidden', String(!next));
  cancelAttachTrayMotion();
  if (motionReduced() || !attachTray.animate) return;
  /* Spring pop: the card rises from behind the composer, overshoots slightly
   * and settles. CSS folds the options row open underneath it. */
  const motion = attachTray.animate(next ? [
    {transform: 'translate3d(0, 8px, 0) scale(.94)'},
    {transform: 'translate3d(0, -5px, 0) scale(1.025)', offset: .55},
    {transform: 'translate3d(0, 2px, 0) scale(.992)', offset: .76},
    {transform: 'translate3d(0, -1px, 0) scale(1.006)', offset: .9},
    {transform: 'translate3d(0, 0, 0) scale(1)'},
  ] : [
    {transform: 'translate3d(0, 0, 0) scale(1)'},
    {transform: 'translate3d(0, 3px, 0) scale(.985)'},
    {transform: 'translate3d(0, 0, 0) scale(1)'},
  ], {duration: next ? 560 : 260, easing: 'linear', fill: 'none'});
  attachTrayMotion = motion;
  motion.onfinish = () => { if (attachTrayMotion === motion) attachTrayMotion = null; };
  motion.oncancel = () => { if (attachTrayMotion === motion) attachTrayMotion = null; };
}

attachPeek.addEventListener('click', () => setAttachTrayOpen(!attachTrayOpen));
attachTray.addEventListener('keydown', event => {
  if (event.key !== 'Escape' || !attachTrayOpen) return;
  event.preventDefault();
  event.stopPropagation();
  setAttachTrayOpen(false);
  attachPeek.focus({preventScroll: true});
});
document.addEventListener('pointerdown', event => {
  if (!attachTrayOpen || attachTray.contains(event.target)) return;
  setAttachTrayOpen(false);
}, true);
const sendButton = el('button', {type: 'submit', class: 'control primary send-button', title: text('发送', 'Send'), 'aria-label': text('发送', 'Send')},
  icon('up', 18));
const composer = el('form', {class: 'composer', onsubmit: event => {
  event.preventDefault();
  submitComposer();
}},
  attached, input, feedback,
  el('div', {class: 'composer-tools'},
    binaryInput, casesInput, contractInput,
    el('span', {class: 'spacer'}),
    sendButton));

// ---------------------------------------------------------------------------
// Right execution pane: old Chat-style compact progress. The full four-stage
// technical record lives on its own page; this pane stays light and calm.
// ---------------------------------------------------------------------------
const workspaceRoot = el('div', {id: 'workspace-root', hidden: true});
const runSummary = el('div', {id: 'run-summary', class: 'general-run-summary', 'aria-live': 'polite'});
let summaryExpanded = false;
const summaryToggle = el('button', {type: 'button', class: 'control general-summary-toggle',
  'aria-expanded': 'false', 'aria-controls': 'run-summary', hidden: true}, text('详情', 'Details'));
function applySummaryExpanded(next) {
  summaryExpanded = next;
  renderRunSummary();
}

function summaryFade(target, frames, duration) {
  if (!target || !target.animate || motionReduced()) return;
  const motion = target.animate(frames, {duration, easing: RAIL_EASE, fill: 'both'});
  summaryFades.push(motion);
  motion.onfinish = () => {
    summaryFades = summaryFades.filter(item => item !== motion);
    motion.oncancel = null;
    motion.cancel();
  };
  motion.oncancel = () => {
    summaryFades = summaryFades.filter(item => item !== motion);
  };
}

function revealSummaryDetails() {
  if (!executionPane || motionReduced()) return;
  const fadeIn = [{opacity: 0}, {opacity: 1}];
  summaryFade(executionPane.querySelector('.execution-head .panel-heading'), fadeIn, 180);
  summaryFade(executionPane.querySelector('.general-progress-head'), fadeIn, 180);
  for (const target of executionPane.querySelectorAll(
    '.general-milestones .pipeline-where, .general-milestones .pipeline-status')) {
    summaryFade(target, fadeIn, 180);
  }
  summaryFade(runSummary.querySelector('.general-run-foot'), [
    {opacity: 0, transform: 'translate3d(0, 6px, 0)'},
    {opacity: 1, transform: 'translate3d(0, 0, 0)'},
  ], SUMMARY_FADE_MS);
}

function toggleSummaryExpanded() {
  if (summaryToggleBusy) return;
  const next = !summaryExpanded;
  const workspaceEl = executionPane.closest('.workspace');
  cancelSummaryMotion();
  if (!workspaceEl || motionReduced() || !workspaceEl.animate || !executionPane.animate) {
    applySummaryExpanded(next);
    return;
  }
  const scrollEl = executionPane.querySelector('.execution-scroll');
  const fromColumns = getComputedStyle(workspaceEl).gridTemplateColumns;
  const fromHeight = executionPane.getBoundingClientRect().height;
  const fromScrollStyle = scrollEl ? getComputedStyle(scrollEl) : null;
  if (!fromColumns || !fromHeight) {
    applySummaryExpanded(next);
    return;
  }
  summaryToggleBusy = true;
  if (shell) shell.classList.add('summary-transitioning');
  /* Render the destination first so its real tracks can be measured. The
   * workspace's grid tracks and the pane's height then grow/shrink around the
   * five nodes; because both states share the same top padding, progress-head
   * height and row height, the nodes only travel horizontally at one Y. The
   * side padding is tweened too, so the compact labels keep their full width
   * before the slide and the diagram lands at the expanded padding. */
  applySummaryExpanded(next);
  const toColumns = getComputedStyle(workspaceEl).gridTemplateColumns;
  const toHeight = executionPane.getBoundingClientRect().height;
  const toScrollStyle = scrollEl ? getComputedStyle(scrollEl) : null;
  const motions = [
    workspaceEl.animate(
      [{gridTemplateColumns: fromColumns}, {gridTemplateColumns: toColumns}],
      {duration: SUMMARY_MS, easing: RAIL_EASE, fill: 'both'}),
    executionPane.animate(
      [{height: fromHeight + 'px'}, {height: toHeight + 'px'}],
      {duration: SUMMARY_MS, easing: RAIL_EASE, fill: 'both'}),
  ];
  if (scrollEl && fromScrollStyle && toScrollStyle) {
    motions.push(scrollEl.animate([
      {paddingLeft: fromScrollStyle.paddingLeft, paddingRight: fromScrollStyle.paddingRight},
      {paddingLeft: toScrollStyle.paddingLeft, paddingRight: toScrollStyle.paddingRight},
    ], {duration: SUMMARY_MS, easing: RAIL_EASE, fill: 'both'}));
  }
  const transition = {motions, next, shell};
  summaryTransition = transition;
  Promise.all(motions.map(motion => motion.finished.catch(() => {}))).then(() => {
    if (summaryTransition !== transition) return;
    summaryTransition = null;
    for (const motion of motions) motion.cancel();
    shell?.classList.remove('summary-transitioning');
    summaryToggleBusy = false;
    if (next) revealSummaryDetails();
  });
}
summaryToggle.addEventListener('click', toggleSummaryExpanded);
window.addEventListener('binaryrepair:settings', event => {
  if (event.detail?.key !== 'motion' && event.detail?.key !== null) return;
  if (!motionReduced()) return;
  settleRailMotion();
  cancelSummaryMotion();
  cancelAttachTrayMotion();
});
const executionPane = el('aside', {class: 'execution-pane glass general-execution', 'aria-label': text('执行详情', 'Run details')},
  el('header', {class: 'execution-head'},
    el('div', {class: 'panel-heading'}, icon('terminal', 17), el('h2', {}, text('执行详情', 'Run details'))),
    summaryToggle),
  el('div', {class: 'execution-scroll', id: 'general-execution-scroll'}, runSummary, workspaceRoot));

const main = el('section', {class: 'chat-main glass'},
  el('header', {class: 'chat-header'},
    headerLogo,
    el('h1', {class: 'chat-title'}, text('通用修复', 'General repair')),
    status),
  chatScroll,
  el('footer', {class: 'composer-wrap'}, el('div', {class: 'general-composer-wrap'}, attachTray, composer)));

shell = el('div', {class: 'chat-shell general-chat'}, railScrim, rail,
  el('main', {id: 'conversation', tabindex: '-1', class: 'workspace general-workspace'}, main, executionPane));
app.replaceChildren(shell);

// ---------------------------------------------------------------------------
// Rendering helpers.
// ---------------------------------------------------------------------------
function viewExecution(view) {
  return (((view?.patch_review || {}).start || {}).execution || {});
}

function liveLifecycle(state) {
  const view = state?.view;
  if (view) return view.job_workspace?.lifecycle_state || view.job_workspace?.phase || null;
  return null;
}

function progressNarrative(state) {
  const view = state?.view || {};
  const patch = view.patch_review || {};
  const review = patch.review || {};
  const strategy = patch.strategy || {};
  const execution = viewExecution(view);
  const claim = (view.evidence_release || {}).claim || {};
  if (review.status === 'pending_review') {
    return text('AI 已经生成修复策略，正在等你人工审阅和批准。可以继续问我，或打开右侧“完整详情”操作。',
      'AI authored a repair strategy and is waiting for your review and approval. Ask me here, or open full details on the right.');
  }
  if (review.status === 'approved' && (!execution.status || execution.status === 'idle')) {
    return text('策略已通过你的批准，下一步可以打开完整详情启动执行。',
      'The strategy is approved; open full details to start execution.');
  }
  if (['queued', 'running', 'cancel_requested'].includes(execution.status)) {
    return text('执行已经开始，进度会自动更新；最终结论只以持久化的 verifier 证据为准。',
      'Execution has started and updates automatically; only persisted verifier evidence decides the final claim.');
  }
  if (execution.status === 'completed') {
    if (claim.status === 'verified') return text('执行完成，行为证明与独立合规证明均已通过，结论为已验证。', 'Execution completed with both proofs passed; the claim is verified.');
    return text('执行完成并生成了候选程序与证据。行为证明尚未运行，所以当前结论是未验证（UNVERIFIED）。',
      'Execution completed with a candidate and evidence. Behaviour proof did not run, so the current claim is UNVERIFIED.');
  }
  if (execution.status === 'failed') {
    return text('执行失败；可以在完整详情里查看失败原因和已保存的证据。', 'Execution failed; open full details to inspect the reason and saved evidence.');
  }
  if (!strategy.status || strategy.status === 'none') {
    return text('任务已通过静态准入。下一步可以在完整详情里准备并生成 AI 修复策略。',
      'The task passed static admission. Prepare and author an AI strategy in full details.');
  }
  return text(`当前阶段：${liveLifecycle(state) || '处理中'}。`, `Current stage: ${liveLifecycle(state) || 'working'}.`);
}

function milestoneModel(state) {
  const view = state.view || {};
  const job = view.job_workspace || {};
  const patch = view.patch_review || {};
  const admission = job.admission?.status;
  const strategy = patch.strategy?.status || 'none';
  const review = patch.review?.status || 'no_strategy';
  const execution = viewExecution(view);
  const claim = (view.evidence_release || {}).claim || {};
  const admissionOk = admission === 'accepted';
  const admissionBad = Boolean(job.refusal) || ['invalid', 'refused', 'unsupported'].includes(admission);
  const strategyBad = ['failed', 'invalid', 'rejected'].includes(strategy);
  const executionBad = ['failed', 'blocked', 'stale', 'timed_out'].includes(execution.status);
  const verdictBad = ['rejected', 'unsupported'].includes(claim.status);
  const verdictWarn = ['unverified', 'uncertain', 'budget_exhausted'].includes(claim.status);
  return [
    {name: text('准入', 'Admission'), where: text('静态检查', 'static check'), status: admissionOk ? 'completed' : (admissionBad ? 'failed' : 'pending'), label: admissionOk ? text('通过', 'passed') : (admissionBad ? text('未通过', 'refused') : text('待处理', 'pending'))},
    {name: text('策略', 'Strategy'), where: text('AI 编写', 'AI authoring'), status: strategy === 'authored' ? 'completed' : (strategyBad ? 'failed' : ['authoring', 'running'].includes(strategy) ? 'in_progress' : 'pending'), label: strategy === 'authored' ? text('已生成', 'authored') : (strategyBad ? text('失败', 'failed') : ['authoring', 'running'].includes(strategy) ? text('生成中', 'authoring') : text('未生成', 'pending'))},
    {name: text('审批', 'Approval'), where: text('人工', 'human'), status: ['approved'].includes(review) ? 'completed' : (review === 'revoked' ? 'failed' : (review === 'pending_review' ? 'in_progress' : 'pending')), label: ['approved'].includes(review) ? text('已批准', 'approved') : (review === 'revoked' ? text('需重审', 'revoked') : (review === 'pending_review' ? text('待审批', 'pending') : text('未开始', 'not yet')))},
    {name: text('执行', 'Execution'), where: text('本机任务', 'local job'), status: execution.status === 'completed' ? 'completed' : (executionBad ? 'failed' : (['queued', 'running', 'cancel_requested'].includes(execution.status) ? 'in_progress' : 'pending')), label: execution.status === 'completed' ? text('完成', 'done') : (executionBad ? text('失败', 'failed') : (['queued', 'running', 'cancel_requested'].includes(execution.status) ? text('运行中', 'running') : text('未开始', 'not started')))},
    {name: text('证据', 'Evidence'), where: text('行为 + 合规', 'behaviour + compliance'), status: claim.status === 'verified' ? 'completed' : (verdictBad ? 'failed' : (['unverified', 'uncertain', 'budget_exhausted'].includes(claim.status) ? 'completed' : 'pending')), tone: verdictWarn ? 'warn' : '', label: claim.status === 'verified' ? text('已验证', 'verified') : (verdictBad ? text('未通过', 'rejected') : (claim.status === 'unverified' ? text('未验证', 'unverified') : (claim.status === 'uncertain' ? text('不确定', 'uncertain') : (claim.status === 'budget_exhausted' ? text('预算耗尽', 'budget exhausted') : text('未运行', 'not run')))))},
  ];
}

function renderRunSummary() {
  if (!workspace?.taskId) {
    summaryToggle.hidden = true;
    summaryToggle.setAttribute('aria-expanded', 'false');
    runSummary.dataset.expanded = 'false';
    executionPane.classList.remove('summary-collapsed');
    if (shell) shell.classList.remove('summary-collapsed');
    runSummary.replaceChildren(el('div', {class: 'general-run-empty'},
      icon('terminal', 20),
      el('p', {}, text('选择或新建一个通用任务后，这里显示当前步骤。', 'Pick or start a general task to see its current steps here.'))));
    return;
  }
  if (!workspace.view) {
    summaryToggle.hidden = true;
    executionPane.classList.toggle('summary-collapsed', !summaryExpanded);
    if (shell) shell.classList.toggle('summary-collapsed', !summaryExpanded);
    runSummary.replaceChildren(el('div', {class: 'general-run-empty'}, el('p', {}, text('正在读取任务状态…', 'Loading task state…'))));
    return;
  }
  const view = workspace.view;
  const stages = milestoneModel(workspace);
  const patch = view.patch_review || {};
  const strategy = patch.strategy || {};
  const review = patch.review || {};
  const execution = viewExecution(view);
  const proofs = (view.evidence_release || {}).proofs || {};
  const claim = (view.evidence_release || {}).claim || {};
  const candidate = patch.candidate || {};
  const provenance = strategy.artifact?.provenance || {};
  const shortHash = value => value ? String(value).slice(0, 12) + '…' : '—';
  const notes = [el('p', {class: 'general-run-next'}, progressNarrative(workspace))];
  if (candidate.available) {
    notes.push(el('p', {class: 'general-run-candidate'}, text('候选程序已生成 · ', 'Candidate generated · ') + String(candidate.sha256 || '').slice(0, 12) + '…'));
  }
  if (claim.status === 'unverified') notes.push(el('p', {class: 'general-run-caveat'}, text('未验证 ≠ 修复失败；只是缺少真实 guest 的行为证明。', 'UNVERIFIED is not a failed repair; it means real guest behaviour evidence is missing.')));
  const reviewer = review.approval?.reviewer_label || review.approval?.approver || '—';
  const facts = [
    [text('AI 模型', 'Model'), provenance.model || provenance.provider_response_model || '—'],
    [text('策略 SHA', 'Strategy SHA'), shortHash(strategy.descriptor?.sha256)],
    [text('审批', 'Approval'), review.approved ? reviewer + ' · ' + (review.approval?.approved_at || '') : (review.status || '—')],
    [text('运行', 'Run'), (execution.status || 'idle') + (execution.run_id ? ' · ' + shortHash(execution.run_id) : '')],
    [text('行为证明', 'Behaviour proof'), proofs.behaviour?.status || 'not_run'],
    [text('合规检查', 'Compliance'), proofs.compliance?.status || 'not_run'],
    [text('候选 SHA', 'Candidate SHA'), candidate.available ? shortHash(candidate.sha256) : '—'],
  ];
  summaryToggle.hidden = false;
  summaryToggle.textContent = summaryExpanded ? text('收起', 'Collapse') : text('详情', 'Details');
  summaryToggle.setAttribute('aria-expanded', String(summaryExpanded));
  summaryToggle.setAttribute('aria-label', summaryExpanded ? text('收起执行详情', 'Collapse run details') : text('展开执行详情', 'Expand run details'));
  runSummary.dataset.expanded = String(summaryExpanded);
  executionPane.classList.toggle('summary-collapsed', !summaryExpanded);
  if (shell) shell.classList.toggle('summary-collapsed', !summaryExpanded);
  const completedCount = stages.filter(stage => stage.status === 'completed' && !stage.tone).length;
  const children = [
    el('section', {class: 'general-progress-card'},
      el('header', {class: 'general-progress-head'},
        el('span', {class: 'general-progress-title'}, text('修复进度', 'Repair progress')),
        el('span', {class: 'general-progress-count'}, completedCount + ' / ' + stages.length)),
      el('div', {class: 'general-milestones'}, ...stages.map((stage, index) => {
        const previous = index > 0 ? stages[index - 1] : null;
        const linkState = !previous ? 'pending'
          : (previous.status === 'completed' && !previous.tone ? 'done' : 'pending');
        return el('div', {
          class: 'pipeline-stage' + (stage.tone ? ' general-stage-warn' : ''),
          'data-status': stage.status,
        },
        index > 0 ? el('span', {
          class: 'pipeline-link', 'aria-hidden': 'true', 'data-link': linkState,
        }) : null,
        el('span', {class: 'pipeline-order'}, String(index + 1)),
        el('span', {class: 'pipeline-name'}, stage.name),
        el('span', {class: 'pipeline-where'}, stage.where),
        el('span', {class: 'pipeline-status'}, stage.label));
      })),
    ),
  ];
  if (summaryExpanded) {
    children.push(el('div', {class: 'general-run-foot'}, ...notes,
      el('dl', {class: 'general-run-facts'}, ...facts.flatMap(([label, value]) => [
        el('dt', {}, label), el('dd', {}, String(value)),
      ])),
      el('a', {class: 'control primary general-details-link',
        href: '/workspaces?job=' + encodeURIComponent(workspace.taskId),
        target: '_blank', rel: 'noopener'},
      icon('expand', 16), text('打开完整详情', 'Open full details'))));
  }
  runSummary.replaceChildren(...children);
}

function messageTime(value) {
  if (!value) return null;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return null;
  return el('time', {class: 'general-message-time', datetime: date.toISOString()},
    date.toLocaleTimeString(locale, {hour: '2-digit', minute: '2-digit'}));
}

function pushMessage(item) {
  const message = {id: nextMessageId(), ...item};
  chat.push(message);
  return message;
}

function buildMessageRow(item) {
  const time = messageTime(item.at);
  if (item.role === 'user') {
    return el('div', {class: 'message user', 'data-message-id': item.id},
      el('div', {class: 'message-body'}, item.text), time);
  }
  return el('div', {class: 'message assistant general-assistant-reply', 'data-message-id': item.id},
    el('div', {}, item.text),
    el('div', {class: 'general-reply-meta'},
      item.mode ? el('span', {class: 'general-reply-mode'}, item.mode) : null,
      time));
}

function buildTypingRow() {
  return el('div', {class: 'message assistant general-typing', role: 'status', 'aria-label': text('AI 正在回复', 'AI is replying'), 'data-message-id': '__typing'},
    el('span', {class: 'general-typing-dot'}), el('span', {class: 'general-typing-dot'}),
    el('span', {class: 'general-typing-dot'}),
    el('span', {class: 'general-typing-label'}, text('正在思考…', 'Thinking…')));
}

function renderTranscript() {
  if (!workspace?.taskId) {
    transcriptNodes.clear();
    transcript.replaceChildren();
    return;
  }
  /* Capture the reader's position before updating rows. Auto-scroll follows
   * only when they were already near the bottom and the preference is on. */
  const previousTop = chatScroll.scrollTop;
  const follow = shouldFollowUpdate({
    scrollTop: chatScroll.scrollTop,
    scrollHeight: chatScroll.scrollHeight,
    clientHeight: chatScroll.clientHeight,
  }, getSetting('autoScroll'));
  const entries = chat.map(item => ({
    key: item.id,
    signature: messageRenderSignature(item),
    build: () => buildMessageRow(item),
  }));
  if (waitingReply) {
    entries.push({
      key: '__typing',
      signature: 'typing:' + text('正在思考…', 'Thinking…'),
      build: buildTypingRow,
    });
  }
  const plan = planTranscriptRows([...transcriptNodes.keys()], entries, entry => entry.key);
  for (const key of plan.removed) {
    const record = transcriptNodes.get(key);
    if (record) record.node.remove();
    transcriptNodes.delete(key);
  }
  const ordered = [];
  for (const entry of entries) {
    let record = transcriptNodes.get(entry.key);
    if (!record || record.signature !== entry.signature) {
      if (record) record.node.remove();
      record = {node: entry.build(), signature: entry.signature};
      transcriptNodes.set(entry.key, record);
    }
    ordered.push(record.node);
  }
  /* Reuse unchanged nodes and only move/insert what changed; avoid rebuilding
   * the whole transcript on every workspace poll. */
  let cursor = transcript.firstChild;
  for (const node of ordered) {
    if (cursor === node) { cursor = cursor.nextSibling; continue; }
    transcript.insertBefore(node, cursor);
  }
  while (cursor) { const next = cursor.nextSibling; cursor.remove(); cursor = next; }
  chatScroll.scrollTop = follow ? chatScroll.scrollHeight : previousTop;
}

function syncJobs() {
  const tasks = workspace?.tasks || [];
  const nextSignature = tasks.map(job => [job.job_id, job.binary_name, job.phase, job.claim_status,
    job.job_id === workspace?.taskId].join(':')).join('|');
  if (nextSignature === railSignature) return;
  railSignature = nextSignature;
  railJobList.replaceChildren(...(tasks.length ? tasks.map(job => {
    const button = el('button', {type: 'button', class: 'source-item',
      'aria-current': job.job_id === workspace?.taskId ? 'page' : null,
      title: (job.binary_name || job.job_id) + ' · ' + (job.phase || ''),
      onclick: () => { void openJob(job.job_id); closeRail(true); }},
    icon('chat', 16), el('span', {class: 'source-title'}, job.binary_name || job.job_id),
    el('span', {class: 'source-status'}, job.claim_status || job.phase || '—'));
    return button;
  }) : [el('p', {class: 'general-rail-note'}, text('还没有通用任务。', 'No general tasks yet.'))]));
}

function paintAttachments() {
  const rows = [];
  if (binaryFile) rows.push(el('span', {class: 'general-chip'}, icon('file', 14),
    el('span', {}, binaryFile.name),
    el('button', {type: 'button', class: 'general-chip-remove', title: text('移除', 'Remove'), 'aria-label': text('移除', 'Remove'),
      onclick: () => { binaryFile = null; paintComposer(); }}, icon('x', 12))));
  if (caseFiles.length) rows.push(el('span', {class: 'general-chip'}, icon('file', 14),
    el('span', {}, text(`${caseFiles.length} 个用例文件`, `${caseFiles.length} case files`)),
    el('button', {type: 'button', class: 'general-chip-remove', title: text('移除', 'Remove'), 'aria-label': text('移除', 'Remove'),
      onclick: () => { caseFiles = []; paintComposer(); }}, icon('x', 12))));
  if (contractFile) rows.push(el('span', {class: 'general-chip'}, icon('file', 14),
    el('span', {}, contractFile.name),
    el('button', {type: 'button', class: 'general-chip-remove', title: text('移除', 'Remove'), 'aria-label': text('移除', 'Remove'),
      onclick: () => { contractFile = null; paintComposer(); }}, icon('x', 12))));
  attached.replaceChildren(...rows);
  attached.hidden = rows.length === 0;
}

function paintComposer() {
  const hasTask = Boolean(workspace?.taskId);
  const hasFiles = Boolean(binaryFile);
  hero.hidden = hasTask;
  input.placeholder = hasTask
    ? text('向修复助手追问当前任务，或添加新文件创建新任务…', 'Ask the repair assistant about this task, or attach new files to start another…')
    : text('补充缺陷说明（可选），或先添加二进制和用例…', 'Add a defect note (optional), or first attach the binary and cases…');
  sendButton.disabled = busy || !(input.value.trim() || hasFiles || hasTask);
  binaryInput.disabled = casesInput.disabled = contractInput.disabled = busy;
  attachBinary.disabled = attachCases.disabled = attachContract.disabled = busy;
  hero.querySelectorAll('button').forEach(button => { button.disabled = busy; });
  if (!busy) {
    if (hasFiles) feedback.textContent = caseFiles.length
      ? text('已就绪：发送会创建新的通用任务。', 'Ready: sending creates a new general task.')
      : text('已添加二进制，可继续添加正确/错误用例 JSON。', 'Binary attached; add the valid and failing case JSON files.');
    else if (hasTask) feedback.textContent = '';
    else feedback.textContent = text('第 1 步：先添加二进制文件（.elf）。', 'Step 1: attach the ELF binary (.elf).');
  }
  paintAttachments();
}

async function askAssistant(message) {
  const jobId = workspace.taskId;
  busy = true;
  waitingReply = true;
  pushMessage({role: 'user', text: message, at: Date.now()});
  input.value = '';
  feedback.textContent = text('AI 正在回复…', 'AI is replying…');
  renderTranscript();
  paintComposer();
  try {
    const reply = await apiFetch(`/api/tasks/${encodeURIComponent(jobId)}/assistant`, {method: 'POST', body: {
      message, locale, model: model === 'default' ? null : model,
    }});
    const mode = reply?.mode || 'deterministic';
    const answer = mode === 'llm' && reply?.reply
      ? reply.reply
      : text('本次没有取得可用的模型回答，已回退为状态摘要：', 'No usable model reply was returned; showing a status summary instead:')
        + '\n' + progressNarrative(workspace);
    if (workspace?.taskId !== jobId) return;
    pushMessage({role: 'assistant', text: answer, mode, at: Date.now()});
  } catch (error) {
    if (workspace?.taskId !== jobId) return;
    pushMessage({role: 'assistant', text: text('请求失败：', 'Request failed: ') + errorText(error), mode: 'error', at: Date.now()});
  } finally {
    busy = false;
    waitingReply = false;
    if (workspace?.taskId === jobId) {
      feedback.textContent = '';
      renderTranscript();
      paintComposer();
    }
  }
}

async function uploadGeneralTask() {
  if (!binaryFile) { feedback.textContent = text('请先添加 ELF 二进制文件。', 'Attach the ELF binary first.'); return; }
  busy = true;
  feedback.textContent = text('正在创建通用任务并做静态准入…', 'Creating the general task and running static admission…');
  paintComposer();
  try {
    const casePayload = [];
    for (const file of caseFiles) casePayload.push({name: file.name, content_base64: await fileBase64(file)});
    const payload = {
      binary_name: binaryFile.name,
      binary_base64: await fileBase64(binaryFile),
      case_files: casePayload,
      defect: input.value.trim(),
      repair_backend: 's1',
      execution_backend: 'github-linux',
      idempotency_key: (crypto.randomUUID ? crypto.randomUUID() : String(Date.now()) + '-' + Math.random()),
    };
    if (contractFile) {
      payload.contract_name = contractFile.name || 'contract.json';
      payload.contract_base64 = await fileBase64(contractFile);
    }
    const response = await apiFetch('/api/tasks/upload', {method: 'POST', body: payload});
    const job = response?.task?.repair_job || response?.repair_job;
    const jobId = response?.job_id || response?.task?.id || response?.id;
    if (!jobId) throw new Error('upload_missing_job_id');
    if (job && job.intake_mode !== 'general_upload') {
      throw new Error(text('这个文件命中旧版固定样例，未进入通用 S1；请在旧版兼容入口处理。', 'This file matched a legacy fixture and did not enter general S1.'));
    }
    binaryFile = null;
    caseFiles = [];
    contractFile = null;
    input.value = '';
    chat = [];
    await openWorkspaceJob(jobId);
    params.set('job', jobId);
    history.replaceState(null, '', location.pathname + '?' + params.toString());
    feedback.textContent = text('通用任务已创建。', 'General task created.');
  } catch (error) {
    feedback.textContent = text('创建失败：', 'Create failed: ') + errorText(error);
  } finally {
    busy = false;
    renderTranscript();
    paintComposer();
  }
}

async function submitComposer() {
  if (busy) return;
  const message = input.value.trim();
  if (binaryFile) { await uploadGeneralTask(); return; }
  if (!workspace?.taskId) {
    feedback.textContent = text('第 1 步：请先添加二进制文件（.elf）。', 'Step 1: attach the ELF binary (.elf).');
    input.focus();
    return;
  }
  if (!message) {
    feedback.textContent = text('请输入要发送给修复助手的问题。', 'Type a message for the repair assistant.');
    input.focus();
    return;
  }
  await askAssistant(message);
}

async function openJob(jobId) {
  if (!jobId || jobId === workspace?.taskId) return;
  chat = [];
  await openWorkspaceJob(jobId);
  params.set('job', jobId);
  history.replaceState(null, '', location.pathname + '?' + params.toString());
  renderTranscript();
  paintComposer();
}

newRepair = async () => {
  params.delete('job');
  history.replaceState(null, '', location.pathname);
  chat = [];
  binaryFile = null;
  caseFiles = [];
  contractFile = null;
  input.value = '';
  feedback.textContent = '';
  await resetWorkspace();
  renderTranscript();
  paintComposer();
  input.focus();
};

function onWorkspaceChange(state) {
  workspace = state;
  if (state.taskId !== lastJobId) {
    cancelSummaryMotion();
    lastJobId = state.taskId;
    chat = [];
    lastLifecycle = null;
    summaryExpanded = false;
  }
  const lifecycle = liveLifecycle(state);
  if (lifecycle && lifecycle !== lastLifecycle) {
    pushMessage({role: 'assistant', text: progressNarrative(state), mode: text('进度同步', 'progress'), at: Date.now()});
    lastLifecycle = lifecycle;
  }
  syncJobs();
  renderRunSummary();
  renderTranscript();
  paintComposer();
}

async function refreshConnectionStatus() {
  try {
    const [githubResponse, assistantResponse] = await Promise.all([
      fetch('/api/github/status', {credentials: 'same-origin', cache: 'no-store'}),
      fetch('/api/assistant/key', {credentials: 'same-origin', cache: 'no-store'}),
    ]);
    const github = githubResponse.ok ? await githubResponse.json() : null;
    const assistant = assistantResponse.ok ? await assistantResponse.json() : null;
    const githubOn = Boolean(github?.configured);
    const aiOn = Boolean(assistant?.assistant?.available);
    status.dataset.state = githubOn && aiOn ? 'ok' : (githubOn || aiOn ? 'partial' : 'missing');
    status.querySelector('.general-connection-text').textContent =
      text('GitHub ', 'GitHub ') + (githubOn ? text('已连接', 'connected') : text('未连接', 'offline'))
      + ' · ' + text('AI ', 'AI ') + (aiOn ? text('已连接', 'connected') : text('未连接', 'offline'));
  } catch {
    status.dataset.state = 'error';
    status.querySelector('.general-connection-text').textContent = text('连接状态读取失败', 'Could not read connection status');
  }
}

async function boot() {
  try {
    const session = await apiFetch('/api/session');
    csrf = session.csrf_token || '';
    paintComposer();
    renderRunSummary();
    await mountWorkspace(workspaceRoot, {
      jobId: requestedJob || undefined,
      defect: handoffDraft,
      showSidebar: false,
      headless: true,
      onChange: onWorkspaceChange,
    });
    if (requestedJob) params.set('job', requestedJob);
    renderTranscript();
    renderRunSummary();
    paintComposer();
    void refreshConnectionStatus();
  } catch (error) {
    feedback.textContent = text('页面初始化失败：', 'Page init failed: ') + errorText(error);
  }
}

void boot();
