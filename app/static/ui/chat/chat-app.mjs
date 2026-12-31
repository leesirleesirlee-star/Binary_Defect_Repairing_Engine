import {el, isAscii} from '../shared/dom.mjs?v=20261120au';
import {saveLanguage, takeDraft} from '../shared/handoff.mjs?v=20261120au';
import {icon} from '../shared/icons.mjs?v=20261213a-mc10';
import {LANGUAGE_CODES, languageName} from '../shared/languages.mjs?v=20261120au';
import {slideTo} from '../shared/page-slide.mjs?v=20261120au';
import {getSetting} from '../shared/settings-preferences.mjs?v=20261120au';
import {bindSettingsFlyout} from '../shared/settings-flyout.mjs?v=20261213a-mc10';
import {getTheme, setTheme} from '../shared/theme.mjs?v=20261120au';
import {label} from './chat-copy.mjs?v=20261213a-mc10';
import {chatPreview} from './chat-stream.mjs?v=20261213a-mc10';
import {chatTask} from './chat-task.mjs?v=20261213a-mc10';
import {openGitHub, openLanguage, openModel, openSearch, openSettings} from './chat-dialogs.mjs?v=20261213a-mc10';
import {appMark, paintSidebar, sidebar} from './chat-nav.mjs?v=20261213a-mc10';
import {bindSidebarSpring} from './chat-spring.mjs?v=20261213a-mc10';
import {refreshStepCard} from './chat-steps.mjs?v=20261213a-mc10';
import {control, displayTitle, fileDropZone, renderItem, renderMarkdown, transcript} from './chat-view.mjs?v=20261213a-mc10';
import {activityTypes, createExecution, elapsed} from './chat-workspace.mjs?v=20261213a-mc10';
import {mountPet} from '../shared/pet.mjs?v=20261213a-mc10';

const root = document.documentElement;
const app = document.querySelector('#app');
const live = el('div', {class: 'visually-hidden', role: 'status', 'aria-atomic': 'true'});
app.after(live);

function readPreference(key, allowed, fallback) {
  try {
    const saved = localStorage.getItem('binaryrepair.chat.' + key);
    if (allowed.includes(saved)) return saved;
  } catch { /* Use the session default. */ }
  return fallback;
}

let locale = readPreference('language', LANGUAGE_CODES, 'zh-Hans');
let model = readPreference('model', ['default', 'deepseek-flash', 'deepseek-v4-pro'], 'default');
let assistantMode = 'deterministic';
let stopSpring = () => {};
let stopFlyout = () => {};
const t = (key, count) => label(locale, key, count);
const projections = new Map();
const drafts = new Map();
// Assistant answers are revealed with a terminal-style typewriter instead of
// being dropped in whole. `typeQueue` holds message ids that were announced
// live (history restores never animate), `typeJobs` the running reveals.
const typeQueue = new Set();
const typeJobs = new Map();
const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
let typeWriting = 0;

function beginPetWriting() {
  typeWriting += 1;
  if (typeWriting === 1) window.BinaryRepairPet?.setWriting?.(true);
}

function endPetWriting() {
  typeWriting = Math.max(0, typeWriting - 1);
  if (typeWriting === 0) window.BinaryRepairPet?.setWriting?.(false);
}

function queueAssistantReveal(chat, event) {
  const messageId = event?.payload?.message_id;
  const reply = String(event?.payload?.reply || '');
  if (chat !== selected || !messageId || !reply) return;
  typeQueue.add(chat.id + ':' + messageId);
}

/** Type one live assistant answer top-to-bottom, holding the pet's typing clip. */
function startAssistantReveal(chat, item, row) {
  const key = chat.id + ':' + item.key;
  if (!typeQueue.has(key) || typeJobs.has(key)) return;
  typeQueue.delete(key);
  const body = row.querySelector('.markdown-body');
  const text = String(item.payload?.reply || '');
  if (!body || !text) return;
  if (reducedMotion.matches) return;
  const job = {key, body, text, row, timer: 0, shown: 0, done: false};
  const finish = renderFinal => {
    if (job.done) return;
    job.done = true;
    if (job.timer) window.clearTimeout(job.timer);
    if (renderFinal && body.isConnected) body.replaceChildren(...renderMarkdown(text).childNodes);
    row.classList.remove('is-typing');
    typeJobs.delete(key);
    endPetWriting();
  };
  job.finish = finish;
  const step = () => {
    if (job.done) return;
    if (!body.isConnected) { finish(false); return; }
    const total = text.length;
    const chunks = Math.max(18, Math.min(120, Math.round(total / 7)));
    const base = Math.max(1, Math.ceil(total / chunks));
    let take = Math.min(total - job.shown, base);
    if (take < total - job.shown) {
      const newline = text.indexOf('\n', job.shown);
      if (newline !== -1 && newline - job.shown < take + 8) take = newline - job.shown + 1;
    }
    job.shown += take;
    body.replaceChildren(...renderMarkdown(text.slice(0, job.shown)).childNodes);
    if (chat === selected && nodes && nodes.scroll) {
      const scroller = nodes.scroll;
      const near = scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight < 140;
      if (near) scroller.scrollTop = scroller.scrollHeight;
    }
    if (job.shown >= total) { finish(true); return; }
    job.timer = window.setTimeout(step, text[job.shown - 1] === '\n' ? 90 : 26);
  };
  typeJobs.set(key, job);
  row.classList.add('is-typing');
  body.replaceChildren();
  beginPetWriting();
  step();
}
let selected;
let frame = 0;
let nodes;
let selectionChanged = false;
let navStamp;
let binaryPassed = false;
let fixtureChoice = 'stack-overflow-01';

const HISTORY_KEY = 'binaryrepair.chat.sessions.v1';
let saveTimer = 0;
function loadHistory() {
  try {
    const parsed = JSON.parse(localStorage.getItem(HISTORY_KEY) || 'null');
    return parsed && Array.isArray(parsed.chats) ? parsed : null;
  } catch { return null; }
}
function saveHistory() {
  if (!engine || !selected) return;
  const chats = engine.serialize().filter(chat =>
    chat.id === selected.id || chat.events.length > 0);
  const persist = value => localStorage.setItem(HISTORY_KEY, JSON.stringify(value));
  try {
    persist({selected: selected.id, chats});
  } catch {
    // Quota fallback: keep every conversation, but drop bulky preview bytes
    // from completed chats and retain a bounded transcript per chat.
    try {
      persist({selected: selected.id, chats: chats.map(chat => ({
        ...chat,
        attachmentFiles: [],
        events: (chat.events || []).slice(-200),
      }))});
    } catch { /* storage truly unavailable; archive still keeps tasks */ }
  }
}
function scheduleSave() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(saveHistory, 300);
}
const params = new URLSearchParams(location.search);

function announce(chat, event) {
  if (chat === selected && event && ['run_state', 'run_end', 'assistant_end'].includes(event.type)) {
    const status = event.payload.status ?? event.payload.execution;
    if (event.type === 'assistant_end') {
      const text = chat.events.filter(item => item.type === 'assistant_delta' &&
        item.payload.message_id === event.payload.message_id).map(item => item.payload.append).join('');
      if (text) live.textContent = text;
    } else {
      live.textContent = t(status);
    }
  }
  if (event?.type === 'assistant_reply') queueAssistantReveal(chat, event);
  scheduleSave();
  if (nodes) requestPaint();
}

// Revision 2.2: the shipped console is the deterministic assistant. The live
// task bridge still targets the legacy v1.2.2 job endpoints and is not wired in
// this build, so defaulting to it dead-ends every action; the honest fallback
// keeps the conversation complete and the badge tells the truth.
const previewMode = params.get('preview') === '1';
const engine = previewMode ? chatPreview({notify: announce}) : chatTask({notify: announce});
const requestedJob = params.get('job');
const legacyMode = params.get('mode') === 'legacy';
const restored = !previewMode ? loadHistory() : null;
let restoredSession = false;
if (restored?.chats?.length) {
  try {
    engine.restoreHistory(restored.chats);
    restoredSession = engine.chats.size > 0;
  } catch { restoredSession = false; }
}
const meaningful = chat => Boolean(chat.jobId) || chat.events.some(item =>
  !['assistant_delta', 'assistant_end', 'thinking'].includes(item.type));
if (restoredSession) {
  const inferTitle = chat => {
    if (chat.titleIsCustom || (chat.title && chat.title !== t('new'))) return;
    const binary = chat.events.find(item => item.type === 'binary_ready')?.payload?.binary_name ||
      chat.events.find(item => item.type === 'case_prompt')?.payload?.binary_name ||
      chat.task?.g4?.binary_name || chat.g4?.binary_name;
    const text = chat.events.find(item => item.type === 'user_message')?.payload?.text;
    const value = binary || (text ? String(text).split('\n')[0].slice(0, 60) : '');
    if (value) chat.title = String(value).slice(0, 120);
    else if (chat.jobId) chat.title = '修复记录 ' + String(chat.jobId).slice(-8);
  };
  for (const [id, chat] of engine.chats) {
    inferTitle(chat);
    if (!meaningful(chat)) engine.chats.delete(id);
  }
  const found = [...engine.chats.values()].find(chat => chat.id === restored.selected) ||
    [...engine.chats.values()].at(-1);
  selected = found || engine.create();
  saveHistory();
} else {
  selected = engine.create();
}
if (requestedJob) {
  const target = [...engine.chats.values()].find(chat => chat.jobId === requestedJob);
  if (target) selected = target;
}
if (!requestedJob && !restoredSession) {
  const text = takeDraft();
  if (text) drafts.set(selected.id, {text, attachment: '', file: null, cases: []});
}
if (selected?.jobId) void engine.activate?.(selected);
window.addEventListener('beforeunload', saveHistory);
const media = matchMedia('(max-width: 720px)');
fetch('/api/assistant/key', {credentials: 'same-origin', cache: 'no-store'})
  .then(response => response.ok ? response.json() : null)
  .then(data => {
    if (!data) return;
    const mode = data.assistant?.mode;
    assistantMode = mode === 'llm' ? 'llm' : mode === 'llm (not wired)' ? 'not_wired' : 'deterministic';
    if (nodes) requestPaint();
  })
  .catch(() => {});

const currentDraft = () => drafts.get(selected.id) ?? {text: '', attachment: '', file: null, cases: []};
const setDraft = updates => drafts.set(selected.id, {...currentDraft(), ...updates});
const busy = chat => ['running', 'awaiting_user', 'cancel_requested', 'queued', 'waiting_for_executor'].includes(chat.phase);
const atEnd = () => nodes.scroll.scrollHeight - nodes.scroll.scrollTop - nodes.scroll.clientHeight < 60;
let latestTimer = 0;
function hideLatest() {
  clearTimeout(latestTimer);
  nodes?.latest?.classList.add('latest-dim');
}
function showLatest(delay = 1400) {
  if (!nodes?.latest) return;
  clearTimeout(latestTimer);
  nodes.latest.classList.remove('latest-dim');
  latestTimer = setTimeout(hideLatest, delay);
}
function jump() {
  nodes.scroll.scrollTop = nodes.scroll.scrollHeight;
  hideLatest();
}

function requestPaint() {
  if (!frame) frame = requestAnimationFrame(() => {
    frame = 0;
    paint();
  });
}

function select(chat, focusInput = false) {
  const changed = selected !== chat;
  if (changed) engine.deactivate?.();
  selected = chat;
  selectionChanged ||= changed;
  nodes.navDialog.close();
  if (changed) {
    nodes.input.value = currentDraft().text;
    nodes.composerFeedback.textContent = '';
    nodes.rows.clear();
    nodes.log.replaceChildren();
    nodes.execution.groups.clear();
    nodes.hero.hidden = true;
    paint();
    resize();
    if (chat.jobId) void engine.activate?.(chat);
  }
  if (focusInput) nodes.input.focus();
  else if (changed) nodes.scroll.focus({preventScroll: true});
}

function newChat() {
  const pending = currentDraft();
  if (selected.events.length === 0 && !pending.text && !pending.attachment &&
      !pending.cases?.length) return select(selected, true);
  select(engine.create(), true);
}

function send(text) {
  const draft = currentDraft();
  const hasFiles = Boolean(draft.file && (draft.cases?.length ?? 0));
  if ((!text.trim() && !hasFiles) || busy(selected)) return;
  const {attachment, file, cases} = draft;
  if (engine.live && !engine.taskMode && !selected.jobId && (!file || !isAscii(text.trim()))) {
    nodes.composerFeedback.textContent = t('needFile');
    return;
  }
  if (engine.taskMode && !file) {
    if (selected.jobId && text.trim() && !busy(selected)) {
      nodes.composerFeedback.textContent = '';
      engine.assistantTurn(selected, text.trim(), locale,
        model === 'default' ? null : model);
      setDraft({text: '', attachment: '', file: null, cases: []});
      nodes.input.value = '';
      resize();
      paint();
      jump();
      nodes.input.focus({preventScroll: true});
      return;
    }
    nodes.composerFeedback.textContent = t('needFile');
    return;
  }
  nodes.composerFeedback.textContent = '';
  engine.send(selected, text, locale, attachment, file, cases ?? []);
  setDraft({text: '', attachment: '', file: null, cases: []});
  nodes.input.value = '';
  resize();
  paint();
  jump();
  nodes.input.focus({preventScroll: true});
}

function resize() {
  const {input} = nodes;
  input.style.height = 'auto';
  input.style.height = Math.min(input.scrollHeight, 148) + 'px';
}

function preference(key, value) {
  if (key === 'theme') {
    setTheme(value);
    return;
  }
  try { localStorage.setItem('binaryrepair.chat.' + key, value); } catch { /* Retain the selection in this tab. */ }
  if (key === 'model') {
    model = value;
    return;
  }
  locale = value;
  saveLanguage(value);
  engine.setLocale?.(value);
  mount();
  nodes.language.focus();
}

function openConversationMenu(chat, anchor) {
  document.querySelector('.conversation-popover')?.remove();
  let closed = false;
  let closeTimer = 0;
  const close = () => {
    if (closed) return;
    closed = true;
    clearTimeout(closeTimer);
    document.removeEventListener('pointerdown', outside, true);
    document.removeEventListener('keydown', escape);
    document.removeEventListener('mousemove', moveOutside, true);
    anchor.removeEventListener('mouseleave', scheduleClose);
    menu.remove();
  };
  const scheduleClose = () => { clearTimeout(closeTimer); closeTimer = setTimeout(close, 180); };
  const moveOutside = event => {
    if (anchor.contains(event.target) || menu.contains(event.target)) return;
    scheduleClose();
  };
  const cancelClose = () => clearTimeout(closeTimer);
  const outside = event => {
    if (!menu.contains(event.target) && event.target !== anchor) close();
  };
  const escape = event => { if (event.key === 'Escape') close(); };
  const action = (label, glyph, run) => control(label, () => { run(); close(); },
    {glyph, role: 'menuitem'});
  const menu = el('div', {class: 'conversation-popover', role: 'menu',
    'aria-label': t('conversationMenu')},
    el('div', {class: 'conversation-menu-title'}, displayTitle(chat, t)),
    action(t(chat.pinned ? 'unpinChat' : 'pinChat'), 'pin', () => {
      chat.pinned = !chat.pinned; saveHistory(); paint();
    }),
    action(t('renameChat'), 'edit', () => {
      const value = window.prompt(t('renamePrompt'), displayTitle(chat, t));
      if (!value || !value.trim()) return;
      chat.title = value.trim().slice(0, 120);
      chat.titleKey = null;
      chat.titleIsCustom = true;
      saveHistory(); paint();
    }),
    action(t(chat.archived ? 'unarchiveChat' : 'archiveChat'), 'tasks', () => {
      chat.archived = !chat.archived; saveHistory(); paint();
    }),
    action(t('deleteChat'), 'x', () => {
      if (!window.confirm(t('deleteChatConfirm'))) return;
      engine.chats.delete(chat.id);
      if (selected === chat) select(engine.create());
      saveHistory(); paint();
    }));
  document.body.append(menu);
  const rect = anchor.getBoundingClientRect();
  const left = Math.max(8, Math.min(window.innerWidth - menu.offsetWidth - 8,
    rect.right - menu.offsetWidth));
  const top = Math.min(window.innerHeight - menu.offsetHeight - 8, rect.bottom + 5);
  menu.style.left = left + 'px';
  menu.style.top = top + 'px';
  requestAnimationFrame(() => menu.classList.add('open'));
  menu.addEventListener('mouseenter', cancelClose);
  menu.addEventListener('mouseleave', scheduleClose);
  anchor.addEventListener('mouseleave', scheduleClose);
  document.addEventListener('mousemove', moveOutside, true);
  document.addEventListener('pointerdown', outside, true);
  document.addEventListener('keydown', escape);
  menu.querySelector('[role="menuitem"]')?.focus({preventScroll: true});
}

function mount() {
  root.lang = locale;
  document.title = 'BinaryRepair · ' + t(legacyMode ? 'legacyConversation' : 'conversation');
  stopFlyout();
  stopSpring();
  document.querySelector('#skip').textContent = t('skip');
  const previousScroll = nodes?.scroll.scrollTop;
  const list = el('div', {class: 'conversation-list'});
  const mobileList = el('div', {class: 'conversation-list'});
  const settingsArgs = () => ({t, locale, theme: getTheme(), preference, getTheme,
    getModel: () => model, setModel: value => preference('model', value),
    clearDrafts: () => drafts.clear(),
    openModel: () => openModel({t, model, preference})});
  const openSettingsAt = section => openSettings({...settingsArgs(), initialSection: section});
  function navArgs(list, mobile) {
    const open = callback => () => {
      if (mobile) nodes.navDialog.close();
      callback();
    };
    return {list, mobile, t, newChat: open(newChat), conversation: open(() => nodes.input.focus()), search: open(() => openSearch({t, engine, select})),
      settings: open(() => openSettings(settingsArgs())),
      model: open(() => openModel({t, model, preference})),
      archive: open(() => { slideTo('/ui/', 'forward'); }),
      close: () => nodes.navDialog.close()};
  }
  const nav = sidebar(navArgs(list, false));
  const navDialog = el('dialog', {class: 'mobile-nav glass', id: 'mobile-conversations', 'aria-label': t('chats')},
    sidebar(navArgs(mobileList, true)).body);
  const openNav = control(t('openNav'), () => {
    navDialog.showModal();
    openNav.setAttribute('aria-expanded', 'true');
  }, {glyph: 'sidebar', compact: true, tone: 'mobile-only', 'aria-expanded': 'false', 'aria-controls': 'mobile-conversations'});
  navDialog.addEventListener('close', () => {
    openNav.setAttribute('aria-expanded', 'false');
    if (media.matches && document.activeElement === document.body) openNav.focus();
  });
  const language = control(languageName(locale),
    () => openLanguage({t, locale, choose: value => preference('language', value)}),
    {lang: locale, 'aria-label': t('language') + ': ' + languageName(locale)});
  const title = el('h1', {class: 'chat-title'});
  const modeBadge = el('span', {class: 'assistant-mode', 'data-mode': assistantMode});
  const openExecution = control(t('execution'), () => changePane(true), {glyph: 'terminal', tone: 'compact-only',
    'aria-controls': 'execution-pane'});
  const execution = createExecution(t, () => changePane(false), Boolean(engine.taskMode));
  const header = el('header', {class: 'chat-header'}, openNav, title,
    el('span', {class: 'preview-label'}, el('span', {'aria-hidden': 'true'}),
      t(engine.live ? 'liveLabel' : 'preview')), modeBadge, openExecution, language);
  if (legacyMode) {
    header.append(el('a', {class: 'control legacy-return', href: '/ui/chat/'},
      icon('back', 16), t('backToGeneral')));
  }
  const heroAttach = control(t('attachBinary'), () => file.click(),
    {glyph: 'file', tone: 'primary hero-attach'});
  const heroCases = control(t('attachCases'), () => casesInput.click(),
    {glyph: 'file', tone: 'sample hero-cases'});
  // Issue #144: the autonomous console has one entry only -- the three-file
  // upload. The signed-fixture demo picker and its "fixture" note are removed.
  const hero = el('section', {class: 'empty-chat'},
    appMark('hero-mark'), el('h2', {}, t('empty')),
    el('div', {class: 'hero-actions'}, heroAttach, heroCases),
    fileDropZone({label: t('binaryDrop'), hint: t('binaryDropHint'), accept: '.elf,.bin',
      multiple: false, onFiles: files => {
        // The hero box is the biggest target on the page, so it routes through
        // the same intake as a page-level drop: a binary is probed, a case file
        // dropped here explains the required order instead of being rejected.
        void routeDroppedFiles(files);
      }}));
  const log = el('div', {class: 'transcript', role: 'log', 'aria-live': 'off', 'aria-label': t('chats')});
  const scroll = el('div', {class: 'chat-scroll', tabindex: '0', onscroll: () => {
    if (nodes) { if (atEnd()) hideLatest(); else showLatest(); }
  }}, hero, log);
  const composerFeedback = el('p', {class: 'composer-feedback', role: 'status'});
  const input = el('textarea', {rows: '1', value: currentDraft().text, maxlength: '4000',
    'aria-label': t('composer'), oninput: () => {
      setDraft({text: input.value});
      composerFeedback.textContent = '';
      resize();
      paintComposer();
    }, onkeydown: event => {
      if (event.key !== 'Enter' || event.isComposing || event.keyCode === 229) return;
      const modifier = event.ctrlKey || event.metaKey;
      const send = getSetting('enterToSend') ? !event.shiftKey && !modifier : modifier;
      if (send) {
        event.preventDefault();
        input.form.requestSubmit();
      }
    }});
  const file = el('input', {type: 'file', hidden: true, onchange: async () => {
    const picked = file.files[0] ?? null;
    file.value = '';
    if (!picked) return;
    setDraft({attachment: picked.name, file: picked});
    binaryPassed = false;
    composerFeedback.textContent = '正在检测二进制…';
    paintComposer();
    try {
      if (engine.probeBinary) await engine.probeBinary(selected, picked, locale);
    } catch (error) {
      binaryPassed = false;
      composerFeedback.textContent = '二进制检测未通过：' + (error?.detail?.code || error?.message || error);
      paintComposer();
      input.focus({preventScroll: true});
      return;
    }
    binaryPassed = Boolean(selected.pendingBinary);
    composerFeedback.textContent = binaryPassed
      ? '二进制已通过检测，请添加用例文件'
      : '二进制不符合修复要求，请重新选择';
    paintComposer();
    input.focus({preventScroll: true});
  }});
  const casesInput = el('input', {type: 'file', hidden: true, multiple: true,
    accept: '.json,.txt,.text,.poc', onchange: () => {
      const picked = [...casesInput.files];
      casesInput.value = '';
      if (!picked.length) return;
      if (!currentDraft().file) {
        composerFeedback.textContent = t('needFile');
        paintComposer();
        input.focus({preventScroll: true});
        return;
      }
      void offerCaseFiles(picked);
      input.focus({preventScroll: true});
    }});
  const attached = el('div', {class: 'attached', hidden: true});
  const attach = control(t('attachBinary'), () => file.click(), {glyph: 'plus'});
  const casesControl = control(t('attachCases'), () => casesInput.click(), {glyph: 'plus'});
  const stop = control(t('stop'), () => engine.stop(selected), {glyph: 'stop', tone: 'stop'});
  const sendButton = control(t('send'), null, {type: 'submit', glyph: 'up', compact: true, tone: 'primary send-button'});
  const queue = control(t('queue'), null, {type: 'submit', tone: 'queue'});
  const latest = control(t('latest'), jump, {glyph: 'down', tone: 'latest'});
  latest.classList.add('latest-dim');
  const composer = el('form', {class: 'composer', onsubmit: event => {
    event.preventDefault();
    send(input.value);
  }}, attached, input, composerFeedback, el('div', {class: 'composer-tools'}, file, casesInput, attach, casesControl, el('span', {class: 'spacer'}), stop, queue, sendButton));

  const left = el('section', {class: 'chat-main glass'}, el('div', {}, header, execution.metrics), scroll,
    el('footer', {class: 'composer-wrap'}, latest, composer));
  const workspace = el('main', {id: 'conversation', tabindex: '-1', class: 'workspace'}, left, execution.panel);
  function changePane(open) {
    workspace.classList.toggle('show-execution', open);
    (open ? execution.scroll : openExecution).focus({preventScroll: true});
  }
  const rail = el('aside', {class: 'desktop-nav glass'}, nav.body);
  app.replaceChildren(el('div', {class: 'chat-shell'}, rail, workspace, navDialog));
  stopSpring = bindSidebarSpring(rail, nav.toggle);
  stopFlyout = bindSettingsFlyout(rail.querySelector('[data-settings-trigger]'), {
    locale, sidebar: rail,
    adapter: {
      getTheme: () => getTheme(),
      setTheme: value => preference('theme', value),
      setLanguage: value => preference('language', value),
      getModel: () => model,
      setModel: value => preference('model', value),
      openModel: () => openModel({t, model, preference}),
      clearDrafts: () => drafts.clear(),
      openSection: openSettingsAt,
    },
  });
  nodes = {rows: new Map(), list, mobileList, title, modeBadge, hero, heroAttach, heroCases, log, scroll, input, composerFeedback,
    latest, attach, casesControl, attached, stop, sendButton, queue, language, navDialog, execution};
  nodes.workspace = workspace;
  navStamp = null;
  paint();
  resize();
  if (previousScroll != null) scroll.scrollTop = previousScroll;
}

function paintComposer() {
  const {input, stop, sendButton, queue, hero, heroAttach, heroCases, attach, casesControl, attached} = nodes;
  const active = busy(selected);
  const live = Boolean(selected.live);
  const {attachment, file, cases = []} = currentDraft();
  input.placeholder = t(selected.phase === 'awaiting_user' ? 'approvalTurn' :
    active ? 'waitingTurn' : selected.events.length ? 'followup' : 'placeholder');
  input.readOnly = active && live;
  stop.hidden = !active || !selected.run;
  stop.disabled = selected.phase === 'cancel_requested';
  sendButton.hidden = active;
  sendButton.disabled = !(input.value.trim() || (file && cases.length)) ||
    (live && !selected.jobId && !file);
  queue.hidden = !active || live;
  queue.disabled = !input.value.trim();
  const showHeroAttach = !hero.hidden && !file && !selected.jobId;
  if (heroAttach) heroAttach.hidden = !showHeroAttach;
  if (heroCases) heroCases.hidden = !showHeroAttach;
  // Guided intake: step 1 binary, step 2 cases (only after a binary is attached).
  attach.hidden = showHeroAttach || Boolean(file) || (live && Boolean(selected.jobId));
  casesControl.hidden = showHeroAttach || !file || !binaryPassed || cases.length > 0 || (live && Boolean(selected.jobId));
  if (!active && !live) {
    composerFeedback.textContent = !file && !cases.length
      ? '第 1 步：先添加二进制文件（.elf）'
      : (file && !binaryPassed
        ? '第 1 步：二进制检测未通过，请重新选择'
        : (file && !cases.length
          ? '第 2 步：二进制已通过检测，请添加用例文件（合法 + 失败）'
          : (file && cases.length
            ? '第 3 步：已就绪 · 缺陷类别自动识别 · 执行后端 GitHub Linux'
            : '')));
  }
  const casesKey = cases.map(item => item.name).join('|');
  if (attached.dataset.filename !== attachment + '#' + casesKey) {
    attached.dataset.filename = attachment + '#' + casesKey;
    attached.replaceChildren(...[
      attachment ? el('span', {}, icon('file', 15), attachment) : null,
      cases.length ? el('span', {}, icon('file', 15), t('casesAttached', cases.length)) : null,
      (attachment || cases.length) ? control(t('remove'), () => {
        setDraft({attachment: '', file: null, cases: []});
        binaryPassed = false;
        paintComposer();
        (heroAttach && !heroAttach.hidden ? heroAttach : input).focus();
      }, {glyph: 'x', compact: true}) : null,
    ].filter(Boolean));
  }
  attached.hidden = !attachment && !cases.length;
}

// ---------------------------------------------------------------------------
// Page-level intake. Dropping files anywhere on the conversation must reach the
// same probe/case flow; before this, only the hero and the transcript case card
// were drop targets and a miss navigated the browser to the dropped file.
let dropOverlay = null;
let dropDepth = 0;
let dropRouting = false;

function hasDroppedFiles(event) {
  const types = event.dataTransfer?.types;
  return Boolean(types && Array.from(types).includes('Files'));
}

function paintDropOverlay() {
  if (!dropOverlay) return;
  dropOverlay.querySelector('strong').textContent = t('pageDropTitle');
  dropOverlay.querySelector('span').textContent = t('pageDropHint');
}

function showDropOverlay() {
  if (!dropOverlay) return;
  paintDropOverlay();
  dropOverlay.hidden = false;
}

function hideDropOverlay() {
  dropDepth = 0;
  if (dropOverlay) dropOverlay.hidden = true;
}

// ELF magic (0x7f 'ELF') or a .elf/.bin name identifies a binary; everything
// else is offered to the case intake, which validates UTF-8/JSON server-side.
async function isBinaryFile(file) {
  if (/\.(elf|bin)$/i.test(file.name)) return true;
  try {
    const head = new Uint8Array(await file.slice(0, 4).arrayBuffer());
    return head.length === 4 && head[0] === 0x7f && head[1] === 0x45
      && head[2] === 0x4c && head[3] === 0x46;
  } catch { return false; }
}

function intakeNote(text) {
  if (!text) return;
  if (engine.note) engine.note(selected, text);
  else nodes.composerFeedback.textContent = text;
}

async function routeDroppedFiles(files) {
  if (!files.length || dropRouting) return;
  if (!engine.taskMode || typeof engine.probeBinary !== 'function') {
    intakeNote(t('pageDropUnavailable'));
    return;
  }
  dropRouting = true;
  try {
    if (busy(selected)) {
      intakeNote(t('pageDropWait'));
      return;
    }
    const binaries = [];
    const caseFiles = [];
    for (const file of files) {
      if (await isBinaryFile(file)) binaries.push(file);
      else caseFiles.push(file);
    }
    if (binaries.length) {
      if (selected.jobId) {
        intakeNote(t('pageDropBinaryBusy'));
      } else {
        await engine.probeBinary(selected, binaries[0], locale);
        if (selected.pendingBinary) intakeNote(t('pageDropBinaryReady'));
      }
    }
    if (caseFiles.length) {
      // A mixed gesture probes first, then offers the cases against it. Cases
      // accumulate across gestures: the server needs at least one valid and one
      // failing case, so dropping the failing file first must not be lost.
      if (selected.pendingBinary) await offerCaseFiles(caseFiles);
      else if (!binaries.length) intakeNote(t('pageDropNeedBinary'));
    }
    paint();
  } finally {
    dropRouting = false;
  }
}

// Classify one dropped/selected case file the same way the server does: JSON
// oracle objects by their keys, plain-text lists by filename (poc/invalid/
// crash/error -> failing, everything else -> valid).  Never throws on junk; a
// file the server rejects keeps the binary and the accumulated gesture intact.
async function caseFileKind(file) {
  let text = '';
  try { text = await file.text(); } catch { return 'valid'; }
  try {
    const parsed = JSON.parse(text);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      const validValue = parsed.valid ?? parsed.regression ?? parsed.correct;
      const pocValue = parsed.invalid ?? parsed.poc ?? parsed.crash ?? parsed.error;
      if (validValue != null && pocValue != null) return 'both';
      if (validValue != null) return 'valid';
      if (pocValue != null) return 'invalid';
    }
  } catch { /* plain text */ }
  return /poc|invalid|crash|error/i.test(file.name) ? 'invalid' : 'valid';
}

async function offerCaseFiles(files) {
  if (!selected.pendingBinary) {
    intakeNote(t('pageDropNeedBinary'));
    return;
  }
  const draft = currentDraft();
  const merged = Array.isArray(draft.cases) ? [...draft.cases] : [];
  const seen = new Set(merged.map(file => file.name + '|' + file.size));
  for (const file of files) {
    const key = file.name + '|' + file.size;
    if (!seen.has(key)) { seen.add(key); merged.push(file); }
  }
  setDraft({cases: merged});
  const kinds = {valid: 0, invalid: 0};
  for (const file of merged) {
    const kind = await caseFileKind(file);
    if (kind === 'valid' || kind === 'both') kinds.valid += 1;
    if (kind === 'invalid' || kind === 'both') kinds.invalid += 1;
  }
  if (kinds.valid && kinds.invalid) {
    intakeNote('');
    await engine.submitCases(selected, merged, locale);
    return;
  }
  intakeNote(t('pageDropNeedBothCases')
    .replace('{valid}', String(kinds.valid)).replace('{invalid}', String(kinds.invalid)));
  paint();
}

function bindPageDrop() {
  dropOverlay = el('div', {class: 'page-drop', 'aria-hidden': 'true', hidden: true},
    el('div', {class: 'page-drop-card'},
      icon('file', 28),
      el('strong', {}, t('pageDropTitle')),
      el('span', {}, t('pageDropHint'))));
  document.body.append(dropOverlay);
  document.addEventListener('dragenter', event => {
    if (!hasDroppedFiles(event)) return;
    event.preventDefault();
    dropDepth += 1;
    showDropOverlay();
  });
  document.addEventListener('dragover', event => {
    if (!hasDroppedFiles(event)) return;
    event.preventDefault();
    if (event.dataTransfer) event.dataTransfer.dropEffect = 'copy';
    showDropOverlay();
  });
  document.addEventListener('dragleave', event => {
    if (!hasDroppedFiles(event)) return;
    // Leaving the window (no element entered) hides at once; moves inside the
    // page keep the overlay until the counted dragenter/dragleave pairs balance.
    if (!event.relatedTarget) { hideDropOverlay(); return; }
    dropDepth = Math.max(0, dropDepth - 1);
    if (dropDepth === 0) hideDropOverlay();
  });
  document.addEventListener('drop', event => {
    if (!hasDroppedFiles(event)) return;
    // Without this the browser opens the dropped file and leaves the console.
    event.preventDefault();
    hideDropOverlay();
    // The transcript drop zones already submitted this gesture themselves.
    if (event.target?.closest?.('.drop-zone')) return;
    const files = [...(event.dataTransfer?.files || [])];
    void routeDroppedFiles(files);
  });
  window.addEventListener('dragend', hideDropOverlay);
  window.addEventListener('blur', hideDropOverlay);
}

function paint() {
  const stick = getSetting('autoScroll') && (selectionChanged || atEnd());
  const trace = nodes.execution.scroll;
  const stickTrace = selectionChanged || trace.scrollHeight - trace.scrollTop - trace.clientHeight < 60;
  selectionChanged = false;
  navStamp = paintSidebar({chats: engine.chats, selected, lists: [nodes.list, nodes.mobileList], navStamp, t, select,
    actions: {menu: openConversationMenu}});
  nodes.title.textContent = displayTitle(selected, t);
  const mode = selected.assistantMode || assistantMode;
  nodes.modeBadge.dataset.mode = mode;
  nodes.modeBadge.textContent = t(mode === 'llm' ? 'assistantModeLlm'
    : mode === 'llm (not wired)' || mode === 'not_wired' ? 'assistantModeNotWired'
      : 'assistantModeDeterministic');
  nodes.hero.hidden = selected.events.length > 0;
  const beforeRun = selected.live ? !selected.execution?.run_id : selected.kind !== 'repair';
  nodes.workspace.classList.toggle('before-run', beforeRun);
  // Entering a different chat or run state resets the split: the pre-run pane
  // starts compact until "详情" is pressed, a running/finished pane starts with
  // its details open and the same button collapses it.
  const paneMode = beforeRun ? 'before' : 'run';
  if (nodes.workspace.dataset.chat !== selected.id || nodes.workspace.dataset.paneMode !== paneMode) {
    nodes.workspace.dataset.chat = selected.id;
    nodes.workspace.dataset.paneMode = paneMode;
    nodes.workspace.classList.remove('inspect-before-run');
    nodes.workspace.classList.remove('execution-compact');
    nodes.execution.inspect.setAttribute('aria-expanded', beforeRun ? 'false' : 'true');
  }
  if (!projections.has(selected.id)) projections.set(selected.id, transcript());
  const items = [...projections.get(selected.id).apply(selected.events)];
  nodes.execution.update(selected, items);
  const latestApproval = items.findLast(item => item.type === 'awaiting_user' && item.decision === 'approve');
  for (const item of items) {
    const previous = nodes.rows.get(item.key);
    const flags = item.type === 'awaiting_user'
      ? selected.phase + selected.startReady + ':' + (selected.auditMode || '') + ':' + (item.decision || '')
      : item.type === 'case_prompt' ? (selected.pendingBinary ? 'pending' : 'done')
        : item.type === 'error' ? selected.phase + selected.run : '';
    if (previous?.item === item && previous.flags === flags) continue;
    const row = renderItem(item, {t, locale, chat: selected, engine, latestApproval});
    if (!row) continue;
    row.dataset.event = item.type;
    if (previous && refreshStepCard(previous.row, row)) {
      nodes.rows.set(item.key, {row: previous.row, item, flags});
      continue;
    }
    if (previous) {
      const oldDetails = previous.row.matches('details') ? [previous.row] : [];
      oldDetails.push(...previous.row.querySelectorAll('details'));
      const newDetails = row.matches('details') ? [row] : [];
      newDetails.push(...row.querySelectorAll('details'));
      for (const [index, detail] of newDetails.entries()) detail.open = oldDetails[index]?.open ?? false;
      const focused = previous.row.contains(document.activeElement);
      previous.row.replaceWith(row);
      if (focused) (row.querySelector('summary,button') ?? nodes.input).focus({preventScroll: true});
    } else {
      if (item.type === 'plan_update') row.open = true;
      if (activityTypes.has(item.type)) {
        if (!engine.taskMode) nodes.execution.groups.target(item, selected.run).append(row);
      } else {
        nodes.log.append(row);
      }
      if (item.type === 'assistant_reply') startAssistantReveal(selected, item, row);
    }
    nodes.rows.set(item.key, {row, item, flags});
  }
  if (stick) jump();
  else if (atEnd()) hideLatest();
  if (stickTrace) trace.scrollTop = trace.scrollHeight;
  paintComposer();
}

window.addEventListener('binaryrepair:assistant-focus', event => {
  const chat = engine.chats.get(event.detail?.chatId);
  if (!chat) return;
  select(chat);
  jump();
  nodes.input.focus({preventScroll: true});
});

window.addEventListener('binaryrepair:new-chat', () => newChat());
window.addEventListener('binaryrepair:force-paint', () => requestPaint());

media.addEventListener('change', () => {
  if (!media.matches && nodes.navDialog.open) nodes.navDialog.close();
});

document.addEventListener('keydown', event => {
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k' && !document.querySelector('dialog[open]')) {
    event.preventDefault();
    openSearch({t, engine, select});
  }
});

setInterval(() => {
  nodes.execution.clock.textContent = elapsed(nodes.execution.clock);
  for (const timer of nodes.execution.log.querySelectorAll('[data-elapsed]')) {
    timer.textContent = Math.max(0, Math.floor((Date.now() - Date.parse(timer.dataset.elapsed)) / 1000)) + ' s';
  }
}, 250);

mount();
mountPet();
bindPageDrop();
// Case drops from the transcript card share the accumulating intake: dropping
// the failing case first must wait for the valid one instead of being rejected.
engine.offerCases = (chat, files) => offerCaseFiles(files);
