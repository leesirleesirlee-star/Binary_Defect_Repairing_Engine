/**
 * Route A live repair-run monitor.
 *
 * The framework is sample-agnostic: tasks are discovered from /api/tasks and
 * each task is followed through its own SSE journal. No fixture, contract,
 * input or verdict data is hard-coded here; this module only renders the run
 * framework and the persisted events returned by the browser API.
 *
 * All chrome copy comes from the shared chat catalogue (`chat-copy.mjs`), so the
 * monitor reads in the same locale as the rest of the chat page. The locale is
 * taken from the document (`lang`), then the stored chat preference, then `en`.
 */
import {el} from '../shared/dom.mjs?v=20261120au';
import {icon} from '../shared/icons.mjs?v=20261214a-chat1';
import {LANGUAGE_CODES} from '../shared/languages.mjs?v=20261120au';
import {label as translate} from './chat-copy.mjs?v=20261214a-chat1';
import {disclosure} from './chat-steps.mjs?v=20261214a-chat1';

const STEPS = ['collect', 'freeze', 'analyze', 'audit', 'decision', 'repair', 'verify', 'export'];
const PHASE_KEYS = {
  draft: 'draft', not_started: 'notStarted', screening: 'screening', analyzing: 'analyzing',
  repair: 'stepRepair', verification: 'stepVerify', done: 'completed', finished: 'completed',
  started: 'started',
};
const STEP_KEYS = {
  collect: 'stepCollect', freeze: 'stepFreeze', analyze: 'stepAnalyze', audit: 'stepAudit',
  decision: 'stepDecision', repair: 'stepRepair', verify: 'stepVerify', export: 'stepExport',
};
const EVENT_TYPES = [
  'run_state', 'plan_update', 'corpus_update', 'command', 'file_change',
  'verification', 'audit_runs', 'awaiting_user', 'error', 'run_end',
  'user_message', 'message_dispatched', 'assistant_delta', 'assistant_end',
  'thinking', 'tool_call', 'tool_result', 'user_response',
];
const FALLBACK_LOCALE = 'en';
// Follow live event streams only for tasks that can still emit events. A task
// that is draft/finished/failed keeps no stream open; otherwise a dozen idle
// SSE connections exhaust the browser's per-origin connection budget and every
// other page on this host (the archive) stalls while loading.
const LIVE_PHASES = new Set(['queued', 'waiting_for_executor', 'running', 'cancelling']);
// Evidence-collection plan steps. Real runner journals never write a run_state
// "screening", so the plan is the only journal source for the pet's sweep.
const EVIDENCE_STEPS = new Set(['collect', 'freeze']);
const state = {monitor: null, logA: null, logB: null, cards: new Map(), timer: null, mounted: false,
  generation: 0, locale: null, petSweeping: false};

function storedLocale() {
  try { return localStorage.getItem('binaryrepair.chat.language'); } catch { return null; }
}

function chatLocale() {
  const candidates = [document.documentElement.lang, storedLocale(), FALLBACK_LOCALE];
  return candidates.find(code => typeof code === 'string' && LANGUAGE_CODES.includes(code)) ?? FALLBACK_LOCALE;
}

const t = (key, count) => translate(chatLocale(), key, count);
const fill = (template, values) => Object.entries(values)
  .reduce((text, [name, value]) => text.split('{' + name + '}').join(String(value)), template);
const runCount = count => t('runCount', count);
const runLabel = ordinal => t('runLabel', ordinal);
const stateLabel = value => (value === undefined || value === null || value === ''
  ? '—' : t(PHASE_KEYS[value] || String(value)));
const short = (value, head = 14, tail = 8) => {
  const text = String(value ?? '');
  return text.length > head + tail + 1 ? text.slice(0, head) + '…' + text.slice(-tail) : text;
};
const chip = (text, tone = '') => el('span', {class: 'ra-chip', 'data-tone': tone}, text);

// Feed the optional Clawd pet contract. The pet is decorative, so every call is
// optional-chained and guarded: a pet failure can never break the monitor.
function petSignal(patch) {
  try { globalThis.BinaryRepairPet?.signal?.(patch); } catch { /* pet is decorative */ }
}

async function session() {
  const response = await fetch('/api/session', {credentials: 'same-origin', cache: 'no-store'});
  if (!response.ok) throw new Error('session unavailable');
  return response.json();
}

async function tasks() {
  const response = await fetch('/api/tasks?limit=50', {credentials: 'same-origin', cache: 'no-store'});
  if (!response.ok) throw new Error('task list unavailable');
  const data = await response.json();
  return Array.isArray(data.tasks) ? data.tasks : [];
}

function buildEventLog(route, empty = t('noRunEvents')) {
  const count = el('span', {class: 'ra-count'}, runCount(0));
  const body = el('div', {class: 'ra-log-body'}, el('p', {class: 'ra-muted'}, empty));
  const heading = el('span', {class: 'ra-heading'},
    el('span', {class: 'ra-title'}, icon('terminal', 15), t(route) + ' · ' + t('activity')), count);
  const panel = disclosure({className: 'ra-monitor ra-event-log', heading, open: false}, body);
  return {panel, body, count, groups: 0};
}

function taskCard(task, index) {
  const id = task.id;
  const labelText = runLabel(index + 1);
  const steps = el('div', {class: 'ra-steps'});
  const live = LIVE_PHASES.has(task.phase) && task.execution?.terminal !== true;
  const terminalLabel = task.execution?.status || task.phase || 'completed';
  const status = el('span', {class: 'ra-status'}, live ? t('connecting') : stateLabel(terminalLabel));
  const artifacts = el('div', {class: 'ra-artifacts', hidden: true});
  const target = el('span', {class: 'ra-target'},
    fill(t('phaseValue'), {value: stateLabel(task.phase || 'unknown')}));
  const card = el('article', {class: 'ra-task'},
    el('header', {class: 'ra-task-head'},
      el('div', {}, el('strong', {}, labelText), target),
      el('div', {class: 'ra-task-state'}, el('span', {class: 'ra-dot'}), status)),
    steps,
    artifacts);
  const logRows = el('div', {class: 'ra-log-rows'}, el('p', {class: 'ra-muted'}, t('noRunEvents')));
  const logStatus = el('span', {class: 'ra-log-status'}, live ? t('connecting') : stateLabel(terminalLabel));
  const logHeading = el('span', {class: 'ra-log-heading'}, el('strong', {}, labelText), logStatus);
  const logGroup = disclosure({className: 'ra-log-run', heading: logHeading, open: true}, logRows);
  if (state.logA) {
    // Only the single placeholder row belongs to the log itself; per-run rows
    // also contain `.ra-muted` placeholders, so scope the reset to the log root.
    if (state.logA.groups === 0) state.logA.body.replaceChildren();
    state.logA.body.append(logGroup);
    state.logA.groups += 1;
    state.logA.count.textContent = runCount(state.logA.groups);
  }
  const api = {task, card, logGroup, logRows, logStatus, steps, status, artifacts, target,
    labelText, phase: task.phase, live, lastSeq: 0, timer: null, polling: false, ended: !live,
    toolCount: 0};
  state.cards.set(id, api);
  if (live) connect(api);
  else hydrate(api);
  return card;
}

function eventSummary(record) {
  const p = record.payload || {};
  if (record.type === 'run_state') return p.status;
  if (record.type === 'plan_update') return (p.steps || []).map(step => `${step.step_id}:${step.status}`).join(' · ');
  if (record.type === 'corpus_update') return `cases ${p.total ?? '—'} · ${JSON.stringify(p.counts || {})}`;
  if (record.type === 'command') return `${p.phase || '—'} ${p.label_code || ''}${p.exit_code != null ? ' · exit ' + p.exit_code : ''}`;
  if (record.type === 'file_change') return `${p.stage || '—'} · ${(p.files || []).map(file => file.display_path).join(', ')}`;
  if (record.type === 'verification' && p.kind === 'check') return `${p.level || ''} ${p.status || 'not_run'} ${p.obligation_id || ''}`;
  if (record.type === 'verification') return p.verdict ? p.verdict.outcome : t('verdictNull');
  if (record.type === 'audit_runs') return runCount((p.runs || []).length);
  if (record.type === 'awaiting_user') return `${p.kind || 'decision'} · ${(p.allowed || []).join(' / ')}`;
  if (record.type === 'error') return p.code || 'error';
  if (record.type === 'run_end') return p.execution || 'ended';
  return p.summary || record.type;
}

function applyPlan(api, steps) {
  const byStep = Object.fromEntries((steps || []).map(step => [step.step_id, step]));
  api.steps.replaceChildren(...STEPS.map(id => {
    const status = byStep[id]?.status || 'pending';
    return el('span', {class: 'ra-step', 'data-status': status},
      el('span', {class: 'ra-step-name'}, t(STEP_KEYS[id] || id)),
      el('span', {class: 'ra-step-state'}, stateLabel(status)));
  }));
}

// Map one journal record onto the pet snapshot (SPEC section 6). Only cards in
// the visible scope reach this function, so the pet follows the shown run.
function signalJournal(api, record) {
  const p = record.payload || {};
  if (record.type === 'run_state') {
    const status = p.status;
    if (status === 'screening') {
      state.petSweeping = true;
      petSignal({sweeping: true, activity: 'thinking', awaiting: false});
    } else if (status === 'analyzing' || status === 'repair') {
      state.petSweeping = false;
      petSignal({sweeping: false, activity: 'working', busy: 1, awaiting: false});
    } else if (status === 'verification') {
      state.petSweeping = false;
      petSignal({sweeping: false, activity: 'thinking', awaiting: false});
    } else if (status === 'completed' || status === 'finished' || status === 'done') {
      state.petSweeping = false;
      petSignal({sweeping: false, activity: 'idle', awaiting: false, moment: 'attention'});
    } else if (status === 'failed' || status === 'error' || status === 'cancelled') {
      state.petSweeping = false;
      petSignal({sweeping: false, activity: 'idle', awaiting: false, moment: 'error'});
    } else if (status === 'awaiting_user') {
      petSignal({awaiting: true});
    } else if (status === 'running' || status === 'cancelling'
        || status === 'queued' || status === 'waiting_for_executor') {
      // Real runner journals start with run_state "running"; treat it like the
      // chat engine's waiting phase until stronger evidence arrives.
      state.petSweeping = false;
      petSignal({activity: 'thinking', awaiting: false});
    }
    return;
  }
  if (record.type === 'plan_update') {
    const inProgress = (p.steps || []).filter(step => step?.status === 'in_progress');
    // Parallel lanes are the conducting tier; one in-progress step is normal.
    petSignal({routes: Math.max(1, inProgress.length)});
    // Compact/sweep while the evidence-collection steps run. An explicit
    // run_state sweeping flag (screening) always wins over this derivation.
    const collecting = inProgress.some(step => EVIDENCE_STEPS.has(step?.step_id));
    if (collecting && !state.petSweeping) {
      state.petSweeping = true;
      petSignal({sweeping: true, activity: 'thinking'});
    } else if (!collecting) {
      state.petSweeping = false;
      petSignal({sweeping: false});
    }
    return;
  }
  if (record.type === 'awaiting_user') {
    petSignal({awaiting: true});
    return;
  }
  if (record.type === 'user_response') {
    petSignal({awaiting: false, activity: 'thinking'});
    return;
  }
  if (record.type === 'tool_call' || record.type === 'tool_result') {
    api.toolCount = Math.max(0,
      (api.toolCount || 0) + (record.type === 'tool_call' ? 1 : -1));
    petSignal({activity: 'working', busy: Math.max(1, api.toolCount)});
    return;
  }
  if (record.type === 'assistant_delta') {
    petSignal({activity: 'working', busy: Math.max(1, (api.toolCount || 0) + 1)});
    return;
  }
  if (record.type === 'assistant_end') {
    petSignal({activity: 'thinking'});
    return;
  }
  if (record.type === 'thinking') {
    petSignal({activity: 'thinking'});
    return;
  }
  if (record.type === 'error') {
    petSignal({moment: 'error'});
    return;
  }
  if (record.type === 'verification') {
    if (p.kind === 'evaluation') {
      const verdict = typeof p.verdict === 'string' ? p.verdict : p.verdict?.outcome;
      if (verdict === 'verified_against_stated_criteria' || verdict === 'verified') {
        petSignal({moment: 'attention'});
      } else if (verdict === 'error' || verdict === 'unsupported') {
        petSignal({moment: 'error'});
      }
      // unverified / not_run / rejected / null carry no moment.
    }
    return;
  }
  if (record.type === 'command') {
    petSignal({activity: 'working', busy: Math.max(1, api.toolCount || 0)});
    return;
  }
  if (record.type === 'run_end') {
    api.toolCount = 0;
    state.petSweeping = false;
    const execution = String(p.execution || '');
    const success = !['error', 'failed', 'cancelled', 'aborted'].includes(execution);
    petSignal({sweeping: false, activity: 'idle', awaiting: false,
      moment: success ? 'attention' : 'error'});
  }
}

function appendEvent(api, record) {
  if (record.seq <= api.lastSeq) return;
  api.lastSeq = record.seq;
  // Each rendered event row nests its own `.ra-muted` raw-time span, so scope
  // the placeholder reset to the log root or every event wipes the previous rows.
  if (api.logRows.querySelector(':scope > .ra-muted')) api.logRows.replaceChildren();
  if (record.type === 'plan_update') applyPlan(api, record.payload?.steps);
  if (record.type === 'run_state') {
    api.status.textContent = stateLabel(record.payload?.status);
    api.logStatus.textContent = stateLabel(record.payload?.status);
  }
  if (record.type === 'run_end') {
    api.status.textContent = stateLabel(record.payload?.execution);
    api.logStatus.textContent = stateLabel(record.payload?.execution);
    stopPolling(api);
    loadArtifacts(api);
  }
  const row = el('details', {class: 'ra-event', 'data-type': record.type},
    el('summary', {},
      el('span', {class: 'ra-seq'}, '#' + record.seq),
      el('strong', {}, record.type),
      chip(record.source === 'synthetic' ? t('preview') : record.source, record.source === 'synthetic' ? 'warn' : ''),
      el('span', {class: 'ra-event-summary'}, eventSummary(record))),
    el('div', {class: 'ra-raw'},
      el('span', {class: 'ra-muted'}, `${record.step_id || '—'} · ${record.ts || ''}`),
      el('pre', {}, JSON.stringify({...record, conversation_id: t('hiddenRunId')}, null, 2))));
  api.logRows.append(row);
  signalJournal(api, record);
}

function stopPolling(api) {
  api.ended = true;
  api.polling = false;
  if (api.timer) {
    clearTimeout(api.timer);
    api.timer = null;
  }
}

async function readJournal(api, afterSeq) {
  const response = await fetch(
    '/api/tasks/' + encodeURIComponent(api.task.id) + '/journal?after_seq=' + afterSeq,
    {credentials: 'same-origin', cache: 'no-store'});
  if (!response.ok) throw new Error('journal unavailable');
  const data = await response.json();
  return Array.isArray(data.records) ? data.records : [];
}

async function hydrate(api) {
  // A finished run still has a persisted journal. Read it once so the card
  // shows the final events instead of a permanent "connecting" label.
  try {
    const records = await readJournal(api, 0);
    for (const record of records) appendEvent(api, record);
  } catch { /* The status still comes from the task projection. */ }
  if (!api.ended) stopPolling(api);
  if (!api.logRows.querySelector('.ra-event')) {
    api.status.textContent = stateLabel(api.task.execution?.status || api.task.phase);
    api.logStatus.textContent = stateLabel(api.task.execution?.status || api.task.phase);
  }
}


function connect(api) {
  if (api.polling || api.ended) return;
  api.polling = true;
  api.status.textContent = t('connecting');
  api.logStatus.textContent = t('connecting');
  const started = Date.now();
  const tick = async () => {
    if (api.ended) { api.polling = false; return; }
    try {
      const records = await readJournal(api, api.lastSeq || 0);
      for (const record of records) appendEvent(api, record);
    } catch {
      if (Date.now() - started > 15000) {
        api.status.textContent = t('cannotConnect');
        stopPolling(api);
        return;
      }
    }
    if (api.ended) { api.polling = false; return; }
    if (Date.now() - started > 300000) { stopPolling(api); return; }
    api.timer = setTimeout(tick, 400);
  };
  tick();
}

async function loadArtifacts(api) {
  try {
    const response = await fetch('/api/tasks/' + encodeURIComponent(api.task.id) + '/artifacts',
      {credentials: 'same-origin', cache: 'no-store'});
    if (!response.ok) return;
    const data = await response.json();
    if (!(data.artifacts || []).length) return;
    api.artifacts.hidden = false;
    api.artifacts.replaceChildren(el('span', {class: 'ra-muted'}, t('artifactsPrefix')),
      ...data.artifacts.map(item => el('a', {
        class: 'ra-artifact', href: item.download_url, download: item.display_path,
      }, icon('download', 12), item.display_path)));
  } catch { /* no artifacts until the runner writes them */ }
}

function buildMonitor() {
  const count = el('span', {class: 'ra-count'}, runCount(0));
  const list = el('div', {class: 'ra-task-list'}, el('p', {class: 'ra-muted'}, t('loadingRuns')));
  const refresh = el('button', {type: 'button', class: 'ra-refresh', title: t('refresh')},
    icon('refresh', 14), t('refresh'));
  refresh.addEventListener('click', event => {
    event.stopPropagation();
    refresh.classList.remove('is-spinning');
    void refresh.offsetWidth;
    refresh.classList.add('is-spinning');
    setTimeout(() => refresh.classList.remove('is-spinning'), 700);
    refreshTasks(list, count);
  });
  const heading = el('span', {class: 'ra-heading'},
    el('span', {class: 'ra-title'}, icon('terminal', 15), t('route_a') + ' · ' + t('runMonitor')),
    el('span', {class: 'ra-live'}, el('span', {class: 'ra-dot'}), t('live')),
    count,
    refresh);
  const monitor = disclosure({className: 'ra-monitor', heading, open: true},
    el('div', {class: 'ra-body'}, list));
  state.monitor = monitor;
  if (!state.logA) state.logA = buildEventLog('route_a');
  refreshTasks(list, count);
  return monitor;
}

function clearCards() {
  for (const api of state.cards.values()) {
    stopPolling(api);
    api.toolCount = 0;
    api.logGroup?.remove();
    api.card.remove();
  }
  state.cards.clear();
  state.petSweeping = false;
  petSignal({routes: 0});
  if (state.logA) {
    state.logA.body.replaceChildren(el('p', {class: 'ra-muted'}, t('noRunEvents')));
    state.logA.groups = 0;
    state.logA.count.textContent = runCount(0);
  }
}

async function refreshTasks(list, count) {
  const generation = state.generation;
  try {
    await session();
    const all = await tasks();
    if (generation !== state.generation) return;
    const scope = globalThis.__binaryRepairTaskId || '';
    if (state.scope !== scope) {
      state.scope = scope;
      clearCards();
    }
    // The monitor inside a task lane belongs to that task only; never list the
    // archive's historical runs here.
    const candidates = scope
      ? all.filter(task => !task.demo && task.phase !== 'preview' && task.id === scope)
      : [];
    const visible = candidates.slice(0, 1);
    count.textContent = runCount(visible.length);
    if (!visible.length) {
      petSignal({routes: 0});
      list.replaceChildren(el('p', {class: 'ra-muted'}, t('noRuns')));
      return;
    }
    if (list.querySelector('.ra-error') ||
        (list.querySelector('.ra-muted') && !list.querySelector('.ra-task'))) list.replaceChildren();
    visible.forEach((task, index) => {
      if (state.cards.has(task.id)) return;
      list.append(taskCard(task, index));
    });
    for (const task of visible) {
      const card = state.cards.get(task.id);
      if (!card) continue;
      card.phase = task.phase;
      card.live = LIVE_PHASES.has(task.phase) && task.execution?.terminal !== true;
      if (card.target) {
        card.target.textContent = fill(t('phaseValue'), {value: stateLabel(task.phase || 'unknown')});
      }
      if (!card.live) {
        stopPolling(card);
        const final = task.execution?.status || task.phase || 'completed';
        card.status.textContent = stateLabel(final);
        card.logStatus.textContent = stateLabel(final);
      }
      if (card.live && !card.ended && !card.polling) connect(card);
    }
    const visibleIds = new Set(visible.map(task => task.id));
    for (const [id, card] of state.cards) {
      if (visibleIds.has(id)) continue;
      stopPolling(card);
      card.logGroup?.remove();
      card.card.remove();
      state.cards.delete(id);
      if (state.logA) {
        state.logA.groups = Math.max(0, state.logA.groups - 1);
        state.logA.count.textContent = runCount(state.logA.groups);
      }
    }
    // Keep the juggling tier honest: routes only exist while a card is live.
    if (![...state.cards.values()].some(card => card.live)) petSignal({routes: 0});
  } catch (error) {
    if (generation !== state.generation) return;
    clearCards();
    list.replaceChildren(el('p', {class: 'ra-error'},
      fill(t('taskListError'), {detail: error.message})));
  }
}

function routeBLog() {
  if (!state.logB) state.logB = buildEventLog('route_b', t('routeBNoRuns'));
  return state.logB.panel;
}

function resetForLocale() {
  state.generation += 1;
  for (const api of state.cards.values()) {
    stopPolling(api);
    api.toolCount = 0;
    api.logGroup?.remove();
    api.card.remove();
  }
  state.cards.clear();
  state.petSweeping = false;
  petSignal({routes: 0});
  state.monitor?.remove();
  state.monitor = null;
  state.logA?.panel.remove();
  state.logA = null;
  state.logB?.panel.remove();
  state.logB = null;
}

function mount() {
  const locale = chatLocale();
  if (locale !== state.locale) {
    state.locale = locale;
    if (state.monitor || state.logA || state.logB || state.cards.size) resetForLocale();
  }
  const lanes = document.querySelectorAll('.route-slot .route-lane');
  const lane = lanes[0];
  if (!lane) return;
  if (!state.monitor) state.monitor = buildMonitor();
  const contentA = lane.querySelector('.step-panel > .step-content') || lane;
  if (state.monitor.parentElement !== contentA) contentA.append(state.monitor);
  if (state.logA && state.logA.panel.parentElement !== contentA) contentA.append(state.logA.panel);
  const laneB = lanes[1];
  const contentB = laneB?.querySelector('.step-panel > .step-content') || laneB;
  if (contentB && state.logB?.panel.parentElement !== contentB) contentB.append(routeBLog());
  if (!state.mounted) {
    state.mounted = true;
    document.addEventListener('binaryrepair:task', event => {
      if (!event.detail?.taskId) return;
      const list = state.monitor?.querySelector('.ra-task-list');
      const count = state.monitor?.querySelector('.ra-count');
      if (list && count) refreshTasks(list, count);
      const a = document.querySelectorAll('.route-slot .route-lane')[0];
      if (a?.matches('details')) a.open = true;
    });
    state.timer = setInterval(() => {
      const list = state.monitor?.querySelector('.ra-task-list');
      const count = state.monitor?.querySelector('.ra-count');
      if (list && count) refreshTasks(list, count);
    }, 5000);
  }
  if (globalThis.__binaryRepairTaskId && lane.matches('details')) lane.open = true;
}

const observer = new MutationObserver(() => mount());
observer.observe(document.getElementById('app') || document.body, {childList: true, subtree: true});
mount();
