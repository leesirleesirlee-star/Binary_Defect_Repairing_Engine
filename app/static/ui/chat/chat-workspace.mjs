import {el} from '../shared/dom.mjs?v=20261120au';
import {icon} from '../shared/icons.mjs?v=20261213a-mc10';
import {control} from './chat-view.mjs?v=20261213a-mc10';
import {createProgress} from './chat-progress.mjs?v=20261213a-mc10';
import {createStepGroups} from './chat-steps.mjs?v=20261213a-mc10';
import {motionReduced} from '../shared/motion.mjs?v=20261120au';

// Autonomous repair console (issue #144): the execution pane now presents the
// five-stage pipeline (crash capture -> router -> AI author -> patch -> verify)
// projected from the frozen eight runner step ids, instead of the Route A/B
// lanes and the raw 8-step checklist. It never invents a status; skipped and
// not_run steps stay visible and are never rendered as success.
export const activityTypes = new Set(['thinking', 'plan_update', 'tool_call', 'file_change',
  'command', 'verification', 'journal_error']);

const fmtTime = seconds => Math.floor(seconds / 60) + ':' + String(seconds % 60).padStart(2, '0');

//: The five-stage presentation over the eight frozen runner step ids.
const FIVE_STAGES = [
  {id: 'input_freeze', label: ['input + contract freeze', '输入与契约冻结'], steps: ['collect', 'freeze'], where: ['host', '本机 host']},
  {id: 'router', label: ['router', '分类路由'], steps: ['analyze'], where: ['host', '本机 host']},
  {id: 'ai_author', label: ['AI author', 'AI 生成守卫'], steps: ['audit'], where: ['host', '本机 host']},
  {id: 'patch', label: ['patch', '补丁'], steps: ['repair'], where: ['host', '本机 host']},
  {id: 'verify', label: ['verify', '验证'], steps: ['verify'], where: ['guest', '云端/guest']},
];
const STEP_TO_STAGE = {};
for (const stage of FIVE_STAGES) for (const step of stage.steps) STEP_TO_STAGE[step] = stage.id;

function stageStatus(steps) {
  const byStep = {};
  (steps || []).forEach(step => { byStep[step.step_id] = step.status; });
  const result = {};
  for (const stage of FIVE_STAGES) {
    const values = stage.steps.map(step => byStep[step] || 'pending');
    let status = 'pending';
    if (values.includes('failed')) status = 'failed';
    else if (values.includes('in_progress')) status = 'in_progress';
    else if (values.every(value => value === 'completed')) status = 'completed';
    else if (values.every(value => value === 'skipped')) status = 'skipped';
    else if (values.every(value => value === 'completed' || value === 'skipped')) status = 'completed';
    result[stage.id] = status;
  }
  return result;
}

const stateGlyph = state => state === 'completed' ? 'check' : state === 'failed' ? 'x'
  : state === 'not_run' || state === 'skipped' ? 'slash' : 'circle';

export function createExecution(t, showConversation, taskMode = false) {
  const count = el('strong');
  const phase = el('strong');
  const clock = el('strong');
  const metrics = el('div', {class: 'run-metrics'},
    ...[[t('phase'), phase], [t('stepCount'), count], [t('elapsed'), clock]].map(([name, value]) =>
      el('div', {class: 'run-metric'}, el('span', {}, name), value)));

  const scope = el('p');
  const scopeCard = el('div', {class: 'route-scope'}, el('span', {}, t('executionOverview')),
    el('h3', {}, icon('branch', 16), t('reviewedScope')), scope);
  const pipelineSlot = el('div', {class: 'pipeline-slot'});
  const branches = el('section', {class: 'route-overview', 'aria-label': t('routes')},
    scopeCard, pipelineSlot);
  const log = el('div', {class: 'trace-log', 'aria-label': t('activity')});
  const groups = createStepGroups(log, t);
  const empty = el('p', {class: 'trace-empty'}, icon('terminal', 19), t('noActivity'));
  const visual = el('section', {class: 'execution-visual', 'aria-label': 'Run visualisation'},
    el('h3', {}, '运行可视化'));
  const visualBody = el('div', {class: 'visual-body'});
  visual.append(visualBody);
  const scroll = el('div', {class: 'execution-scroll', tabindex: '0'},
    branches,
    visual,
    el('section', {class: 'trace'}, el('h3', {}, t('activity')), empty, log));

  const progress = createProgress(t);
  const inspect = control(t('details'), () => toggleInspect(),
    {tone: 'inspect-before-run-button', 'aria-controls': 'execution-content', 'aria-expanded': 'false'});
  const COMPACT = 'execution-compact';
  function toggleInspect() {
    const workspace = panel.closest('.workspace');
    if (!workspace) return;
    const ease = 'cubic-bezier(.42, 0, .58, 1)';
    if (!workspace.classList.contains('before-run')) {
      const compact = !workspace.classList.contains(COMPACT);
      const settleCompact = value => {
        workspace.classList.toggle(COMPACT, value);
        inspect.setAttribute('aria-expanded', String(!value));
      };
      if (motionReduced()) { settleCompact(compact); return; }
      const gridBefore = getComputedStyle(workspace).gridTemplateColumns;
      if (compact) {
        const height = scroll.getBoundingClientRect().height;
        scroll.style.overflow = 'hidden';
        const animation = scroll.animate([
          {height: height + 'px', opacity: 1},
          {height: '0px', opacity: 0},
        ], {duration: 340, easing: ease});
        animation.onfinish = animation.oncancel = () => {
          scroll.style.overflow = '';
          settleCompact(true);
          const gridAfter = getComputedStyle(workspace).gridTemplateColumns;
          workspace.animate([{gridTemplateColumns: gridBefore}, {gridTemplateColumns: gridAfter}],
            {duration: 460, easing: ease});
        };
      } else {
        settleCompact(false);
        const height = scroll.getBoundingClientRect().height;
        scroll.style.overflow = 'hidden';
        const gridAfter = getComputedStyle(workspace).gridTemplateColumns;
        workspace.animate([{gridTemplateColumns: gridBefore}, {gridTemplateColumns: gridAfter}],
          {duration: 460, easing: ease});
        const animation = scroll.animate([
          {height: '0px', opacity: 0},
          {height: height + 'px', opacity: 1},
        ], {duration: 460, easing: ease});
        animation.onfinish = animation.oncancel = () => { scroll.style.overflow = ''; };
      }
      return;
    }
    const expanded = !workspace.classList.contains('inspect-before-run');
    const settle = value => {
      workspace.classList.toggle('inspect-before-run', value);
      inspect.setAttribute('aria-expanded', String(value));
    };
    if (motionReduced()) { settle(expanded); return; }
    const gridBefore = getComputedStyle(workspace).gridTemplateColumns;
    if (expanded) {
      settle(true);
      const height = scroll.getBoundingClientRect().height;
      const gridAfter = getComputedStyle(workspace).gridTemplateColumns;
      workspace.animate([{gridTemplateColumns: gridBefore}, {gridTemplateColumns: gridAfter}],
        {duration: 460, easing: ease});
      scroll.style.overflow = 'hidden';
      const animation = scroll.animate([
        {height: '0px', opacity: 0},
        {height: height + 'px', opacity: 1},
      ], {duration: 460, easing: ease});
      animation.onfinish = animation.oncancel = () => { scroll.style.overflow = ''; };
    } else {
      const height = scroll.getBoundingClientRect().height;
      scroll.style.overflow = 'hidden';
      const animation = scroll.animate([
        {height: height + 'px', opacity: 1},
        {height: '0px', opacity: 0},
      ], {duration: 340, easing: ease});
      animation.onfinish = animation.oncancel = () => {
        scroll.style.overflow = '';
        settle(false);
        const gridAfter = getComputedStyle(workspace).gridTemplateColumns;
        workspace.animate([{gridTemplateColumns: gridBefore}, {gridTemplateColumns: gridAfter}],
          {duration: 460, easing: ease});
      };
    }
  }
  scroll.id = 'execution-content';
  const panel = el('section', {class: 'execution-pane glass', id: 'execution-pane', 'aria-labelledby': 'execution-heading'},
    el('header', {class: 'execution-head'}, el('div', {class: 'panel-heading'},
      icon('terminal', 18), el('h2', {id: 'execution-heading'}, t('execution'))),
    inspect, control(t('conversation'), showConversation, {glyph: 'chat', tone: 'compact-only'})),
    progress.panel, scroll);

  let laneStamp = '';

  function updatePipeline(chat) {
    const states = stageStatus(chat.plan?.steps);
    const stamp = JSON.stringify([chat.id, states, chat.phase, chat.verdict?.finalized, chat.runEnd?.execution]);
    if (stamp === laneStamp) return;
    laneStamp = stamp;
    const locale = chat.locale === 'zh-Hans' ? 1 : 0;
    const rows = FIVE_STAGES.map(stage => {
      const status = states[stage.id];
      const heading = el('span', {class: 'route-heading'},
        el('span', {class: 'route-letter'}, stage.label[locale].slice(0, 1).toUpperCase()),
        el('span', {class: 'route-name'}, stage.label[locale]),
        el('span', {class: 'route-status'}, el('span', {class: 'route-marker', 'aria-hidden': 'true'}),
          el('span', {}, stage.where[locale])));
      return el('div', {class: 'pipeline-stage', 'data-state': status},
        el('span', {class: 'pipeline-order'}, String(FIVE_STAGES.indexOf(stage) + 1)),
        el('span', {class: 'pipeline-name'}, stage.label[locale]),
        el('span', {class: 'pipeline-where'}, stage.where[locale]),
        el('span', {class: 'pipeline-status'}, el('span', {'aria-hidden': 'true'}, icon(stateGlyph(status), 13)),
          el('span', {class: 'visually-hidden'}, t(status))));
    });
    pipelineSlot.replaceChildren(...rows);
  }

  function update(chat, items) {
    const steps = chat.plan?.steps;
    const states = stageStatus(steps);
    const locale = chat.locale === 'zh-Hans' ? 1 : 0;
    const activeStage = FIVE_STAGES.find(stage => states[stage.id] === 'in_progress');
    const runEnd = chat.runEnd;
    phase.textContent = runEnd?.execution ? t(runEnd.execution) + ' · ' + runEnd.execution
      : activeStage ? activeStage.label[locale] : (chat.phase === 'idle' ? t('noRun') : chat.phase);
    const completedStages = FIVE_STAGES.filter(stage => states[stage.id] === 'completed').length;
    count.textContent = steps ? completedStages + ' / ' + FIVE_STAGES.length : '—';
    clock.dataset.runStarted = chat.started ?? '';
    clock.dataset.runEnded = chat.ended ?? '';
    clock.textContent = elapsed(clock);
    progress.update(chat);

    const scopeText = chat.bound
      ? (chat.locale === 'zh-Hans' ? chat.bound.scope_zh : chat.bound.scope_en) || t('scopePending')
      : t('scopePending');
    if (scope.textContent !== scopeText) scope.textContent = scopeText;
    updatePipeline(chat);

    empty.hidden = items.some(item => activityTypes.has(item.type));
    groups.sync(items.filter(item => activityTypes.has(item.type)));
    renderVisualisation(chat, items, {states, locale});
  }

  function renderVisualisation(chat, items, {states, locale}) {
    const liveItem = [...items].reverse().find(item => item.type === 'pipeline_live');
    const live = liveItem?.payload?.live || null;
    const rows = [];
    // (a) stage timeline bars
    const bar = el('div', {class: 'visual-stages'},
      ...FIVE_STAGES.map(stage => el('div', {class: 'visual-stage', 'data-state': states[stage.id]},
        el('span', {class: 'visual-stage-name'}, stage.label[locale]),
        el('span', {class: 'visual-stage-track'}, el('span', {class: 'visual-stage-fill'})),
        el('span', {class: 'visual-stage-state'}, states[stage.id]))));
    rows.push(bar);
    if (live) {
      const attempts = (live.gate && live.gate.attempts) || [];
      const ledger = live.ledger || {};
      const matrix = el('div', {class: 'visual-gate'},
        ...attempts.map(a => el('div', {class: 'gate-row', 'data-status': a.status},
          el('span', {class: 'gate-name'}, a.mechanism),
          el('span', {class: 'gate-status'}, a.status),
          el('span', {class: 'gate-bar'}, el('span', {class: 'gate-fill'})),
          el('span', {class: 'gate-reason'},
            String((a.problems && a.problems[0]) || a.reason || '').slice(0, 90)))));
      rows.push(el('div', {class: 'visual-caption'}, '机制门控：' + attempts.length
        + '/' + (ledger.space_size || 3) + ' 实测 · 接受 ' + (live.mechanism || '—')
        + ' · 复用 ' + (ledger.reuse_runs || 0) + ' 次 · 累计节省 '
        + (ledger.saved_verifications || 0) + ' 次 guest 验证'));
      rows.push(matrix);
      const numbers = el('div', {class: 'visual-numbers'},
        el('div', {class: 'visual-number'}, el('strong', {}, String((live.tokens || {}).total || 0)),
          el('span', {}, 'model tokens')),
        el('div', {class: 'visual-number'}, el('strong', {}, (Math.round((live.elapsed_ms || 0) / 1000)) + ' s'),
          el('span', {}, 'wall clock')),
        el('div', {class: 'visual-number'}, el('strong', {}, String(ledger.accepted_runs || 0)),
          el('span', {}, 'accepted runs')),
        el('div', {class: 'visual-number'}, el('strong', {}, String(ledger.reuse_runs || 0)),
          el('span', {}, 'ledger reuses')));
      rows.push(numbers);
    }
    visualBody.replaceChildren(...rows);
  }
  return {panel, metrics, log, groups, scroll, update, clock, inspect};
}

export function elapsed(node) {
  const start = Number(node.dataset.runStarted);
  if (!start) return '—';
  const end = Number(node.dataset.runEnded) || Date.now();
  return fmtTime(Math.max(0, Math.floor((end - start) / 1000)));
}
