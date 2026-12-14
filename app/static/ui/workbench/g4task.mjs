// G1–G4 archive detail: one repair run with its verdict and downloadable evidence.
import {el} from '../shared/dom.mjs?v=20261214c-run1';
import {icon} from '../shared/icons.mjs?v=20261214c-run1';

const text = (locale, en, zh) => locale === 'zh-Hans' ? zh : en;

export function g4TaskView(ctx) {
  const {t, language, job, data = {}, api} = ctx;
  const g4 = job.g4 || {};
  const finding = g4.finding || {};
  const counts = g4.cases?.counts || {};
  const options = g4.options || [];
  const selected = options.find(option => option.id === g4.selected_option) || null;
  const evaluation = data.evaluation || null;
  const outcome = evaluation?.verdict?.outcome ?? null;
  const artifacts = data.artifacts || [];
  const taskId = job.id;
  const conversation = '/ui/chat/';
  const cloud = job.cloud || null;
  const selectedPlan = job.selectedPlan || null;
  const aiAuthor = job.aiAuthor || null;
  const reviewDigest = job.reviewDigest || null;
  const sha = value => value ? String(value) : '—';
  const row = (name, value) => el('div', {class: 'stat'},
    el('span', {class: 'muted'}, name), el('span', {class: 'mono'}, value));
  const aiLine = el('p', {class: 'muted'}, selectedPlan?.source === 'live'
    ? text(language, 'AI plan: ', 'AI 计划：') + (aiAuthor?.model || '') +
      ' · runs ' + (aiAuthor?.runs || 0) + ' · ' +
      (selectedPlan.canonical_sha256 || '').slice(0, 16)
    : text(language, 'No AI plan yet; starting now uses the template.',
        '尚未调用 AI；直接开始会走模板。'));
  let aiButton = null;
  const runAI = async () => {
    if (!aiButton) return;
    aiButton.disabled = true;
    aiLine.textContent = text(language, 'Calling the live model (3 runs)…',
      '正在调用真实模型（3 次）…');
    try {
      const info = await api.authorPlan(job.id);
      aiLine.textContent = text(language, 'AI plan ready: ', 'AI 计划已生成：') +
        (info.model || '') + ' · ' + (info.candidate_sha256 || '').slice(0, 12);
      setTimeout(() => location.reload(), 1200);
    } catch (error) {
      aiLine.textContent = text(language, 'AI author failed: ', 'AI 生成失败：') +
        (error?.code || error?.message || 'unknown');
      aiButton.disabled = false;
    }
  };
  let startButton = null;
  const runStart = async () => {
    if (!startButton || !reviewDigest) return;
    startButton.disabled = true;
    aiLine.textContent = text(language, 'Starting the approved repair…', '正在启动已审批的修复…');
    try {
      await api.approveStart(job.id, reviewDigest, selectedPlan?.canonical_sha256);
      setTimeout(() => location.reload(), 3500);
    } catch (error) {
      aiLine.textContent = text(language, 'Start failed: ', '启动失败：') +
        (error?.code || error?.message || 'unknown');
      startButton.disabled = false;
    }
  };
  const cloudLine = el('p', {class: 'muted'}, cloud
    ? text(language, 'Cloud run: ', '云执行：') + (cloud.status || '') +
      (cloud.verdict ? ' · ' + cloud.verdict : '')
    : text(language, 'Cloud run not started.', '尚未发起云执行。'));
  let cloudButton = null;
  const runCloud = async () => {
    if (!cloudButton) return;
    cloudButton.disabled = true;
    try {
      let info = await api.cloudRun(job.id);
      cloudLine.textContent = text(language, 'Pushed branch ', '已推送分支 ') +
        (info.branch || '') + text(language, '; waiting for GitHub Actions…', '，等待 GitHub Actions…');
      for (let attempt = 0; attempt < 120; attempt += 1) {
        await new Promise(resolve => setTimeout(resolve, 5000));
        info = await api.cloudStatus(job.id);
        cloudLine.textContent = text(language, 'Cloud run: ', '云执行：') +
          (info.status || '…') + (info.conclusion ? ' · ' + info.conclusion : '');
        if (info.status === 'completed') {
          cloudLine.textContent = text(language, 'Cloud run finished: ', '云执行完成：') +
            (info.verdict || info.conclusion || '');
          setTimeout(() => location.reload(), 1500);
          return;
        }
      }
      cloudLine.textContent = text(language, 'Cloud run timed out while polling.', '云执行轮询超时。');
    } catch (error) {
      cloudLine.textContent = text(language, 'Cloud run failed: ', '云执行失败：') +
        (error?.code || error?.message || 'unknown');
    } finally {
      cloudButton.disabled = false;
    }
  };

  const header = el('div', {class: 'section-head'},
    el('div', {class: 'heading'},
      el('div', {class: 'inline'}, el('span', {class: 'stat mono'}, taskId),
        el('span', {class: 'badge'}, t(job.phase)),
        job.defect_class ? el('span', {class: 'badge'}, job.defect_class) : null,
        outcome ? el('span', {class: 'badge'}, outcome) : null),
      el('h1', {}, job.defect || taskId)),
    el('div', {class: 'inline'},
      api?.writable && api?.authorPlan && job.fixture_id === 'null-deref-01'
        ? (aiButton = el('button', {class: 'button', type: 'button', onclick: runAI},
          icon('model', 16), text(language, 'AI author', 'AI 生成守卫'))) : null,
      api?.writable && api?.approveStart && reviewDigest &&
        job.phase !== 'completed' && !job.execution?.run_id
        ? (startButton = el('button', {class: 'button', type: 'button', onclick: runStart},
          icon('arrow', 16), text(language, 'Start repair', '开始修复'))) : null,
      api?.writable && api?.cloudRun ? (cloudButton = el('button',
        {class: 'button', type: 'button', onclick: runCloud},
        icon('branch', 16), text(language, 'Cloud run', '云执行'))) : null,
      api?.writable ? el('button', {class: 'button subtle danger', type: 'button',
        onclick: async () => {
          if (!window.confirm(t('deleteConfirm'))) return;
          try {
            await api.remove(job.id);
            try {
              const key = 'binaryrepair.chat.sessions.v1';
              const saved = JSON.parse(localStorage.getItem(key) || 'null');
              if (saved?.chats) {
                saved.chats = saved.chats.filter(chat => chat.jobId !== job.id);
                localStorage.setItem(key, JSON.stringify(saved));
              }
            } catch { /* browser history is best-effort */ }
            location.assign('/ui/');
          }
          catch (error) { window.alert(error?.code || error?.message || t('readError')); }
        }}, icon('x', 16), t('delete')) : null,
      el('a', {class: 'button subtle', href: conversation}, icon('chat', 16),
        text(language, 'New repair', '新建修复'))));

  const verdictSection = el('section', {class: 'card'}, el('h2', {}, t('verdict')),
    outcome ? el('div', {class: 'verdict'}, el('span', {class: 'verdict-label'}, outcome),
      el('span', {class: 'stat'}, text(language, 'Persisted VerdictV1', '持久化 VerdictV1'))) :
      el('p', {class: 'muted'}, text(language, 'No persisted verdict yet.', '尚无持久化结论。')),
    row(text(language, 'Run', '运行'), sha(job.execution?.run_id)),
    row(text(language, 'Contract SHA-256', '契约 SHA-256'), sha(evaluation?.contract_sha256)),
    row(text(language, 'Original SHA-256', '原始程序 SHA-256'), sha(evaluation?.original_sha256)),
    row(text(language, 'Candidate SHA-256', '候选程序 SHA-256'), sha(evaluation?.candidate_sha256)),
    aiLine,
    cloudLine,
    el('div', {class: 'actions'},
      el('a', {class: 'button', href: '/api/tasks/' + encodeURIComponent(taskId) + '/journal', download: ''},
        icon('terminal', 16), text(language, 'Run journal', '运行日志')),
      el('a', {class: 'button', href: '/ui/chat/'}, icon('chat', 16),
        text(language, 'New repair', '新建修复'))));

  const contractSection = el('section', {class: 'card'}, el('h2', {}, t('contract')),
    row(text(language, 'Fixture', '示例 fixture'), job.fixture_id || '—'),
    row(text(language, 'Defect class', '缺陷类别'), job.defect_class || '—'),
    row(text(language, 'Binary', '二进制'), g4.binary_name || '—'),
    row(text(language, 'Analysis status', '分析状态'), g4.analysis_status || '—'),
    row(text(language, 'Finding', '漏洞定位'),
      finding.function ? `${finding.function} @ ${finding.address} · ${finding.instruction || ''}` : '—'),
    row(text(language, 'CWE', 'CWE'), finding.cwe || '—'),
    row(text(language, 'Cases (valid / PoC)', '用例（正确 / 错误）'),
      `${counts.valid ?? 0} / ${counts.poc ?? 0}`),
    selectedPlan?.source === 'live'
      ? el('div', {class: 'inline'}, icon('check', 15),
        el('strong', {}, text(language, 'AI plan (live)', 'AI 计划（live）')),
        el('span', {class: 'stat mono'}, selectedPlan.path || ''),
        el('span', {class: 'stat'}, (selectedPlan.canonical_sha256 || '').slice(0, 16)))
      : selected ? el('div', {class: 'inline'}, icon('check', 15),
      el('strong', {}, text(language, selected.title_en, selected.title_zh)),
      el('span', {class: 'stat'}, text(language, selected.scope_en, selected.scope_zh) || '')) :
      el('p', {class: 'muted'}, text(language, 'No contract selected.', '未选择修复契约。')));

  const artifactSection = el('section', {class: 'card'}, el('h2', {}, t('artifacts')),
    artifacts.length ? artifacts.map(artifact => el('div', {class: 'inline'},
      icon('file', 15),
      el('a', {class: 'button subtle',
        href: '/api/artifacts/' + encodeURIComponent(artifact.id) + '/download', download: ''},
        icon('download', 14), artifact.name),
      el('code', {class: 'mono'}, artifact.sha256 || ''))) :
      el('p', {class: 'muted'}, t('noArtifacts')));

  return el('div', {class: 'page'}, header,
    verdictSection, contractSection, artifactSection);
}
