// Unified four-workspace product UI (issue #283).
// The same controller now also backs Chat's default general-repair view.
// It renders only persisted workspace projections returned by /api/workspaces;
// never derives a verdict, never executes an ELF and never calls internals.
import {createLatestOnlyGate} from './view-request-gate.mjs?v=20261221a';

let app = document.getElementById('app');
let embedded = false;
let mountedInChat = false;
let showSidebar = true;
let onChange = null;
let headless = false;
let pollTimer = 0;
let headlessSignature = '';
const state = {csrf: '', tasks: [], taskId: null, view: null, tab: 'job', busy: false, error: null, defect: ''};
const viewGate = createLatestOnlyGate();

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key === 'class') node.className = value;
    else if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
    else if (key === 'disabled' || key === 'checked' || key === 'selected') node[key] = Boolean(value);
    else node.setAttribute(key, String(value));
  }
  for (const child of children.flat(Infinity)) {
    if (child === undefined || child === null || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function pre(value) {
  return el('pre', {}, typeof value === 'string' ? value : JSON.stringify(value ?? null, null, 2));
}

function kv(rows) {
  return el('dl', {class: 'kv'}, ...rows.flatMap(([k, v]) => [
    el('dt', {}, k), el('dd', {}, v ?? '—'),
  ]));
}

function badge(text, kind = '') {
  return el('span', {class: 'badge ' + kind}, String(text ?? 'not_run'));
}

const VERIFICATION_LABELS = {
  binary_repair: 'BINARY_REPAIR_VERIFIED',
  runtime_mitigation: 'MITIGATION_VERIFIED',
};

const STATE_LABELS = {
  verified: 'VERIFIED',
  rejected: 'REJECTED',
  unverified: 'UNVERIFIED',
  unsupported: 'UNSUPPORTED',
  not_run: 'NOT_RUN',
  uncertain: 'UNCERTAIN',
  budget_exhausted: 'BUDGET_EXHAUSTED',
  needs_requirements: 'NEEDS_REQUIREMENTS',
};

function stateLabel(status) {
  return STATE_LABELS[status] || String(status || 'not_run').toUpperCase();
}

function statusKind(status) {
  if (status === 'verified' || status === 'passed') return 'ok';
  if (status === 'rejected' || status === 'failed' || status === 'unsupported') return 'bad';
  if (['needs_requirements', 'uncertain', 'budget_exhausted'].includes(status)) return 'warn';
  return '';
}

async function api(path, options = {}) {
  const headers = {'x-csrf-token': state.csrf, ...(options.headers || {})};
  if (options.body !== undefined && typeof options.body !== 'string') {
    headers['content-type'] = 'application/json';
    options.body = JSON.stringify(options.body);
  }
  const response = await fetch(path, {credentials: 'same-origin', cache: 'no-store', ...options, headers});
  let payload = null;
  try { payload = await response.json(); } catch { payload = null; }
  if (!response.ok) {
    const detail = payload && payload.detail ? payload.detail : payload;
    const error = new Error((detail && (detail.code || detail.error)) || ('http_' + response.status));
    error.status = response.status;
    error.detail = detail;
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

async function refreshTasks() {
  const payload = await api('/api/workspaces/jobs');
  state.tasks = payload.jobs || [];
  if (state.taskId && !state.tasks.some(job => job.job_id === state.taskId)) state.taskId = null;
}

async function loadView() {
  if (!state.taskId) {
    viewGate.invalidate();
    state.view = null;
    clearTimeout(pollTimer);
    render();
    return;
  }
  const requestedJobId = state.taskId;
  const ticket = viewGate.start(requestedJobId);
  const options = ticket.signal ? {signal: ticket.signal} : {};
  let next;
  try {
    next = await api('/api/workspaces/jobs/' + encodeURIComponent(requestedJobId), options);
  } catch (error) {
    /* A stale failure must never overwrite the newly selected job's state. */
    if (!viewGate.isCurrent(ticket) || state.taskId !== requestedJobId) return;
    throw error;
  }
  if (!viewGate.isCurrent(ticket) || state.taskId !== requestedJobId) return;
  state.view = next;
  state.error = null;
  render();
  scheduleRefresh();
}

function scheduleRefresh() {
  clearTimeout(pollTimer);
  const execution = (((state.view && state.view.patch_review) || {}).start || {}).execution || {};
  if (state.taskId && !execution.terminal
      && ['queued', 'running', 'cancel_requested'].includes(execution.status)) {
    pollTimer = setTimeout(async () => {
      try { if (state.taskId) await loadView(); }
      catch (error) { state.error = error.message; render(); }
    }, 900);
  }
}

async function act(path, options = {}) {
  if (state.busy) return;
  state.busy = true; state.error = null; render();
  try {
    const result = await api(path, options);
    if (result && result.workspace) state.view = result.workspace;
    await refreshTasks();
    if (state.taskId) await loadView();
  } catch (error) {
    state.error = error.message + (error.detail ? ' · ' + JSON.stringify(error.detail) : '');
  } finally {
    state.busy = false;
    render();
  }
}

async function uploadJob() {
  const binaryInput = document.getElementById('upload-binary');
  const caseInput = document.getElementById('upload-cases');
  const contractInput = document.getElementById('upload-contract');
  const defectInput = document.getElementById('upload-defect');
  const binary = binaryInput && binaryInput.files[0];
  if (!binary) { state.error = 'binary_required'; render(); return; }
  state.busy = true; state.error = null; render();
  try {
    const caseFiles = [];
    for (const file of Array.from((caseInput && caseInput.files) || [])) {
      caseFiles.push({name: file.name, content_base64: await fileBase64(file)});
    }
    const payload = {
      binary_name: binary.name,
      binary_base64: await fileBase64(binary),
      case_files: caseFiles,
      defect: (defectInput && defectInput.value) || '',
      repair_backend: 's1',
      execution_backend: 'github-linux',
      idempotency_key: (crypto.randomUUID ? crypto.randomUUID() : String(Date.now())),
    };
    const contract = contractInput && contractInput.files[0];
    if (contract) {
      payload.contract_name = contract.name || 'contract.json';
      payload.contract_base64 = await fileBase64(contract);
    }
    const response = await api('/api/tasks/upload', {method: 'POST', body: payload});
    state.taskId = response.job_id || (response.task && response.task.id) || null;
    state.defect = '';
    await refreshTasks();
    if (state.taskId) await loadView();
  } catch (error) {
    state.error = error.message + (error.detail ? ' · ' + JSON.stringify(error.detail) : '');
  } finally {
    state.busy = false;
    render();
  }
}

async function saveAuthoringRequest() {
  const input = document.getElementById('authoring-request-file');
  const file = input && input.files[0];
  if (!file) { state.error = 'authoring_request_file_required'; render(); return; }
  let request;
  try { request = JSON.parse(await file.text()); } catch { state.error = 'authoring_request_invalid_json'; render(); return; }
  await act('/api/workspaces/jobs/' + encodeURIComponent(state.taskId) + '/authoring-request', {method: 'PUT', body: request});
}

async function runAuthoring() {
  await act('/api/workspaces/jobs/' + encodeURIComponent(state.taskId) + '/authoring', {method: 'POST', body: {}});
}

async function approveStrategy() {
  const input = document.getElementById('approver-label');
  const approver = (input && input.value.trim()) || 'human_reviewer';
  const view = state.view;
  const digest = view && view.patch_review ? view.patch_review.review.approval_binding_digest : null;
  if (!digest) { state.error = 'approval_binding_digest_missing'; render(); return; }
  await act('/api/workspaces/jobs/' + encodeURIComponent(state.taskId) + '/approve', {
    method: 'POST',
    body: {expected_review_binding_digest: digest, approver},
  });
}

async function startExecution() {
  const view = state.view;
  const digest = view && view.patch_review ? view.patch_review.review.approval_binding_digest : null;
  if (!digest) { state.error = 'approval_binding_digest_missing'; render(); return; }
  const key = (crypto.randomUUID ? crypto.randomUUID() : String(Date.now()));
  await act('/api/workspaces/jobs/' + encodeURIComponent(state.taskId) + '/start', {
    method: 'POST',
    headers: {'Idempotency-Key': key},
    body: {expected_review_binding_digest: digest},
  });
}

async function cancelExecution() {
  const execution = state.view && state.view.execution;
  await act('/api/workspaces/jobs/' + encodeURIComponent(state.taskId) + '/cancel', {
    method: 'POST',
    body: {run_id: execution && execution.run_id},
  });
}

function renderHeader() {
  return el('header', {class: 'top'},
    el('div', {}, el('h1', {}, 'BinaryRepair · 修复详情'), el('div', {class: 'muted'}, '四个阶段的完整记录与操作入口 · 与 Chat 共用同一份持久化结果')),
    el('nav', {},
      el('a', {href: '/ui/chat/'}, '通用修复 / General repair'),
      el('a', {href: '/ui/index.html'}, '归档 / Archive'),
      el('a', {href: '/welcome'}, '欢迎页 / Welcome'),
    ),
  );
}

function renderSidebar() {
  const list = el('ul', {class: 'job-list'}, ...state.tasks.map(job => el('li', {},
    el('button', {
      type: 'button', 'aria-current': job.job_id === state.taskId ? 'true' : 'false',
      onclick: async () => { state.taskId = job.job_id; state.error = null; await loadView(); },
    }, el('strong', {}, job.job_id), el('div', {class: 'muted'}, (job.binary_name || '—') + ' · ' + (job.phase || job.admission_status || '—')),
           el('div', {}, badge(job.claim_status || 'not_run', statusKind(job.claim_status)))))));
  return el('aside', {class: 'panel'},
    el('h2', {}, 'Job Workspace · 任务工作区'),
    el('p', {class: 'muted'}, '这里只列 general_upload 通用任务；旧版对话与固定样例演示留在兼容入口，不会混入通用 S1。'),
    el('h3', {}, '上传未注册 ELF（公开 upload / RepairJob 路径）'),
    el('label', {for: 'upload-binary'}, 'ELF 文件（binary）'),
    el('input', {id: 'upload-binary', type: 'file', accept: '.elf,.bin,.o'}),
    el('label', {for: 'upload-cases'}, 'Case files（结构化 JSON，可多选）'),
    el('input', {id: 'upload-cases', type: 'file', multiple: true, accept: '.json'}),
    el('label', {for: 'upload-contract'}, '冻结合同 RepairContractV1（JSON，可选）'),
    el('input', {id: 'upload-contract', type: 'file', accept: '.json'}),
    el('label', {for: 'upload-defect'}, '任务目标 / 已知缺陷说明（可选）'),
    el('input', {id: 'upload-defect', type: 'text', value: state.defect || '',
      oninput: event => { state.defect = event.currentTarget.value; }}),
    el('div', {class: 'row', style: 'margin-top:10px'},
      el('button', {type: 'button', class: 'primary', disabled: state.busy, onclick: uploadJob}, state.busy ? '提交中…' : '上传并创建 Job')),
    el('h3', {}, '通用任务列表'),
    state.tasks.length ? list : el('p', {class: 'muted'}, '尚无 general_upload 任务。'),
  );
}

function renderJobWorkspace(job, view) {
  const contract = job.contract || {};
  const cases = job.case_set || {};
  const progress = job.progress || {};
  const execution = progress.execution || view.execution || {};
  return el('section', {},
    el('h2', {}, 'Job Workspace · 任务工作区'),
    kv([
      ['job_id', job.job_id], ['intake_mode', job.intake_mode], ['path', job.path],
      ['phase', job.phase], ['lifecycle_state', badge(job.lifecycle_state)],
      ['executable', String(job.executable)], ['static_only', String(job.static_only)],
      ['admission', badge(job.admission && job.admission.status)],
      ['admission reason_codes', (job.admission && job.admission.reason_codes || []).join(', ') || '—'],
      ['refusal', job.refusal ? job.refusal.message : '—'],
      ['execution', [badge(execution.status || 'idle'), execution.timed_out ? ' · timed_out' : '', execution.reason_code ? ' · ' + execution.reason_code : '']],
    ]),
    el('h3', {}, 'Requirements / 需求与拒绝原因'),
    el('ul', {}, ...(job.requirements || []).map(row => el('li', {class: row.satisfied ? 'req-ok' : 'req-missing'}, row.code + ' — ' + row.message))),
    el('h3', {}, 'Frozen contract / 冻结合同'),
    contract.available
      ? el('details', {class: 'gw-more'}, el('summary', {}, '查看冻结合同原文（技术 JSON）'), pre(contract.document))
      : el('div', {class: 'notice bad'}, 'contract unavailable: ' + (contract.error || 'missing')),
    el('h3', {}, 'Case set / 冻结用例集'),
    kv([['case_set_sha256', cases.case_set_sha256], ['case_bundle_sha256', cases.case_bundle_sha256], ['counts', JSON.stringify(cases.counts || {})]]),
    el('table', {}, el('thead', {}, el('tr', {}, ...['case_id', 'kind', 'validation_status', 'expectation'].map(h => el('th', {}, h)))),
      el('tbody', {}, ...(cases.records || []).map(row => el('tr', {},
        el('td', {}, row.case_id), el('td', {}, row.kind), el('td', {}, row.validation_status), el('td', {class: 'mono'}, JSON.stringify(row.expectation)))))),
    el('h3', {}, 'Timeline / 任务时间线（Journal H11）'),
    el('ol', {class: 'timeline'}, ...(job.timeline || []).map(record => el('li', {},
      el('span', {class: 'mono'}, '#' + record.seq + ' ' + record.type + ' ' + (record.source || '') + ' ' + (record.step_id || '')),
      ' · ' + (record.ts || ''),
      el('div', {class: 'mono muted'}, JSON.stringify(record.payload).slice(0, 320))))),
  );
}

function renderBinaryFinding(view) {
  const finding = view.binary_finding || {};
  const profile = finding.binary_profile || {};
  return el('section', {},
    el('h2', {}, 'Binary & Finding · 二进制与发现'),
    el('h3', {}, 'Binary Metadata / 二进制档案'),
    kv([
      ['name', profile.name], ['sha256', profile.sha256], ['size', profile.size],
      ['format', profile.format], ['architecture', profile.architecture],
      ['artifact_ref', profile.artifact_ref],
    ]),
    el('h3', {}, 'Bounded facts / 有界静态事实'),
    pre(profile.elf || null),
    el('h3', {}, 'Finding state / 漏洞假设与发现状态'),
    kv([
      ['finding.status', badge(finding.finding && finding.finding.status)],
      ['reason_codes', (finding.finding && finding.finding.reason_codes || []).join(', ') || '—'],
      ['summary', finding.finding && finding.finding.summary || '—'],
      ['finding_id', finding.finding && finding.finding.finding_id || '—'],
      ['artifact_kind', finding.artifact_kind || '—'],
    ]),
    el('h3', {}, 'Support / Refusal / 支持范围与拒绝原因'),
    kv([
      ['supported', String(finding.support && finding.support.supported)],
      ['admission_status', finding.support && finding.support.admission_status],
      ['reason_codes', (finding.support && finding.support.reason_codes || []).join(', ') || '—'],
      ['refusal', finding.support && finding.support.refusal ? finding.support.refusal.message : '—'],
    ]),
    el('h3', {}, 'Oracle Profile / Scope · Capability'),
    renderOracle(finding.oracle || {}),
    kv([
      ['capability available', String((finding.capability || {}).available)],
      ['capability id', (finding.capability || {}).capability_id || '—'],
      ['capability version', (finding.capability || {}).version || '—'],
      ['capability profile sha256', (finding.capability || {}).profile_sha256 || '—'],
      ['capability binding sha256', (finding.capability || {}).capability_profile_sha256 || '—'],
      ['capability errors', ((finding.capability || {}).errors || []).join(', ') || '—'],
      ['capability note', (finding.capability || {}).note || '—'],
    ]),
  );
}

function renderOracle(oracle) {
  return el('div', {},
    kv([
      ['oracle.state', badge(oracle.state || 'not_run', oracle.oracle_invalid ? 'bad' : '')],
      ['profile_id', oracle.profile_id || 'not_persisted'],
      ['profile_version', oracle.profile_version ?? '—'],
      ['profile_sha256', oracle.profile_sha256 || '—'],
      ['oracle_validation_status', oracle.validation_status || 'not_run'],
      ['required_checks', (oracle.required_checks || []).join(', ') || '—'],
      ['unsupported_checks', (oracle.unsupported_checks || []).join(', ') || '—'],
      ['not_checked', (oracle.not_checked || []).join(', ') || '—'],
      ['excluded_criteria', (oracle.excluded_criteria || []).join(', ') || '—'],
      ['limitations', (oracle.limitations || []).join(' | ') || '—'],
      ['note', oracle.note || '—'],
    ]),
    oracle.oracle_invalid ? el('div', {class: 'notice bad'}, 'ORACLE_INVALID · 该 Oracle 无效，归因为 NEEDS_REQUIREMENTS，不产生 REJECTED/VERIFIED。') : null,
  );
}

function renderPatchReview(view) {
  const patch = view.patch_review || {};
  const strategy = patch.strategy || {};
  const descriptor = strategy.descriptor || {};
  const review = patch.review || {};
  const start = patch.start || {};
  const execution = start.execution || {};
  const candidate = patch.candidate || {};
  const manifest = patch.manifest || {};
  const diff = patch.diff || {};
  const approved = Boolean(review.approved);
  const canApprove = Boolean(review.can_approve);
  const canStart = Boolean(start.can_start);
  return el('section', {},
    el('h2', {}, 'Patch Review · 补丁审查'),
    el('h3', {}, 'StrategyArtifact / 冻结策略'),
    kv([
      ['strategy.status', badge(strategy.status)],
      ['artifact_ref', descriptor.artifact_ref || '—'],
      ['size', descriptor.size ?? '—'],
      ['sha256', descriptor.sha256 || '—'],
      ['schema', descriptor.schema || '—'],
      ['CAS available', String((strategy.cas || {}).available)],
      ['CAS error', (strategy.cas || {}).error || '—'],
      ['authoring', (strategy.authoring || {}).status || 'not_requested'],
      ['authoring reason_codes', ((strategy.authoring || {}).reason_codes || []).join(', ') || '—'],
      ['authoring errors', JSON.stringify((strategy.authoring || {}).errors || [])],
    ]),
    strategy.artifact ? pre(strategy.artifact) : el('div', {class: 'notice warn'}, '尚无冻结的 StrategyArtifactV1。请先提交 Authoring Request 并触发 authoring。'),
    el('h3', {}, 'Authoring request / 结果（公开 authoring CLI）'),
    kv([
      ['request available', String((strategy.authoring_request || {}).available)],
      ['request schema', (strategy.authoring_request || {}).schema_version || '—'],
      ['provider', JSON.stringify((strategy.authoring_request || {}).provider || null)],
      ['provider note', 'provider key 仅存在 host 环境，不进入请求/浏览器/证据'],
    ]),
    el('div', {class: 'row'},
      el('input', {id: 'authoring-request-file', type: 'file', accept: '.json', style: 'max-width:260px'}),
      el('button', {type: 'button', disabled: state.busy, onclick: saveAuthoringRequest}, '保存 Authoring Request'),
      el('button', {type: 'button', class: 'primary', disabled: state.busy, onclick: runAuthoring}, '生成策略 (Author)'),
    ),
    strategy.provenance ? el('div', {}, el('h3', {}, 'Authoring provenance'), pre(strategy.provenance)) : null,
    el('h3', {}, 'Allowed edit scope / Resource bounds（来自冻结合同）'),
    pre(patch.contract_scope || {}),
    el('h3', {}, 'Human review & approval / 人工审核与批准'),
    kv([
      ['review.status', badge(review.status, approved ? 'ok' : 'warn')],
      ['approved', String(approved)],
      ['approver', (review.approval || {}).approver || (review.approval || {}).reviewer_label || '—'],
      ['approved_at', (review.approval || {}).approved_at || '—'],
      ['binding_digest', review.approval_binding_digest || review.review_binding_digest || '—'],
      ['approval_errors', JSON.stringify(review.approval_errors || [])],
      ['approval_policy_version', review.approval_policy_version || '—'],
    ]),
    el('div', {class: 'row'},
      el('input', {id: 'approver-label', type: 'text', placeholder: '审批人标识（human reviewer）', value: '', style: 'max-width:220px'}),
      el('button', {type: 'button', class: 'primary', disabled: state.busy || !canApprove, onclick: approveStrategy}, '批准当前策略绑定'),
    ),
    canApprove ? null : el('div', {class: 'notice warn'}, '当前不可批准：' + ((review.approve_disabled_reasons || []).join(', ') || '—')),
    el('h3', {}, 'Start / 执行（统一 runner → Jobs CLI 边界）'),
    kv([
      ['can_start', String(canStart)],
      ['disabled_reasons', (start.disabled_reasons || []).join(', ') || '—'],
      ['runner_entry', start.runner_entry || '—'],
      ['execution.run_id', execution.run_id || '—'],
      ['execution.status', badge(execution.status || 'idle')],
      ['execution.terminal', String(Boolean(execution.terminal))],
      ['execution.timed_out', String(Boolean(execution.timed_out))],
      ['execution.reason_code', execution.reason_code || '—'],
    ]),
    el('div', {class: 'row'},
      el('button', {type: 'button', class: 'primary', disabled: state.busy || !canStart || !approved, onclick: startExecution}, 'Start（仅当前批准可用）'),
      el('button', {type: 'button', disabled: state.busy || !(execution.run_id && !execution.terminal), onclick: cancelExecution}, 'Cancel / 取消'),
      el('button', {type: 'button', disabled: state.busy, onclick: loadView}, '刷新 / Refresh'),
    ),
    execution.timed_out ? el('div', {class: 'notice bad'}, '执行超时 (s1_service_timeout)，不得视为成功。') : null,
    execution.terminal && execution.status === 'cancelled' ? el('div', {class: 'notice warn'}, '执行已取消 (user_cancelled)，不会留下成功状态。') : null,
    el('h3', {}, 'Candidate / Manifest / Diff（仅显示已持久化证据）'),
    kv([
      ['candidate.available', String(Boolean(candidate.available))],
      ['candidate.sha256', candidate.sha256 || '—'],
      ['candidate.size', candidate.size ?? '—'],
      ['candidate.reason', candidate.reason || '—'],
      ['manifest.available', String(Boolean(manifest.available))],
      ['manifest.sha256', manifest.sha256 || '—'],
      ['manifest.reason', manifest.reason || '—'],
      ['diff.available', String(Boolean(diff.available))],
    ]),
    (diff.changed_ranges || []).length ? el('table', {}, el('thead', {}, el('tr', {}, ...['name', 'offset', 'length', 'preimage', 'postimage'].map(h => el('th', {}, h)))),
      el('tbody', {}, ...diff.changed_ranges.map(row => el('tr', {},
        el('td', {}, row.name || '—'), el('td', {}, row.offset ?? '—'), el('td', {}, row.length ?? '—'),
        el('td', {class: 'mono'}, row.preimage || '—'), el('td', {class: 'mono'}, row.postimage || '—'))))) : el('p', {class: 'muted'}, '尚无 edit manifest 差异范围。'),
  );
}

function renderEvidenceRelease(view) {
  const ev = view.evidence_release || {};
  const claim = ev.claim || {};
  const verification = ev.verification || {};
  const proofs = ev.proofs || {};
  const oracle = ev.oracle || {};
  const attestation = ev.attestation || {};
  const failure = ev.failure_attribution || {};
  const bundle = ev.evidence_bundle || {};
  const releaseEnv = ev.release_envelope || {};
  const release = ev.release || {};
  const approval = ev.approval || {};
  const integrity = ev.integrity || {};
  const verified = claim.status === 'verified';
  const scope = claim.verified_scope || {};
  // Fail closed: a verification label is rendered only for a verified claim.
  // The artifact-kind label is a fallback for a verified claim whose label was
  // not copied into the projection; unverified/rejected/not_run claims never
  // show BINARY_REPAIR_VERIFIED/MITIGATION_VERIFIED.
  const label = verified
    ? (claim.verification_label || VERIFICATION_LABELS[ev.artifact_kind] || null)
    : null;
  const scopeBlock = verified ? el('div', {class: 'notice ok'},
    el('strong', {}, label || 'VERIFICATION_LABEL_MISSING'), ' · ', el('span', {}, scope.scope_label || 'VERIFIED within declared scope'),
    el('div', {}, 'artifact_kind: ', ev.artifact_kind || '—', ' · scope artifact_kind: ', scope.artifact_kind || '—'),
    el('div', {}, 'required_checks: ', (scope.required_checks || []).join(', ') || '—'),
    el('div', {}, 'not_checked: ', (scope.not_checked || []).join(', ') || '—'),
    el('div', {}, 'excluded_criteria: ', (scope.excluded_criteria || []).join(', ') || '—'),
    el('div', {}, 'limitations: ', (scope.limitations || []).join(' | ') || '—'),
  ) : el('div', {class: 'notice ' + (claim.status === 'rejected' || claim.status === 'unsupported' ? 'bad' : claim.status === 'unverified' || claim.status === 'needs_requirements' ? 'warn' : '')},
    'Claim state: ', badge(claim.state || 'NOT_RUN', statusKind(claim.status)),
    claim.persisted_status ? ' · persisted_status=' + claim.persisted_status + '（未渲染为 VERIFIED）' : '',
    el('div', {}, 'reason_codes: ', (claim.reason_codes || []).join(', ') || '—'),
    el('div', {}, 'integrity issues: ', ((claim.integrity || {}).issues || []).join(', ') || '—'),
  );
  return el('section', {},
    el('h2', {}, 'Evidence & Release · 证据与发布'),
    el('h3', {}, 'Claim / 持久化 Verifier 结论'),
    el('span', {class: 'muted'}, 'state: ', stateLabel(claim.status)),
    state.error ? el('div', {class: 'notice bad'}, state.error) : null,
    kv([
      ['claim.status', badge(claim.status || 'not_run', statusKind(claim.status))],
      ['claim.persisted_status', claim.persisted_status || '—'],
      ['claim.source', claim.source || '—'],
      ['artifact_kind', ev.artifact_kind || '—'],
      ['verification_label', label || '—'],
      ['writer', claim.writer || '—'],
      ['signed_by_verify', String(Boolean(claim.signed_by_verify))],
      ['verdict_record_sha256', claim.verdict_record_sha256 || '—'],
      ['reason_codes', (claim.reason_codes || []).join(', ') || '—'],
    ]),
    scopeBlock,
    el('h3', {}, 'Failure attribution / 失败归因'),
    kv([
      ['state', badge(failure.state || 'NOT_RUN', statusKind(claim.status))],
      ['oracle_invalid', String(Boolean(failure.oracle_invalid))],
      ['oracle_label', failure.oracle_label || '—'],
      ['rejected', String(Boolean(failure.rejected))],
      ['unverified', String(Boolean(failure.unverified))],
      ['not_run', String(Boolean(failure.not_run))],
      ['unsupported', String(Boolean(failure.unsupported))],
      ['needs_requirements', String(Boolean(failure.needs_requirements))],
      ['uncertain', String(Boolean(failure.uncertain))],
      ['budget_exhausted', String(Boolean(failure.budget_exhausted))],
    ]),
    el('h3', {}, 'Verification / Oracle Profile & Scope'),
    kv([
      ['verification.status', badge(verification.status || 'not_run', statusKind(verification.status))],
      ['verification.source', verification.source || '—'],
      ['oracle.state', badge(oracle.state || 'not_run', oracle.oracle_invalid ? 'bad' : '')],
      ['oracle_profile', JSON.stringify(verification.oracle_profile || null)],
      ['oracle_validation_status', verification.oracle_validation_status || 'not_run'],
      ['oracle_validation_reason_codes', (verification.oracle_validation_reason_codes || []).join(', ') || '—'],
      ['required_checks', (verification.required_checks || []).join(', ') || '—'],
      ['unsupported_checks', (verification.unsupported_checks || []).join(', ') || '—'],
      ['not_checked', (verification.not_checked || []).join(', ') || '—'],
    ]),
    el('h3', {}, 'Proofs / 证明状态（仅持久化）'),
    el('table', {}, el('thead', {}, el('tr', {}, ...['proof', 'status', 'required', 'binding', 'sha256', 'record_available', 'checker'].map(h => el('th', {}, h)))),
      el('tbody', {}, ...['behaviour', 'compliance', 'backend_specific'].map(kind => {
        const proof = proofs[kind] || {};
        return el('tr', {}, el('td', {}, kind), el('td', {}, badge(proof.status || 'not_run', statusKind(proof.status))),
          el('td', {}, String(Boolean(proof.required))), el('td', {}, proof.binding || '—'),
          el('td', {class: 'mono'}, proof.sha256 || '—'), el('td', {}, String(Boolean(proof.record_available))),
          el('td', {}, proof.checker || '—'));
      }))),
    el('h3', {}, 'Guest Attestation / 执行环境证明'),
    kv([
      ['available', String(Boolean(attestation.available))],
      ['attestation_level', attestation.attestation_level || 'not_available'],
      ['trust_root', attestation.trust_root || 'not_declared'],
      ['source', attestation.source || '—'],
      ['guest_record_sha256', attestation.guest_record_sha256 || '—'],
      ['note', attestation.note || '—'],
    ]),
    attestation.environment ? pre(attestation.environment) : el('p', {class: 'muted'}, '当前构建无生产 GuestBackend attestation；behaviour 为 not_run，Claim 不能为 verified。'),
    el('h3', {}, 'Approval / 人工审批记录'),
    kv([
      ['approved', String(Boolean(approval.approved))],
      ['approver', approval.approver || approval.reviewer_label || '—'],
      ['approved_at', approval.approved_at || '—'],
      ['binding_digest', approval.binding_digest || '—'],
      ['revoked_reason', JSON.stringify(approval.revoked_reason || null)],
    ]),
    el('h3', {}, 'Candidate CAS Integrity / 候选完整性复核'),
    integrity.ok === false
      ? el('div', {class: 'notice bad'},
          'Candidate CAS integrity failed (read-only inspection): ',
          (integrity.issues || []).join(', ') || 'integrity_error',
          integrity.claim_preserved === false ? ' · persisted verified claim not rendered as verified' : '')
      : null,
    kv([
      ['integrity.status', badge(integrity.status || 'not_available', integrity.ok === false ? 'bad' : statusKind(integrity.status))],
      ['integrity.applicable', String(Boolean(integrity.applicable))],
      ['integrity.ok', String(Boolean(integrity.ok))],
      ['integrity.claim_preserved', String(Boolean(integrity.claim_preserved))],
      ['integrity.issues', (integrity.issues || []).join(', ') || '—'],
      ['integrity.warnings', (integrity.warnings || []).join(', ') || '—'],
      ['candidate.declared_sha256', ((integrity.candidate || {}).declared_sha256) || '—'],
      ['candidate.actual_sha256', ((integrity.candidate || {}).actual_sha256) || '—'],
      ['candidate.available', String(Boolean((integrity.candidate || {}).available))],
      ['manifest.available', String(Boolean((integrity.manifest || {}).available))],
      ['manifest.candidate_sha256', ((integrity.manifest || {}).candidate_sha256) || '—'],
      ['verifier_executed', String(Boolean(integrity.verifier_executed))],
      ['outcome_mutated', String(Boolean(integrity.outcome_mutated))],
    ]),
    el('h3', {}, 'Candidate / Manifest / Evidence bindings'),
    kv([
      ['bindings', JSON.stringify(ev.bindings || {})],
      ['capability.available', String(Boolean((ev.capability || {}).available))],
      ['capability.id', (ev.capability || {}).capability_id || '—'],
      ['capability.version', (ev.capability || {}).version || '—'],
      ['capability.artifact', (ev.capability || {}).capability_profile_sha256 || '—'],
      ['capability.profile_sha256', (ev.capability || {}).profile_sha256 || '—'],
      ['capability.errors', ((ev.capability || {}).errors || []).join(', ') || '—'],
    ]),
    pre(ev.bindings || {}),
    pre({candidate: ev.candidate || {}, manifest: (ev.manifest || {}).document || null}),
    el('h3', {}, 'RepairVerificationEvidenceBundleV1（独立证据包）'),
    kv([
      ['concept', bundle.concept || 'RepairVerificationEvidenceBundleV1'],
      ['available', String(Boolean(bundle.available))],
      ['status', bundle.status || 'unavailable'],
      ['artifact_ref', bundle.artifact_ref || '—'],
      ['file_sha256', bundle.file_sha256 || '—'],
      ['expected_bundle_sha256_from_outcome', bundle.expected_bundle_sha256_from_outcome || '—'],
      ['error', bundle.error || '—'],
      ['unavailable_reason', bundle.unavailable_reason || '—'],
    ]),
    bundle.record ? pre(bundle.record) : el('div', {class: 'notice warn'}, '不可用：' + (bundle.unavailable_reason || 'not persisted')),
    el('h3', {}, 'RepairReleaseEnvelopeV1（独立发布包络，不回写证据包）'),
    kv([
      ['concept', releaseEnv.concept || 'RepairReleaseEnvelopeV1'],
      ['available', String(Boolean(releaseEnv.available))],
      ['status', releaseEnv.status || 'unavailable'],
      ['artifact_ref', releaseEnv.artifact_ref || '—'],
      ['file_sha256', releaseEnv.file_sha256 || '—'],
      ['expected_release_envelope_sha256_from_outcome', releaseEnv.expected_release_envelope_sha256_from_outcome || '—'],
      ['unavailable_reason', releaseEnv.unavailable_reason || '—'],
      ['release.status', release.status || 'not_requested'],
      ['release.release_envelope_sha256', release.release_envelope_sha256 || '—'],
      ['release.warning', release.warning || '—'],
    ]),
    releaseEnv.record ? pre(releaseEnv.record) : el('div', {class: 'notice warn'}, '不可用：' + (releaseEnv.unavailable_reason || 'not persisted')),
    el('h3', {}, 'Verified Scope / Limitations'),
    pre({verified_scope: ev.verified_scope || null, limitations: ev.limitations || [], not_checked: ev.not_checked || [], excluded_criteria: ev.excluded_criteria || []}),
    el('h3', {}, 'Provenance / 持久化来源'),
    pre(ev.provenance || {}),
  );
}

function renderWorkspaceTabs() {
  const tabs = [
    ['job', 'Job Workspace · 任务工作区'],
    ['binary', 'Binary & Finding · 二进制与发现'],
    ['patch', 'Patch Review · 补丁审查'],
    ['evidence', 'Evidence & Release · 证据与发布'],
  ];
  return el('div', {class: 'tabs', role: 'tablist'}, ...tabs.map(([id, text]) => el('button', {
    type: 'button', role: 'tab', 'aria-selected': state.tab === id ? 'true' : 'false',
    onclick: () => { state.tab = id; render(); },
  }, text)));
}

function renderOverview(view) {
  const job = view.job_workspace || {};
  const patch = view.patch_review || {};
  const claim = (view.evidence_release || {}).claim || {};
  const review = patch.review || {};
  const execution = ((patch.start || {}).execution) || {};
  const admission = job.admission && job.admission.status;
  const lines = [
    '准入：' + (admission === 'accepted' ? '通过静态检查' : String(admission || '待处理')),
    '策略：' + (patch.strategy && patch.strategy.status === 'authored' ? 'AI 已生成可审阅的修复策略' : String((patch.strategy || {}).status || '尚未生成')),
    '审批：' + (review.approved ? '已由 ' + (review.reviewer_label || '人工') + ' 批准' : review.status === 'pending_review' ? '等待人工审阅与批准' : String(review.status || '未开始')),
    '执行：' + (execution.status === 'completed' ? '已完成' : execution.status === 'failed' ? '失败' : ['queued', 'running', 'cancel_requested'].includes(execution.status) ? '正在进行' : '尚未开始'),
    '证据：' + (claim.status === 'verified' ? '行为与合规证明均通过，已验证' : claim.status === 'unverified' ? '未验证（缺少必需的行为证明）' : String(claim.status || '未运行')),
  ];
  let next = '按顺序完成策略、审批与执行；每一步以持久化记录为准。';
  if (review.status === 'pending_review') next = '下一步：在 Patch Review · 补丁审查里核对策略，填写审批人并批准，然后点击 Start。';
  else if (review.approved && (!execution.status || execution.status === 'idle')) next = '你已批准策略。下一步：在 Patch Review · 补丁审查里点击 Start。';
  else if (['queued', 'running', 'cancel_requested'].includes(execution.status)) next = '执行正在进行，页面会自动刷新状态。';
  else if (execution.status === 'completed' && claim.status === 'unverified') next = '执行和合规检查已经完成，但缺少真实 guest 的行为证明；当前结论只是未验证，不是通过。';
  else if (execution.status === 'failed') next = '执行失败：请查看任务时间线与 Evidence & Release，确认失败原因。';
  else if (claim.status === 'verified') next = '行为证明和独立合规证明均已通过，结论为已验证。';
  return el('section', {class: 'gw-overview', 'aria-label': '当前情况摘要'},
    el('h2', {}, '现在是什么情况？'),
    el('ul', {}, ...lines.map(line => el('li', {}, line))),
    el('p', {class: 'gw-overview-next'}, next),
    el('p', {class: 'muted'}, '下方保留完整记录、原文和操作控件；界面只展示持久化结果，不自行判定通过。'));
}

function render() {
  if (!app) return;
  if (headless) {
    /* The Chat shell renders only persisted projections. Include every
     * UI-affecting projection field instead of a hand-picked subset, so a
     * change in any stage can never be hidden behind an unchanged signature. */
    const signature = JSON.stringify({
      taskId: state.taskId,
      busy: state.busy,
      error: state.error,
      tab: state.tab,
      defect: state.defect,
      tasks: state.tasks,
      view: state.view,
    });
    if (signature === headlessSignature) return;
    headlessSignature = signature;
    if (typeof onChange === 'function') queueMicrotask(() => onChange(state));
    return;
  }
  const view = state.view;
  let body;
  if (!state.taskId || !view) {
    body = el('section', {class: 'panel'}, el('h2', {}, '修复详情'),
      el('p', {class: 'muted'}, '请从 Chat 的“打开完整详情”进入一个通用任务。四个阶段共享同一份持久化结果，页面本身不计算裁决。'));
  } else {
    let content;
    if (state.tab === 'job') content = renderJobWorkspace(view.job_workspace || {}, view);
    else if (state.tab === 'binary') content = renderBinaryFinding(view);
    else if (state.tab === 'patch') content = renderPatchReview(view);
    else content = renderEvidenceRelease(view);
    body = el('section', {class: 'panel'},
      state.error ? el('div', {class: 'notice bad'}, state.error) : null,
      renderOverview(view),
      renderWorkspaceTabs(), content);
  }
  if (embedded) {
    const parts = [];
    if (showSidebar) parts.push(renderSidebar());
    if (!(state.taskId && view) && state.error) parts.push(el('div', {class: 'notice bad'}, state.error));
    parts.push(body);
    app.replaceChildren(el('div', {class: 'gw-root' + (showSidebar ? '' : ' gw-panel-only')},
      el('div', {class: 'gw-layout' + (showSidebar ? '' : ' gw-single')}, parts)));
  } else {
    app.replaceChildren(renderHeader(), el('main', {id: 'main', class: 'main-full'}, body));
  }
  if (typeof onChange === 'function') queueMicrotask(() => onChange(state));
}

async function boot() {
  const standalonePage = typeof location === 'undefined'
    || location.pathname === '/workspaces'
    || location.pathname.startsWith('/ui/workspaces');
  if (!mountedInChat && !standalonePage) return;
  try {
    const session = await api('/api/session');
    state.csrf = session.csrf_token;
    if (!mountedInChat) {
      const wanted = new URLSearchParams(location.search).get('job');
      if (wanted) state.taskId = wanted;
    }
    await refreshTasks();
    if (!state.taskId && state.tasks.length) state.taskId = state.tasks[0].job_id;
    if (state.taskId) await loadView();
  } catch (error) {
    state.error = 'session_unavailable: ' + error.message;
  }
  render();
}

export async function mountWorkspace(target, options = {}) {
  app = target;
  embedded = true;
  mountedInChat = true;
  showSidebar = options.showSidebar !== false;
  onChange = typeof options.onChange === 'function' ? options.onChange : null;
  headless = Boolean(options.headless);
  headlessSignature = '';
  clearTimeout(pollTimer);
  viewGate.invalidate();
  state.error = null;
  state.busy = false;
  state.tab = 'job';
  if (typeof options.defect === 'string') state.defect = options.defect;
  if (options.jobId) state.taskId = options.jobId;
  await boot();
}

export async function resetWorkspace() {
  clearTimeout(pollTimer);
  viewGate.invalidate();
  state.taskId = null;
  state.view = null;
  state.error = null;
  state.busy = false;
  state.tab = 'job';
  state.defect = '';
  try {
    await refreshTasks();
  } catch (error) {
    state.error = error.message;
  }
  render();
}

export async function openWorkspaceJob(jobId) {
  clearTimeout(pollTimer);
  viewGate.invalidate();
  state.taskId = jobId;
  state.tab = 'job';
  state.error = null;
  try {
    await refreshTasks();
    await loadView();
  } catch (error) {
    state.error = error.message + (error.detail ? ' · ' + JSON.stringify(error.detail) : '');
    state.view = null;
    render();
  }
}

boot();
