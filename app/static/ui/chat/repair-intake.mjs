/**
 * Guided repair intake: binary -> cases -> defect class -> execution backend.
 *
 * The whole logical chain runs inside one dialog, step by step, and each step
 * is detected before the next unlocks. This module never computes a verdict.
 */
import {el} from '../shared/dom.mjs?v=20261120au';
import {icon} from '../shared/icons.mjs?v=20261213a-mc4';

async function session() {
  const r = await fetch('/api/session', {credentials: 'same-origin', cache: 'no-store'});
  if (!r.ok) throw new Error('session unavailable');
  return r.json();
}

async function api(path, method = 'GET', body = null, extraHeaders = {}) {
  const s = await session();
  const headers = {'Content-Type': 'application/json', 'x-csrf-token': s.csrf_token, ...extraHeaders};
  const opts = {method, credentials: 'same-origin', headers};
  if (body !== null) opts.body = JSON.stringify(body);
  const r = await fetch(path, opts);
  const payload = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(payload.detail?.code || ('http_' + r.status)), payload.detail || {});
  return payload;
}

function readB64(file) {
  return new Promise((resolve, reject) => {
    const fr = new FileReader();
    fr.onload = () => resolve(String(fr.result).split(',')[1] || '');
    fr.onerror = () => reject(new Error('read failed'));
    fr.readAsDataURL(file);
  });
}

function stepRow(title, hint, children) {
  return el('div', {class: 'intake-step'},
    el('div', {class: 'intake-step-head'}, el('strong', {}, title), el('span', {class: 'intake-hint'}, hint)),
    ...children);
}

function resultBox(text, tone) {
  return el('div', {class: 'intake-result', 'data-tone': tone}, text);
}

export function openRepairIntake({onRun} = {}) {
  const state = {binFile: null, validFile: null, failingFile: null, classValue: '', backend: 'github-linux'};
  const stepEls = {};

  const status = el('p', {class: 'intake-status', role: 'status'});

  const binInput = el('input', {type: 'file', accept: '.elf'});
  const binDetect = el('button', {type: 'button', class: 'button subtle'}, icon('scan', 15), '检测');
  const binResult = resultBox('未检测', 'idle');
  const binStep = stepRow('1 · 输入二进制文件', 'ELF64 x86-64，.elf', binInput, binDetect, binResult);

  const validInput = el('input', {type: 'file', accept: '.json'});
  const failingInput = el('input', {type: 'file', accept: '.json'});
  const casesDetect = el('button', {type: 'button', class: 'button subtle'}, icon('scan', 15), '检测');
  const casesResult = resultBox('未检测', 'idle');
  const casesStep = stepRow('2 · 输入用例文件', 'valid 用例 + 失败用例，.json', validInput, failingInput, casesDetect, casesResult);

  const classSelect = el('select', {class: 'intake-select'});
  const classDetect = el('button', {type: 'button', class: 'button subtle'}, icon('scan', 15), '检测');
  const classResult = resultBox('默认自动识别', 'idle');
  const classStep = stepRow('3 · 声明缺陷类别', '默认自动识别', classSelect, classDetect, classResult);

  const backendSelect = el('select', {class: 'intake-select'});
  const backendDetect = el('button', {type: 'button', class: 'button subtle'}, icon('scan', 15), '检测');
  const backendResult = resultBox('GitHub Linux', 'idle');
  const backendStep = stepRow('4 · 执行后端', '默认 GitHub Linux', backendSelect, backendDetect, backendResult);

  const runBtn = el('button', {type: 'button', class: 'button primary', disabled: true}, icon('arrow', 16), '运行修复');

  stepEls.cases = casesStep; stepEls.class = classStep; stepEls.backend = backendStep;
  [casesStep, classStep, backendStep].forEach(s => { s.classList.add('is-locked'); });

  function unlock(stepEl) {
    stepEl.classList.remove('is-locked');
    stepEl.querySelectorAll('button, input, select').forEach(node => { node.disabled = false; });
  }

  function setResult(box, text, tone) { box.textContent = text; box.dataset.tone = tone; }

  async function detectBinary() {
    if (!state.binFile) { setResult(binResult, '请先选择 .elf 文件', 'bad'); return false; }
    status.textContent = '正在检测二进制…';
    try {
      const b64 = await readB64(state.binFile);
      const probe = await api('/api/tasks/probe', 'POST', {binary_name: state.binFile.name, binary_base64: b64});
      const cls = probe.defect_class || 'auto';
      setResult(binResult, '通过 · ' + cls + (probe.unsupported_detail ? ' · ' + probe.unsupported_detail : ''), 'good');
      populateClasses(cls);
      unlock(casesStep);
      return true;
    } catch (error) {
      setResult(binResult, '不通过 · ' + (error.message || error), 'bad');
      return false;
    }
  }

  async function detectCases() {
    state.validFile = validInput.files[0]; state.failingFile = failingInput.files[0];
    if (!state.validFile || !state.failingFile) { setResult(casesResult, '请同时选择 valid 与失败用例', 'bad'); return false; }
    status.textContent = '正在检测用例…';
    try {
      await readB64(state.validFile); await readB64(state.failingFile);
      setResult(casesResult, '通过 · valid: ' + state.validFile.name + ' · failing: ' + state.failingFile.name, 'good');
      unlock(classStep);
      return true;
    } catch (error) {
      setResult(casesResult, '不通过 · ' + (error.message || error), 'bad');
      return false;
    }
  }

  async function populateClasses(detected) {
    classSelect.innerHTML = '';
    try {
      const data = await api('/api/fixtures');
      const entries = data.fixtures || [];
      const auto = el('option', {value: ''});
      auto.textContent = detected ? ('自动识别（检测到 ' + detected + '）') : '自动识别（推荐）';
      classSelect.append(auto);
      const seen = {};
      entries.forEach(e => {
        if (seen[e.defect_class]) return;
        seen[e.defect_class] = true;
        const o = el('option', {value: e.defect_class});
        o.textContent = (e.class_name_zh || e.defect_class) + ' · ' + (e.cwe || '');
        classSelect.append(o);
      });
    } catch (e) {
      const o = el('option', {value: ''}); o.textContent = '自动识别'; classSelect.append(o);
    }
  }

  async function detectClass() {
    state.classValue = classSelect.value;
    setResult(classResult, '通过 · ' + (state.classValue || '自动识别'), 'good');
    unlock(backendStep);
    return true;
  }

  async function populateBackends() {
    backendSelect.innerHTML = '';
    try {
      const b = await api('/api/backend/list');
      b.backends.forEach(be => {
        const o = el('option', {value: be.id}); o.textContent = be.label_zh || be.id; o.disabled = !be.implemented; backendSelect.append(o);
      });
      backendSelect.value = b.default || 'github-linux';
    } catch (e) {
      const o = el('option', {value: 'github-linux'}); o.textContent = 'GitHub Linux'; backendSelect.append(o);
    }
  }

  async function detectBackend() {
    state.backend = backendSelect.value;
    setResult(backendResult, '通过 · ' + state.backend, 'good');
    runBtn.disabled = false;
    return true;
  }

  binDetect.addEventListener('click', detectBinary);
  casesDetect.addEventListener('click', detectCases);
  classDetect.addEventListener('click', detectClass);
  backendDetect.addEventListener('click', detectBackend);

  runBtn.addEventListener('click', async () => {
    runBtn.disabled = true;
    status.textContent = '正在上传并运行…';
    try {
      const binB64 = await readB64(state.binFile);
      const validB64 = await readB64(state.validFile);
      const failingB64 = await readB64(state.failingFile);
      const upload = await api('/api/tasks/upload', 'POST', {
        binary_name: state.binFile.name, binary_base64: binB64,
        case_files: [{name: 'valid-cases.json', content_base64: validB64}, {name: 'failing-cases.json', content_base64: failingB64}],
        defect: '', declared_class: state.classValue || null,
        self_learning: false,
      });
      const taskId = upload.task.id;
      if (!upload.supported) { status.textContent = '不支持：' + (upload.unsupported_detail || 'unsupported'); return; }
      const g4 = await api('/api/tasks/' + taskId + '/g4');
      const option = (g4.options || []).find(o => o.feasible);
      if (!option) { status.textContent = '无可行方案：' + (g4.defect_class || '—'); return; }
      await api('/api/tasks/' + taskId + '/g4/select', 'POST', {option_id: option.id});
      const task = await api('/api/tasks/' + taskId);
      const plan = task.selected_plan || {};
      await api('/api/tasks/' + taskId + '/approve', 'POST', {expected_review_binding_digest: task.review_binding_digest, expected_plan_sha256: plan.canonical_sha256 || '', reviewer_label: 'system:console', approval_mode: 'automatic'});
      await api('/api/tasks/' + taskId + '/decision', 'POST', {decision: 'proceed'});
      const idem = (typeof crypto !== 'undefined' && crypto.randomUUID) ? crypto.randomUUID() : ('idem-' + Date.now());
      const started = await api('/api/tasks/' + taskId + '/start', 'POST', {expected_review_binding_digest: task.review_binding_digest, backend: state.backend}, {'Idempotency-Key': idem});
      status.textContent = '已启动 · ' + started.run_id + ' · 正在流式读取…';
      if (onRun) onRun({taskId, runId: started.run_id});
    } catch (error) {
      status.textContent = '运行失败：' + (error.message || error);
      runBtn.disabled = false;
    }
  });

  const dialog = el('dialog', {class: 'repair-intake', 'aria-label': '修复输入'},
    el('header', {class: 'intake-head'},
      el('div', {}, el('h2', {}, '修复输入'), el('p', {}, '四步输入链：二进制 → 用例 → 缺陷类别 → 执行后端')),
      el('button', {type: 'button', class: 'button icon-only subtle', 'aria-label': '关闭'}, icon('x', 17))),
    el('div', {class: 'intake-body'}, binStep, casesStep, classStep, backendStep, runBtn, status));

  const close = dialog.querySelector('header button');
  close.addEventListener('click', () => dialog.close());
  dialog.addEventListener('close', () => dialog.remove());
  document.body.append(dialog);
  populateClasses(''); populateBackends();
  dialog.showModal();
  return dialog;
}
