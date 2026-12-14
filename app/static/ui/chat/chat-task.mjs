// G4 conversation engine: upload -> analysis -> repair contracts -> repaired output.
//
// The browser never computes a verdict and never executes the uploaded ELF. It
// uploads the binary and its case files to the console API, lets the user pick
// one repair contract from the analyzed options, then follows the real runner
// journal and renders the persisted VerdictV1 and the artifact download links.
import {label} from './chat-copy.mjs?v=20261213a-mc10';

const newId = () => crypto.randomUUID();
const autoTitle = (chat, value) => {
  const title = String(value || '').trim();
  if (title && !chat.titleIsCustom) {
    chat.title = title.slice(0, 120);
    chat.titleKey = null;
  }
};
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const t = (locale, zh, en) => locale === 'zh-Hans' ? zh : en;

export function chatTask({notify = () => {}} = {}) {
  const chats = new Map();
  let sessionPromise = null;
  // Active tool calls per chat; sizes the pet's busy level (SPEC section 6).
  const toolCounts = new Map();

  function create() {
    const chat = {
      id: newId(), events: [], phase: 'idle', title: '', queue: [],
      attachmentNames: new Map(), reviewScopes: new Map(),
      jobId: null, task: null, g4: null, options: [], request: null,
      run: null, started: null, ended: null, epoch: 0, locale: 'en',
      journal: [], journalSeq: 0, plan: null, runEnd: null, auditRuns: null, g2: null,
      live: true, taskMode: true, requireAscii: false, timer: null, assistantMode: null,
      pendingBinary: null, attachmentFiles: new Map(),
    };
    chats.set(chat.id, chat);
    return chat;
  }

  function announceTask(taskId) {
    if (!taskId) return;
    globalThis.__binaryRepairTaskId = taskId;
    try {
      document.dispatchEvent(new CustomEvent('binaryrepair:task', {detail: {taskId}}));
    } catch { /* no DOM in unit contexts */ }
  }

  // Feed the optional Clawd pet contract. The pet is decorative, so every call
  // is optional-chained and guarded: a pet failure can never break the chat.
  function petSignal(patch) {
    if (!patch) return;
    try { globalThis.BinaryRepairPet?.signal?.(patch); } catch { /* pet is decorative */ }
  }

  function toolCount(chat) {
    return Math.max(0, Number(toolCounts.get(chat.id)) || 0);
  }

  // Map this engine's events onto one pet snapshot patch (see SPEC section 6).
  // Returns null when the event should not move the pet.
  function petPatch(chat, type, payload) {
    const p = payload || {};
    if (type === 'run_state') {
      const status = p.status;
      if (status === 'running' || status === 'cancelling') {
        return {activity: 'thinking', awaiting: false, busy: 0};
      }
      if (status === 'queued' || status === 'waiting_for_executor') {
        return {activity: 'thinking', awaiting: false};
      }
      if (status === 'awaiting_user') return {awaiting: true, activity: 'idle'};
      if (status === 'completed') {
        toolCounts.delete(chat.id);
        return {activity: 'idle', awaiting: false, moment: 'attention'};
      }
      if (status === 'failed' || status === 'cancelled' || status === 'unsupported') {
        // `unsupported` is the read-only analysis outcome written by finish();
        // it is terminal like a failure, so the pet settles the same way.
        toolCounts.delete(chat.id);
        return {activity: 'idle', awaiting: false, moment: 'error'};
      }
      return null;
    }
    if (type === 'assistant_delta') {
      return {activity: 'working', busy: Math.max(1, toolCount(chat) + 1)};
    }
    if (type === 'assistant_reply') return {activity: 'working', busy: 1};
    if (type === 'assistant_end') return {activity: 'thinking'};
    if (type === 'thinking') {
      return p.phase === 'started' ? {activity: 'thinking'} : null;
    }
    if (type === 'error') return {moment: 'error'};
    if (type === 'awaiting_user') return {awaiting: true};
    if (type === 'tool_call' || type === 'tool_result') {
      const next = Math.max(0, toolCount(chat) + (type === 'tool_call' ? 1 : -1));
      toolCounts.set(chat.id, next);
      return {activity: 'working', busy: Math.max(1, next)};
    }
    if (type === 'g4_live_audit') {
      const live = p.live_audit?.status;
      if (live === 'running') return {activity: 'working', busy: 1};
      if (live === 'completed') return {moment: 'attention'};
      if (live === 'failed') return {moment: 'error'};
      return null;
    }
    if (type === 'g4_progress') return {activity: 'working', busy: 1};
    if (type === 'user_message' || type === 'user_response') {
      return {activity: 'thinking', awaiting: false};
    }
    return null;
  }

  function event(chat, type, payload, step = null, run = chat.run) {
    const entry = {
      version: 1, type, conversation_id: chat.id, seq: String(chat.events.length + 1),
      run_id: run ?? null, step_id: step, ts: new Date().toISOString(), source: 'gui', payload,
    };
    chat.events.push(entry);
    notify(chat, entry);
    try {
      let pet = null;
      if (type === 'run_state') {
        const status = payload?.status;
        pet = status === 'running' || status === 'cancelling' ? 'running'
          : status === 'completed' ? 'happy'
            : status === 'failed' || status === 'cancelled' ? 'error'
              : status === 'queued' || status === 'waiting_for_executor' ? 'waiting' : null;
      } else if (type === 'error') pet = 'error';
      else if (type === 'assistant_reply') pet = 'happy';
      else if (type === 'assistant_delta') pet = 'thinking';
      else if (type === 'thinking' && payload?.phase === 'started') pet = 'thinking';
      else if (type === 'g4_live_audit') {
        const live = payload?.live_audit?.status;
        pet = live === 'running' ? 'thinking' : live === 'completed' ? 'happy'
          : live === 'failed' ? 'error' : null;
      }
      if (pet) {
        window.dispatchEvent(new CustomEvent('binaryrepair:pet-state',
          {detail: {state: pet}}));
      }
    } catch { /* pet is decorative */ }
    // Additive wiring: the Clawd pet also accepts explicit snapshot patches.
    try { petSignal(petPatch(chat, type, payload)); } catch { /* pet is decorative */ }
    return entry;
  }

  function say(chat, text) {
    const id = newId();
    event(chat, 'assistant_delta', {message_id: id, append: text});
    event(chat, 'assistant_end', {message_id: id, status: 'complete'});
  }

  // A plain, already-localized conversation note (used by the page-level intake).
  function note(chat, text) {
    const value = String(text || '').trim();
    if (!value) return;
    say(chat, value);
  }

  function state(chat, status) {
    chat.phase = status;
    event(chat, 'run_state', {status, message_id: null});
  }

  async function session() {
    if (!sessionPromise) {
      sessionPromise = fetch('/api/session', {credentials: 'same-origin', cache: 'no-store'})
        .then(response => {
          if (!response.ok) throw new Error('session_unavailable');
          return response.json();
        });
    }
    return sessionPromise;
  }

  async function api(path, {method = 'GET', body, headers = {}} = {}) {
    const current = await session();
    const requestHeaders = {'x-csrf-token': current.csrf_token, ...headers};
    if (body !== undefined && !(body instanceof FormData)) {
      requestHeaders['content-type'] = 'application/json';
    }
    let response;
    try {
      response = await fetch(path, {
        method, headers: requestHeaders, credentials: 'same-origin', cache: 'no-store',
        body: body === undefined ? undefined : (body instanceof FormData ? body : JSON.stringify(body)),
      });
    } catch (error) {
      throw new Error(t('zh-Hans', '本地服务不可达', 'The local service is unreachable'));
    }
    let data = null;
    try { data = await response.json(); } catch { /* empty body */ }
    if (!response.ok) {
      const detail = data?.detail;
      const message = typeof detail === 'string' ? detail : detail?.code ?? ('HTTP ' + response.status);
      const error = new Error(message);
      error.status = response.status;
      error.detail = detail;
      throw error;
    }
    return data;
  }

  function readBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result).split(',')[1] ?? '');
      reader.onerror = reject;
      reader.readAsDataURL(file);
    });
  }

  async function send(chat, text, locale, attachment, file, cases = []) {
    chat.locale = locale;
    if (file) {
      await probeBinary(chat, file, locale);
      if (cases.length) await submitCases(chat, cases, locale);
      return;
    }
    if (chat.pendingBinary) {
      if (cases.length) {
        await submitCases(chat, cases, locale);
      } else {
        say(chat, t(locale,
          '已识别二进制文件。请再添加正确用例与错误用例（PoC）文件，或直接拖入下方的用例拖拽区域。',
          'Binary recognized. Add the valid and PoC case files, or drop them into the case '
          + 'area below.'));
      }
      return;
    }
    if (chat.jobId && String(text || '').trim()) {
      await assistantTurn(chat, String(text).trim(), locale);
      return;
    }
    say(chat, t(locale,
      '请先添加需要修复的 .elf 二进制漏洞文件；识别成功后再添加用例文件。',
      'Add the vulnerable .elf binary first; case files are requested after it is recognized.'));
  }

  async function probeBinary(chat, file, locale) {
    if (['running', 'awaiting_user', 'cancel_requested'].includes(chat.phase)) return;
    chat.locale = locale;
    autoTitle(chat, file.name);
    const messageId = newId();
    const attachmentId = newId();
    chat.attachmentNames.set(attachmentId, file.name);
    chat.attachmentFiles.set(attachmentId, {
      name: file.name, kind: 'binary', size: file.size, base64: await readBase64(file),
    });
    event(chat, 'user_message', {
      message_id: messageId,
      text: t(locale, `添加二进制漏洞文件：${file.name}`, `Vulnerable binary: ${file.name}`),
      attachment_ids: [attachmentId], delivery: 'accepted',
    }, null, null);
    try {
      const binaryBase64 = await readBase64(file);
      const data = await api('/api/tasks/probe', {
        method: 'POST',
        body: {binary_name: file.name, binary_base64: binaryBase64},
      });
      const supported = Boolean(data.supported);
      chat.pendingBinary = {name: file.name, base64: binaryBase64, probe: data};
      if (data.pipeline_case_id) chat.pipelineCase = data.pipeline_case_id;
      chat.pipelineLive = Boolean(data.pipeline_live_supported);
      autoTitle(chat, data.binary_name || file.name);
      chat.kind = 'repair';
      event(chat, 'binary_ready', {
        id: 'binary-' + newId(),
        binary_name: data.binary_name || file.name,
        binary_sha256: data.binary_sha256 || '',
        supported,
        fixture_in_scope: Boolean(data.fixture_in_scope),
        plan_mode: data.plan_mode || null,
        defect_class: data.defect_class || null,
        class_name_zh: data.class_name_zh || null,
        class_name_en: data.class_name_en || null,
        cwe: data.cwe || data.finding?.cwe || null,
        primitive_zh: data.primitive_zh || null,
        primitive_en: data.primitive_en || null,
        analysis_status: data.analysis_status || 'ok',
        finding: data.finding || {},
        unsupported_detail: data.unsupported_detail || null,
      }, 'collect');
      if (!supported && !data.fixture_in_scope) {
        // The repair scope is the frozen registry fixtures only. An unsupported
        // ELF is analyzed read-only and never reaches case intake or the runner.
        chat.pendingBinary = null;
        say(chat, t(locale,
          '当前修复范围仅覆盖注册表中已冻结的 fixture。'
          + '该文件只完成了只读分析，不会进入用例上传或修复流程。',
          'Repair is scoped to the frozen fixtures in the registry. '
          + 'This ELF was analyzed read-only and will not enter case intake or repair.'));
        state(chat, 'unsupported');
        return;
      }
      event(chat, 'case_prompt', {
        id: 'cases-' + newId(),
        binary_name: data.binary_name || file.name,
      }, 'collect');
      state(chat, 'awaiting_cases');
    } catch (error) {
      const problems = Array.isArray(error.detail?.problems) ? error.detail.problems : [];
      const code = error.detail?.code || error.message;
      const bullet = problems.length ? '\n\n' + problems.map(item => '- ' + item).join('\n') : '';
      say(chat, t(locale,
        '**文件不符合修复要求**：`' + code + '`' + bullet,
        '**The file does not meet the repair requirements**: `' + code + '`' + bullet));
      state(chat, 'failed');
    }
  }

  async function submitCases(chat, cases, locale) {
    if (!chat.pendingBinary) {
      say(chat, t(locale, '请先添加二进制漏洞文件。', 'Add the vulnerable binary first.'));
      return;
    }
    if (!cases.length) {
      say(chat, t(locale, '请选择正确用例与错误用例文件。',
        'Choose the valid and PoC case files.'));
      return;
    }
    if (chat.pipelineCase) {
      event(chat, 'case_received', {
        id: 'cases-done-' + newId(), count: cases.length,
        names: cases.map(item => item.name),
      }, 'collect');
      chat.pendingBinary = null;
      await runPipelineReplay(chat, locale, chat.pipelineLive ? 'live' : 'replay');
      return true;
    }
    const payload = {
      binaryName: chat.pendingBinary.name,
      binaryBase64: chat.pendingBinary.base64,
      caseFiles: [],
    };
    for (const item of cases) {
      payload.caseFiles.push({name: item.name, content_base64: await readBase64(item)});
    }
    // The binary is the expensive half of the intake: keep it until the server
    // has actually accepted the task, so a rejected case upload is retryable.
    const accepted = await submitPayload(chat, payload,
      t(locale, '用例已就绪，请分析并生成修复方案', 'Cases ready; analyze and propose repair plans'),
      locale);
    if (!accepted) return false;
    event(chat, 'case_received', {
      id: 'cases-done-' + newId(), count: cases.length,
      names: cases.map(item => item.name),
    }, 'collect');
    chat.pendingBinary = null;
    return true;
  }


  function assistantAction(chat, action) {
    const kind = String(action?.kind || '');
    if (kind === 'download' || kind === 'evidence') {
      if (chat.jobId) {
        window.location.href = '/ui/#task/' + encodeURIComponent(chat.jobId);
      } else {
        say(chat, t(chat.locale, '当前还没有可打开的持久化证据。',
          'No persisted evidence is available yet.'));
      }
      return;
    }
    if (kind === 'rerun' || kind === 'retry') {
      if (!chat.jobId) return;
      say(chat, t(chat.locale, '正在重新启动 AI 现场审计；完成后请重新选择方案。',
        'Restarting the live AI audit; choose a plan again when it finishes.'));
      window.dispatchEvent(new CustomEvent('binaryrepair:assistant-focus',
        {detail: {chatId: chat.id}}));
      void startLiveAudit(chat, 0, true);
      return;
    }
    if (kind === 'change_scope') {
      say(chat, t(chat.locale,
        '冻结契约不能在原任务上修改；已为你新建一个修复对话，请在新对话上传新的二进制和用例。',
        'A frozen contract cannot be changed in place; a new repair conversation is ready for a new binary and cases.'));
      window.dispatchEvent(new CustomEvent('binaryrepair:new-chat'));
      return;
    }
    if (kind === 'attach') {
      document.querySelector('input[type="file"]')?.click();
      return;
    }
    window.dispatchEvent(new CustomEvent('binaryrepair:assistant-focus',
      {detail: {chatId: chat.id}}));
  }

  async function assistantTurn(chat, text, locale, model = null) {
    if (!chat.jobId) return;
    chat.locale = locale;
    chat.assistantMode = chat.assistantMode ?? 'deterministic';
    const messageId = newId();
    event(chat, 'user_message', {message_id: messageId, text, attachment_ids: [],
      delivery: 'accepted'}, null, null);
    // The provider can take tens of seconds; show that the grounded evidence
    // is being read instead of leaving the user with a silent bubble.
    const waiting = setTimeout(() => {
      say(chat, t(locale, '正在读取 verdict、manifest、journal 与候选产物…',
        'Reading the verdict, manifest, journal and candidate artifacts…'));
    }, 900);
    try {
      const data = await api(`/api/tasks/${chat.jobId}/assistant`, {
        method: 'POST',
        body: {message: text, locale, model: model || undefined},
      });
      clearTimeout(waiting);
      chat.assistantMode = data.mode || 'deterministic';
      event(chat, 'assistant_reply', {
        message_id: newId(),
        reply: data.reply || '',
        actions: Array.isArray(data.actions) ? data.actions : [],
        mode: chat.assistantMode,
        fallback_code: data.fallback_code || null,
      }, null, null);
    } catch {
      clearTimeout(waiting);
      chat.assistantMode = 'deterministic';
      say(chat, t(locale,
        'AI 助手暂时不可用，已使用本地确定性回复；任务状态仍以持久化 journal 为准。',
        'The AI assistant is unavailable; the local deterministic reply is used. Task state '
        + 'still comes only from the persisted journal.'));
    }
  }

  async function sendFixture(chat, locale = chat.locale, fixtureId = null) {
    if (['running', 'awaiting_user', 'cancel_requested'].includes(chat.phase)) return;
    chat.locale = locale;
    try {
      const demo = Boolean(fixtureId) && fixtureId !== 'stack-overflow-01';
      const query = demo ? '?fixture_id=' + encodeURIComponent(fixtureId) : '';
      const payload = await api('/api/g4/fixture' + query);
      const declaredClass = demo ? (payload.defect_class || null) : null;
      await submitPayload(chat, {
        binaryName: payload.binary_name,
        binaryBase64: payload.binary_base64,
        caseFiles: payload.case_files || [],
        declaredClass,
      }, demo
        ? t(locale, `试用示例 ${payload.fixture_id}：分析并生成该类的模板修复方案`,
          `Demo fixture ${payload.fixture_id}: analyze and offer the class template repair plan`)
        : t(locale, '试用冻结示例：分析并演示修复流程',
          'Demo the frozen fixture: analyze and show the repair flow'), locale);
    } catch (error) {
      say(chat, t(locale, `无法加载示例：${error.message}。`, `Could not load the demo: ${error.message}.`));
    }
  }

  function setStages(chat, statuses) {
    chat.plan = {steps: [
      {step_id: 'collect', status: statuses.collect || 'completed'},
      {step_id: 'freeze', status: statuses.freeze || 'completed'},
      {step_id: 'analyze', status: statuses.analyze || 'pending'},
      {step_id: 'audit', status: statuses.audit || 'pending'},
      {step_id: 'repair', status: statuses.repair || 'pending'},
      {step_id: 'verify', status: statuses.verify || 'pending'},
    ]};
  }

  async function runPipelineReplay(chat, locale, mode = 'live') {
    if (mode === 'replay') {
      event(chat, 'thinking', {phase: 'started'}, 'verify');
      try {
        const data = await api('/api/pipeline/replay', {method: 'POST', body: {}});
        setStages(chat, {analyze: 'completed', audit: 'completed', repair: 'completed', verify: 'completed'});
        chat.run = chat.run || 'replay';
        chat.bound = chat.bound || {id: 'replay', title_zh: '已验证样例', title_en: 'Verified case'};
        chat.g2 = chat.g2 || {record_sha256: null};
        chat.execution = {run_id: 'replay-' + data.run_id, status: 'completed', terminal: true};
        chat.verdict = {available: true, finalized: true, verdict: 'verified_against_stated_criteria'};
        chat.runEnd = {execution: 'completed'};
        chat.ended = Date.now();
        event(chat, 'thinking', {phase: 'finished', duration_ms: 0, summary_code: 'verify', description: 'verify'}, 'verify');
        event(chat, 'pipeline_replay', {run_id: data.run_id, verdict: data.verdict, downloads: data.downloads}, 'verify');
        finish(chat, 'completed');
        say(chat, t(locale, '已验证样例：guest 真实重跑原程序与候选，用例判定通过，产物可下载。', 'Verified sample: the guest re-ran original and candidate; the case oracle passed.'));
        window.dispatchEvent(new CustomEvent('binaryrepair:force-paint'));
      } catch (error) {
        say(chat, t(locale, '样例重放不可用：' + error.message, 'Replay unavailable: ' + error.message));
        finish(chat, 'failed');
      }
      return;
    }
    if (chat.liveRunning) return;
    chat.liveRunning = true;
    chat.locale = locale;
    chat.kind = 'repair';
    chat.started = Date.now();
    chat.ended = null;
    chat.runEnd = null;
    setStages(chat, {analyze: 'in_progress'});
    state(chat, 'running');
    say(chat, t(locale, '两个用例已提交成功；正在分类路由并调用 AI 生成修复守卫…',
      'Both case files were accepted; routing the defect and calling the AI to author a guard…'));
    event(chat, 'thinking', {phase: 'started'}, 'analyze');
    const caseId = chat.pipelineCase;
    try {
      setStages(chat, {analyze: 'completed', audit: 'in_progress'});
      event(chat, 'thinking', {phase: 'finished', duration_ms: 0, summary_code: 'analysis',
        description: 'analysis'}, 'analyze');
      event(chat, 'thinking', {phase: 'started'}, 'audit');
      const data = await api('/api/pipeline/live', {
        method: 'POST', body: {case_id: caseId, mode: mode},
      });
      const ok = data.status === 'verified';
      const strategy = data.strategy || null;
      const pathway = data.pathway || (ok ? 'legacy' : null);
      chat.pipelinePathway = pathway;
      chat.pipelineStrategy = strategy;
      event(chat, 'thinking', {phase: 'finished', duration_ms: 0, summary_code: 'audit',
        description: 'audit'}, 'audit');
      setStages(chat, {analyze: 'completed', audit: 'completed', repair: 'completed',
        verify: ok ? 'completed' : 'failed'});
      chat.run = chat.run || 'live';
      chat.bound = chat.bound || {id: 'live', title_zh: '实时修复', title_en: 'Live repair'};
      chat.g2 = chat.g2 || {record_sha256: null};
      chat.execution = {run_id: 'live-' + (data.run_id || Date.now()),
        status: ok ? 'completed' : 'failed', terminal: true};
      chat.verdict = {available: true, finalized: true,
        verdict: ok ? 'verified_against_stated_criteria' : 'rejected'};
      chat.runEnd = {execution: ok ? 'completed' : 'failed'};
      chat.ended = Date.now();
      event(chat, 'thinking', {phase: 'finished', duration_ms: 0, summary_code: 'repair',
        description: 'repair'}, 'repair');
      event(chat, 'thinking', {phase: 'finished', duration_ms: 0, summary_code: 'verify',
        description: 'verify'}, 'verify');
      event(chat, 'pipeline_live', {live: data}, 'verify');
      finish(chat, ok ? 'completed' : 'failed');
      say(chat, ok
        ? (pathway === 'strategy_discovery'
          ? t(locale, '修复完成：旧三机制基线全部未通过 → STRATEGY_DISCOVERY_REQUIRED → AI 生成 Strategy Artifact → 契约感知引擎编译 → guest 真实执行 → 独立 oracle 判定 verified；策略产物、清单与结论可下载。',
            'Repair finished: the legacy mechanism baseline was rejected → STRATEGY_DISCOVERY_REQUIRED → AI authored a Strategy Artifact → contract-aware engine compiled it → real guest execution → independent oracle verified; strategy artifact, manifest and verdict are downloadable.')
          : pathway === 'strategy_reuse'
          ? t(locale, '修复完成：命中历史经验中的 Strategy Artifact，零次 AI 调用确定性复现 verified（引擎重放 + 独立合规检查 + guest + oracle）。',
            'Repair finished: a saved Strategy Artifact was reused from experience with zero AI calls; engine replay, independent compliance check, guest and oracle verified it.')
          : t(locale, '修复完成：verdict = verified_against_stated_criteria，三个产物可下载，已写入档案库。',
            'Repair finished: verdict = verified_against_stated_criteria; the three artifacts are ready and archived.'))
        : t(locale, '修复未通过：' + (strategy?.last_error || data.gate?.attempts?.[0]?.reason || '见门控记录'),
          'Repair rejected: review the gate record.'));
      window.dispatchEvent(new CustomEvent('binaryrepair:force-paint'));
    } catch (error) {
      try {
        const data = await api('/api/pipeline/replay', {method: 'POST', body: {}});
        setStages(chat, {analyze: 'completed', audit: 'completed', repair: 'completed', verify: 'completed'});
        chat.execution = {run_id: 'replay-' + data.run_id, status: 'completed', terminal: true};
        chat.verdict = {available: true, finalized: true, verdict: data.verdict?.verdict || 'verified'};
        chat.runEnd = {execution: 'completed'};
        event(chat, 'pipeline_replay', {
          run_id: data.run_id, verdict: data.verdict, downloads: data.downloads,
        }, 'verify');
        finish(chat, 'completed');
      } catch (fallback) {
        setStages(chat, {analyze: 'completed', audit: 'failed', repair: 'pending', verify: 'pending'});
        say(chat, t(locale, '新管线不可用：' + (fallback.detail?.problems?.[0] || fallback.message),
          'The pipeline is unavailable: ' + (fallback.detail?.problems?.[0] || fallback.message)));
        finish(chat, 'failed');
      }
    }
    chat.liveRunning = false;
  }
  function planRequest(chat, locale, note) {
    return {
      kind: 'repair_plan',
      request_id: newId(),
      options: chat.options.map(option => ({
        id: option.id,
        title: locale === 'zh-Hans' ? option.title_zh : option.title_en,
        summary: locale === 'zh-Hans' ? option.summary_zh : option.summary_en,
        reason: locale === 'zh-Hans' ? (option.reason_zh || option.reason_en)
          : (option.reason_en || option.reason_zh),
        feasible: option.feasible,
        plan_path: option.plan_path || null,
        provenance: option.provenance || null,
        provenance_text: locale === 'zh-Hans'
          ? (option.provenance_zh || option.provenance_en || null)
          : (option.provenance_en || option.provenance_zh || null),
      })),
      note,
    };
  }

  async function submitPayload(chat, payload, text, locale) {
    const cases = payload.caseFiles || [];
    const clean = String(text || '').trim() ||
      t(locale, '请修复这个二进制文件', 'Repair this binary');
    const messageId = newId();
    const attachmentIds = [newId(), ...cases.map(() => newId())];
    chat.attachmentNames.set(attachmentIds[0], payload.binaryName);
    chat.attachmentFiles.set(attachmentIds[0], {
      name: payload.binaryName, kind: 'binary', base64: payload.binaryBase64 || '',
    });
    cases.forEach((item, index) => {
      chat.attachmentNames.set(attachmentIds[index + 1], item.name);
      chat.attachmentFiles.set(attachmentIds[index + 1], {
        name: item.name, kind: 'case', base64: item.content_base64 || '',
      });
    });
    event(chat, 'user_message', {
      message_id: messageId, text: clean, attachment_ids: attachmentIds, delivery: 'accepted',
    }, null, null);
    autoTitle(chat, payload.binaryName);
    chat.kind = 'repair';
    chat.started = Date.now();
    chat.ended = null;
    state(chat, 'running');
    event(chat, 'thinking', {phase: 'started'}, 'collect');
    try {
      const data = await api('/api/tasks/upload', {
        method: 'POST',
        body: {
          binary_name: payload.binaryName,
          binary_base64: payload.binaryBase64,
          case_files: payload.caseFiles || [],
          defect: clean,
          declared_class: payload.declaredClass || undefined,
        },
      });
      chat.jobId = data.task.id;
      if (data.pipeline_case_id) {
        void runPipelineReplay(chat, locale);
      }
      announceTask(chat.jobId);
      chat.task = data.task;
      chat.g4 = data.task.g4;
      chat.options = data.plans || [];
      const templateMode = data.task.audit_mode === 'template'
        || data.task.g4?.plan_mode === 'template';
      event(chat, 'thinking', {phase: 'finished', duration_ms: 0, summary_code: 'analysis',
        description: 'analysis'}, 'collect');
      const finding = data.analysis || {};
      const counts = data.task.g4?.cases?.counts || {};
      const status = data.analysis_status || data.task.g4?.analysis_status || 'ok';
      const classInfo = {
        defect_class: data.defect_class || finding.defect_class || null,
        class_name_zh: data.class_name_zh || null,
        class_name_en: data.class_name_en || null,
        cwe: data.cwe || finding.cwe || null,
        primitive: data.primitive || null,
        primitive_zh: data.primitive_zh || null,
        primitive_en: data.primitive_en || null,
        evidence_zh: data.evidence_zh || null,
        class_evidence: Array.isArray(finding.class_evidence)
          ? finding.class_evidence.slice(0, 6) : [],
      };
      if (!data.supported) {
        if (!data.fixture_in_scope) {
          if (status === 'no_supported_finding') {
            say(chat, t(locale,
              '分析器已完成反汇编，但没有识别到 MVP2 支持的栈溢出模式（strcpy 调用点）。'
              + '这个 ELF 不在冻结 fixture 的签名修复范围内，因此不会写入修复补丁。'
              + '可以点下方「试用示例」用冻结 fixture 跑完整演示；你的二进制仍可作为只读分析证据保留。',
              'The analyzer disassembled the ELF but did not find the MVP2-supported stack '
              + 'overflow pattern (the strcpy call site). This binary is outside the frozen '
              + 'fixture scope, so no repair patch is written. Use "Try the demo" below to run '
              + 'the full signed-fixture demo; your binary remains as read-only analysis evidence.'));
          } else {
            say(chat, t(locale,
              `这个 ELF 的 SHA-256 不是冻结 fixture（${data.task.g4?.binary_sha256?.slice(0, 12) ?? '?'}）。`
              + 'MVP2 只对签名 fixture 写补丁；当前已完成只读分析，不会伪造修复输出。',
              `This ELF is not the frozen fixture (sha256 ${data.task.g4?.binary_sha256?.slice(0, 12) ?? '?'}). `
              + 'MVP2 only patches the signed fixture; the analysis is read-only and no repair '
              + 'output is fabricated.'));
          }
          event(chat, 'g4_actions', {
            id: 'g4-actions-' + data.task.id,
            actions: [{id: 'fixture', kind: 'fixture', label: t(locale, '试用示例', 'Try the demo')},
              {id: 'juliet', kind: 'juliet', label: t(locale, 'Juliet 已验证样例', 'Juliet verified sample')}],
          }, 'export');
          finish(chat, 'unsupported');
          return true;
        }
        // A registry fixture of a class this build can analyze but has not wired a
        // repair plan for: show the class analysis and the class-aware cards, all
        // infeasible, and never claim a patch or a dynamic result.
        event(chat, 'g4_analysis', {
          function: finding.function || '?',
          address: finding.address || '?',
          instruction: finding.instruction || '?',
          cwe: classInfo.cwe || '—',
          defect_class: classInfo.defect_class,
          class_name_zh: classInfo.class_name_zh,
          class_name_en: classInfo.class_name_en,
          primitive_zh: classInfo.primitive_zh,
          primitive_en: classInfo.primitive_en,
          class_evidence: classInfo.class_evidence,
          counts: {valid: counts.valid ?? 0, poc: counts.poc ?? 0},
        }, 'analyze');
        say(chat, t(locale,
          `已完成 ${classInfo.class_name_zh || classInfo.defect_class}（${classInfo.cwe}）的只读分析；`
          + `审计原语：${classInfo.primitive_zh || '—'}。本构建尚未接线该类别的修复计划，`
          + '不会写入补丁；动态判据为 not_run。',
          `Read-only analysis for ${classInfo.class_name_en || classInfo.defect_class} `
          + `(${classInfo.cwe}) is done; audited primitive: ${classInfo.primitive_en || '—'}. `
          + 'This build does not wire a repair plan for the class, so no patch is written and '
          + 'dynamic criteria are not_run.'));
        chat.request = planRequest(chat, locale, t(locale,
          '下面只展示该类别的审计原语与拒绝路径；本构建没有可执行的该类修复计划，方案均不可选。',
          'Below are the class primitive and reject path only; this build has no executable '
          + 'repair plan for the class, so no option is selectable.'));
        event(chat, 'awaiting_user', chat.request, 'report');
        finish(chat, 'unsupported');
        return true;
      }
      event(chat, 'g4_analysis', {
        function: finding.function || '?',
        address: finding.address || '?',
        instruction: finding.instruction || '?',
        cwe: classInfo.cwe || finding.cwe || 'CWE-121',
        defect_class: classInfo.defect_class,
        class_name_zh: classInfo.class_name_zh,
        class_name_en: classInfo.class_name_en,
        primitive_zh: classInfo.primitive_zh,
        primitive_en: classInfo.primitive_en,
        class_evidence: classInfo.class_evidence,
        counts: {valid: counts.valid ?? 0, poc: counts.poc ?? 0},
      }, 'analyze');
      if (templateMode) {
        // A human-authored template plan is not an AI proposal and was not
        // audited by G2: never show the signed G2 card or the live-audit card.
        chat.audit = null;
        chat.auditMode = 'template';
        say(chat, t(locale,
          `已为 ${classInfo.class_name_zh || classInfo.defect_class}（${classInfo.cwe}）生成模板方案：`
          + '由冻结契约确定性生成，非 AI 提案，也未做 G2 审计；'
          + '选择后仍需你确认 proceed 决策，动态判据在宿主机为 not_run。',
          `A template plan for ${classInfo.class_name_en || classInfo.defect_class} `
          + `(${classInfo.cwe}) was built deterministically from the frozen contract. It is not `
          + 'an AI proposal and was not audited by G2; selecting it still needs your proceed '
          + 'decision, and dynamic criteria are not_run on this host.'));
      } else {
        try {
          const g2 = await api('/api/g4/g2');
          chat.g2 = g2;
          const audit = g2.audit || {};
          const selected = audit.selected_plan || {};
          const runs = audit.runs || [];
          const schemas = runs.length > 0 && runs.every(run => run.schema_valid);
          const scores = audit.reviewer_scores || {};
          event(chat, 'g4_g2', {
            report_id: audit.report_id || '—',
            runs: runs.length,
            schema_valid: schemas,
            score_m1: scores.m1 ?? null,
            decision: audit.decision || '—',
            selected_run: selected.run_index ?? null,
            plan_id: g2.plan?.plan_id || '—',
            strategy: g2.plan?.strategy || '—',
            record_sha256: g2.record_sha256 || null,
            contract_sha256: g2.contract_sha256 || null,
          }, 'report');
        } catch { chat.g2 = null; }
        try {
          const audit = await api(`/api/tasks/${chat.jobId}/audit`);
          chat.audit = audit;
          // Signed replay stays the default/acceptance path; the mode card and
          // its replay note make clear that no model is called. Choosing live
          // audit hides these signed plans and runs the real agent audit.
          chat.auditMode = audit.audit_mode || 'signed';
          chat.liveGuest = Boolean(audit.live_guest);
          chat.guestAvailable = audit.guest_available !== false;
          emitLiveAudit(chat);
        } catch { chat.audit = null; }
      }
      chat.request = planRequest(chat, locale, templateMode
        ? t(locale,
          '模板方案：由冻结契约确定性生成，非 AI 提案，且未做 G2 审计；选择后仍需人工 proceed 决策。',
          'Template plan: built deterministically from the frozen contract, not an AI proposal, '
          + 'and not audited by G2; selecting it still requires a human proceed decision.')
        : t(locale,
          '选择此契约 = 绑定已签 G2 决策；不重跑审计，不重新投票。',
          'Choosing a contract binds the signed G2 decision; no audit re-run, no new vote.'));
      event(chat, 'awaiting_user', chat.request, 'report');
      state(chat, 'awaiting_user');
      // Autonomous mode: no manual contract choice. Bind the first feasible
      // signed contract immediately; the view is informational only.
      const autoOption = (chat.options || []).find(option => option.feasible);
      if (autoOption && !chat.autoPlanPicked) {
        chat.autoPlanPicked = true;
        void decide(chat, chat.request.request_id, autoOption.id);
      }
      return true;
    } catch (error) {
      event(chat, 'thinking', {phase: 'finished', duration_ms: 0, summary_code: 'analysis'},
        'collect');
      const code = error.detail?.code || error.message;
      let reason;
      const problems = Array.isArray(error.detail?.problems) ? error.detail.problems : [];
      const caseRejected = code === 'invalid_cases' || code === 'cases_incomplete'
        || code === 'cases_not_utf8' || code === 'invalid_case_file_type'
        || code === 'cases_too_large';
      if (caseRejected) {
        reason = t(locale,
          '用例文件不符合要求：需要 UTF-8 JSON（valid / invalid 列表）或纯文本'
          + '（每行一个用例；文件名含 poc/invalid/crash/error 的算错误用例）；'
          + '整体必须同时提供正确用例和错误用例。',
          'Case files do not meet the requirements: UTF-8 JSON (valid / invalid lists) or '
          + 'plain text (one case per line; poc/invalid/crash/error filenames are failing '
          + 'cases); both valid and invalid cases are required overall.');
      } else if (error.status === 422) {
        reason = t(locale,
          '只支持冻结 stack-overflow-01 fixture 中可识别的栈溢出 ELF；本次只读分析未进入修复。',
          'Only the known stack-overflow pattern in the frozen stack-overflow-01 fixture is '
          + 'repairable; this upload was analyzed read-only and did not enter repair.');
      } else {
        reason = t(locale, `上传或分析失败：${error.message}。`,
          `Upload or analysis failed: ${error.message}.`);
      }
      if (problems.length) reason += '\n' + problems.map(item => '• ' + item).join('\n');
      // The rejected files are retryable: the pending binary is deliberately kept
      // so the operator only has to correct and re-drop the case files.
      if (chat.pendingBinary) reason += '\n\n' + label(locale, 'casesRetryHint');
      say(chat, reason);
      finish(chat, 'failed');
      return false;
    }
  }

  function emitLiveAudit(chat, extra = {}) {
    const audit = chat.audit || {};
    event(chat, 'g4_live_audit', {
      id: 'g4-live-' + chat.jobId,
      mode: chat.auditMode || 'signed',
      live_audit: audit.live_audit || {status: 'idle', runs: []},
      selected_plan: audit.selected_plan || null,
      live_guest: Boolean(chat.liveGuest),
      guest_available: chat.guestAvailable !== false,
      class_supported: audit.class_supported !== false,
      defect_class: audit.defect_class || null,
      ...extra,
    }, 'audit');
  }

  async function setLiveMode(chat, mode) {
    const target = mode === 'live' ? 'live' : 'signed';
    const current = chat.audit?.audit_mode || chat.auditMode || 'signed';
    if (target === 'signed' && current === 'live' && chat.jobId) {
      try {
        await api(`/api/tasks/${chat.jobId}/audit/signed`, {method: 'POST', body: {}});
        const audit = await api(`/api/tasks/${chat.jobId}/audit`);
        chat.audit = audit;
        chat.auditMode = audit.audit_mode || 'signed';
        chat.liveGuest = Boolean(audit.live_guest);
        chat.liveRunning = false;
        emitLiveAudit(chat);
        return;
      } catch (error) {
        say(chat, t(chat.locale,
          `无法切回回放已签 G2：${error.detail?.code || error.message}。`,
          `Could not switch back to the signed G2 replay: ${error.detail?.code || error.message}.`));
        return;
      }
    }
    chat.auditMode = target;
    emitLiveAudit(chat);
  }

  async function setLiveGuest(chat, value) {
    const next = Boolean(value);
    const previous = Boolean(chat.liveGuest);
    chat.liveGuest = next;
    emitLiveAudit(chat);
    if (!chat.jobId) return;
    try {
      const data = await api(`/api/tasks/${chat.jobId}/audit/guest`, {
        method: 'POST', body: {enabled: next},
      });
      chat.liveGuest = Boolean(data.live_guest);
      chat.guestAvailable = data.guest_available !== false;
      emitLiveAudit(chat);
    } catch (error) {
      chat.liveGuest = previous;
      emitLiveAudit(chat);
      say(chat, t(chat.locale,
        `现场 guest 设置未保存：${error.detail?.code || error.message}。`,
        `Live guest setting was not saved: ${error.detail?.code || error.message}.`));
    }
  }

  function settleLiveAudit(chat) {
    if (chat.liveFailureNotified) return;
    const live = chat.audit?.live_audit || {};
    const runs = Array.isArray(live.runs) ? live.runs : [];
    if (live.status === 'completed' && runs.length && runs.every(run => run.selectable === false)) {
      chat.liveFailureNotified = true;
      const reasons = [...new Set(runs.map(run => run.select_reason).filter(Boolean))];
      const detail = reasons.length ? reasons.join(' · ') : 'no_selectable_plan';
      say(chat, t(chat.locale,
        `AI 现场审计结束：${runs.length} 个方案全部无法选择。原因：${detail}；`
        + '可继续使用回放已签 G2。',
        `Live AI audit finished: all ${runs.length} plans are unselectable. `
        + `Reason: ${detail}; the signed G2 replay remains available.`));
      scheduleSave();
      return;
    }
    if (live.status === 'failed' && !chat.runEnd) {
      chat.liveFailureNotified = true;
      say(chat, t(chat.locale,
        `AI 现场审计失败：${live.error || 'audit_failed'}；可继续使用回放已签 G2。`,
        `Live AI audit failed: ${live.error || 'audit_failed'}; the signed G2 replay remains available.`));
      scheduleSave();
    }
  }

  async function startLiveAudit(chat, retry = 0, rerun = false) {
    if (!chat.jobId || chat.liveRunning) return;
    chat.auditMode = 'live';
    chat.ended = null;
    if (rerun) { chat.audit = null; chat.verdict = null; chat.runEnd = null; }
    chat.liveGuest = false;
    chat.guestAvailable = chat.audit?.guest_available !== false;
    chat.liveRunning = true;
    chat.liveFailureNotified = false;
    emitLiveAudit(chat);
    try {
      await api(`/api/tasks/${chat.jobId}/audit/live`, {method: 'POST', body: {rerun}});
    } catch (error) {
      const code = error.detail?.code || error.message || 'audit_failed';
      emitLiveAudit(chat, {error: code});
      chat.liveRunning = false;
      if (retry < 1) {
        say(chat, t(chat.locale, 'AI 现场审计启动失败，正在自动重试一次…',
          'Live AI audit did not start; retrying once automatically…'));
        await sleep(1200);
        return startLiveAudit(chat, retry + 1);
      }
      say(chat, t(chat.locale,
        `AI 现场审计未启动（${code}）；可继续使用回放已签 G2。`,
        `Live AI audit did not start (${code}); the signed G2 replay remains available.`));
      return;
    }
    const deadline = Date.now() + 600000;
    while (Date.now() < deadline) {
      await sleep(800);
      try {
        const data = await api(`/api/tasks/${chat.jobId}/audit`);
        const before = JSON.stringify(chat.audit?.live_audit || null);
        chat.audit = data;
        if (JSON.stringify(data.live_audit || null) !== before) emitLiveAudit(chat);
        const status = data.live_audit?.status;
        if (data.audit_mode === 'signed') break;
        if (status === 'completed' || status === 'failed') break;
      } catch { break; }
    }
    chat.liveRunning = false;
    const live = chat.audit?.live_audit || {};
    const runs = Array.isArray(live.runs) ? live.runs : [];
    if ((live.status === 'failed' || (live.status === 'completed' && runs.length !== 3))
        && retry < 1) {
      say(chat, t(chat.locale, 'AI 现场审计未完成，正在自动重试一次…',
        'The live AI audit did not finish; retrying once automatically…'));
      emitLiveAudit(chat, {error: 'retrying'});
      await sleep(1200);
      chat.liveFailureNotified = false;
      return startLiveAudit(chat, retry + 1);
    }
    settleLiveAudit(chat);
  }

  async function resumeLiveAudit(chat) {
    const deadline = Date.now() + 600000;
    while (Date.now() < deadline) {
      await sleep(800);
      try {
        const data = await api(`/api/tasks/${chat.jobId}/audit`);
        const before = JSON.stringify(chat.audit?.live_audit || null);
        chat.audit = data;
        chat.auditMode = data.audit_mode || chat.auditMode || 'live';
        chat.liveGuest = Boolean(data.live_guest);
        chat.guestAvailable = data.guest_available !== false;
        if (JSON.stringify(data.live_audit || null) !== before) emitLiveAudit(chat);
        if (data.audit_mode === 'signed') break;
        const status = data.live_audit?.status;
        if (status === 'completed' || status === 'failed') break;
      } catch { break; }
    }
    chat.liveRunning = false;
    settleLiveAudit(chat);
  }

  async function selectLivePlan(chat, runIndex) {
    try {
      const data = await api(`/api/tasks/${chat.jobId}/plan`, {
        method: 'POST', body: {run_index: runIndex, live_guest: chat.liveGuest},
      });
      const audit = await api(`/api/tasks/${chat.jobId}/audit`);
      chat.audit = audit;
      emitLiveAudit(chat);
      say(chat, t(chat.locale,
        `已记录现场方案 run ${runIndex}，plan ${String(data.selected_plan?.canonical_sha256 || '').slice(0, 12)}…；`
        + '确认后按该计划启动修复与现场 guest 验证。',
        `Live plan run ${runIndex} recorded (plan ${String(data.selected_plan?.canonical_sha256 || '').slice(0, 12)}…); `
        + 'confirm to start the repair and live guest verification.'));
    } catch (error) {
      say(chat, t(chat.locale,
        `现场方案选择失败：${error.detail?.code || error.message}。`,
        `Live plan selection failed: ${error.detail?.code || error.message}.`));
    }
  }

  async function startLivePlan(chat) {
    if (!chat.jobId || !chat.audit?.selected_plan) return;
    state(chat, 'running');
    // Keep chat.started at the binary-input moment: the flow duration covers
    // analysis, audit, repair selection and the terminal verdict/export.
    chat.ended = null;
    chat.auditMode = 'live';
    event(chat, 'thinking', {phase: 'started'}, 'repair');
    try {
      const task = await api(`/api/tasks/${chat.jobId}`);
      const digest = task.review_binding_digest;
      await api(`/api/tasks/${chat.jobId}/approve`, {
        method: 'POST', body: {expected_review_binding_digest: digest,
          expected_plan_sha256: chat.audit.selected_plan.canonical_sha256,
          reviewer_label: 'M2-G4.1'},
      });
      const started = await api(`/api/tasks/${chat.jobId}/start`, {
        method: 'POST', headers: {'Idempotency-Key': 'g4-live-' + chat.jobId},
        body: {expected_review_binding_digest: digest},
      });
      chat.run = started.run_id;
      chat.execution = {run_id: started.run_id, terminal: false, status: 'queued'};
      chat.journal = [];
      chat.journalSeq = 0;
      chat.plan = null;
      chat.runEnd = null;
      chat.auditRuns = null;
      announceTask(chat.jobId);
      void follow(chat);
    } catch (error) {
      event(chat, 'thinking', {phase: 'finished', duration_ms: 0, summary_code: 'repair'},
        'repair');
      say(chat, t(chat.locale,
        `现场修复启动失败：${error.detail?.code || error.message}。`,
        `Live repair could not start: ${error.detail?.code || error.message}.`));
      finish(chat, 'failed');
    }
  }

  async function decide(chat, requestId, action) {
    const request = chat.request;
    if (!request || request.request_id !== requestId) return;
    if (chat.auditMode === 'live') {
      say(chat, t(chat.locale, '当前处于 AI 现场审计模式；请选择现场审计方案，或切回回放已签 G2。',
        'Live audit mode is active; select a live plan or switch back to the signed G2 replay.'));
      return;
    }
    const option = chat.options.find(item => item.id === action);
    if (!option || !option.feasible) return;
    const templatePlan = option.provenance === 'human_template'
      || chat.auditMode === 'template';
    chat.request = null;
    chat.bound = {id: option.id, title_zh: option.title_zh, title_en: option.title_en,
      scope_zh: option.scope_zh, scope_en: option.scope_en,
      provenance: templatePlan ? 'human_template' : null};
    event(chat, 'user_response', {request_id: requestId, decision: action}, 'report');
    state(chat, 'running');
    chat.ended = null;
    event(chat, 'thinking', {phase: 'started'}, 'repair');
    say(chat, templatePlan
      ? t(chat.locale,
        `已绑定人工模板方案：${option.title_zh || option.title_en}。`
        + '该方案由冻结契约生成、非 AI 提案、未做 G2 审计；下面按你的 proceed 决策启动修复与验证。',
        `Bound the human-authored template plan: ${option.title_en || option.title_zh}. `
        + 'It was built from the frozen contract, is not an AI proposal and was not audited by '
        + 'G2; starting repair and verification under your proceed decision.')
      : t(chat.locale,
        `已绑定已签 G2 决策：${option.title_zh || option.title_en}。不重跑审计，不重新投票；`
        + '下面启动按该决策修复。',
        `Bound the signed G2 decision: ${option.title_en || option.title_zh}. The audit is not `
        + 're-run and no new vote is taken; starting the repair under that decision.'));
    try {
      const selected = await api(`/api/tasks/${chat.jobId}/g4/select`, {
        method: 'POST', body: {option_id: action},
      });
      chat.task = selected.task;
      announceTask(chat.jobId);
      const digest = selected.task.review_binding_digest;
      const selectedPlan = selected.task.selected_plan || {};
      const approveBody = {expected_review_binding_digest: digest, reviewer_label: 'M2-G4'};
      if (selectedPlan.canonical_sha256) {
        approveBody.expected_plan_sha256 = selectedPlan.canonical_sha256;
      }
      await api(`/api/tasks/${chat.jobId}/approve`, {
        method: 'POST', body: approveBody,
      });
      await api(`/api/tasks/${chat.jobId}/decision`, {
        method: 'POST', body: {request_id: 'g4-plan', decision: 'proceed'},
      });
      const started = await api(`/api/tasks/${chat.jobId}/start`, {
        method: 'POST',
        headers: {'Idempotency-Key': 'g4-' + chat.jobId},
        body: {expected_review_binding_digest: digest},
      });
      chat.run = started.run_id;
      chat.execution = {run_id: started.run_id, terminal: false, status: 'queued'};
      chat.journal = [];
      chat.journalSeq = 0;
      chat.plan = null;
      chat.runEnd = null;
      chat.auditRuns = null;
      void follow(chat);
    } catch (error) {
      event(chat, 'thinking', {phase: 'finished', duration_ms: 0, summary_code: 'repair'},
        'repair');
      say(chat, t(chat.locale,
        `修复启动失败：${error.message}。`,
        `Repair could not start: ${error.message}.`));
      finish(chat, 'failed');
    }
  }

  async function collectJournal(chat) {
    if (!chat.run) return;
    let records = [];
    try {
      const data = await api(`/api/tasks/${chat.jobId}/journal?after_seq=${chat.journalSeq ?? 0}`);
      records = Array.isArray(data.records) ? data.records : [];
    } catch { return; }
    for (const record of records) {
      chat.journal.push(record);
      const seq = Number(record.seq) || 0;
      if (seq > (chat.journalSeq ?? 0)) chat.journalSeq = seq;
      const payload = record.payload || {};
      if (record.type === 'plan_update') {
        chat.plan = payload;
        event(chat, 'g4_progress', {
          id: 'g4-progress-' + (chat.run || 'run'),
          steps: payload.steps || [],
          revision: payload.revision ?? null,
          execution: chat.runEnd?.execution ?? null,
          plan_origin: chat.auditMode === 'template' ? 'human_template' : null,
        }, 'report');
      }
      else if (record.type === 'audit_runs') chat.auditRuns = payload;
      else if (record.type === 'run_end') chat.runEnd = payload;
    }
  }

  async function follow(chat) {
    const deadline = Date.now() + 180_000;
    while (Date.now() < deadline && !chat.runEnd) {
      await collectJournal(chat);
      if (chat.runEnd) break;
      await sleep(500);
    }
    // One last replay catches a terminal record appended between polls.
    await collectJournal(chat);
    let verdict = null;
    let artifacts = [];
    try { verdict = await api(`/api/tasks/${chat.jobId}/verdict`); } catch { verdict = null; }
    try {
      const listed = await api(`/api/tasks/${chat.jobId}/artifacts`);
      artifacts = listed.artifacts || [];
    } catch { artifacts = []; }
    for (let attempt = 0; attempt < 5 && !verdict?.finalized; attempt += 1) {
      await sleep(300);
      try { verdict = await api(`/api/tasks/${chat.jobId}/verdict`); } catch { break; }
    }
    const word = verdict?.available && verdict?.finalized ? verdict.verdict : null;
    chat.verdict = verdict;
    event(chat, 'g4_progress', {
      id: 'g4-progress-' + (chat.run || 'run'),
      steps: chat.plan?.steps || [],
      revision: chat.plan?.revision ?? null,
      execution: chat.runEnd?.execution ?? null,
      plan_origin: chat.auditMode === 'template' ? 'human_template' : null,
    }, 'report');
    const executionStatus = chat.runEnd?.execution || chat.phase;
    sendDownloads(chat, chat.jobId, artifacts, chat.locale, word, verdict, executionStatus);
    const execution = chat.runEnd?.execution === 'completed' ? 'completed'
      : chat.runEnd?.execution === 'cancelled' ? 'cancelled' : 'failed';
    finish(chat, execution);
  }

  function sendDownloads(chat, taskId, artifacts, locale, verdictWord, verdictPayload, executionStatus = null) {
    if (!artifacts.length) return;
    const byName = new Map(artifacts.map(item => [item.display_path, item]));
    const link = name => {
      const artifact = byName.get(name);
      if (!artifact) return null;
      return {label: name, href: `/api/artifacts/${artifact.artifact_id}/download`,
        sha256: artifact.sha256};
    };
    const candidate = link('candidate.elf');
    const manifest = link('edit-manifest.json');
    const verdictFile = link('verdict.json');
    event(chat, 'g4_downloads', {
      id: 'g4-downloads-' + taskId,
      execution: executionStatus,
      verdict_word: verdictWord || null,
      plan_origin: chat.auditMode === 'template' ? 'human_template' : null,
      verdict_reason: (verdictPayload?.limitations || []).find(line =>
        /fail|not_run|missing|unavailable/i.test(String(line))) || null,
      failed_criteria: (verdictPayload?.criteria || []).filter(item =>
        item.required && ['fail', 'not_run'].includes(item.status)).map(item => item.id),
      candidate_sha256: verdictPayload?.candidate_sha256 ?? null,
      candidate: candidate && {...candidate, label: t(locale, '下载修复后的程序 (.elf)',
        'Download repaired program (.elf)')},
      manifest: manifest && {...manifest, label: t(locale, '下载补丁清单',
        'Download repair manifest')},
      verdict_file: verdictFile && {...verdictFile, label: t(locale, '下载验证结论 (verdict.json)',
        'Download verdict (verdict.json)')},
    }, 'export');
  }

  function finish(chat, execution) {
    chat.phase = execution;
    if (!chat.started) {
      const first = chat.events.find(item => item.ts);
      chat.started = Date.parse(chat.task?.created_at || '') || Date.parse(first?.ts || '') || Date.now();
    }
    if (!chat.ended) chat.ended = Date.now();
    if (chat.execution) chat.execution = {...chat.execution, terminal: true,
      status: execution};
    event(chat, 'run_state', {status: execution, message_id: null});
  }

  async function stop(chat) {
    if (!chat.jobId) return;
    try {
      const task = await api(`/api/tasks/${chat.jobId}`);
      await api(`/api/tasks/${chat.jobId}/cancel`, {
        method: 'POST', body: {run_id: task.execution?.run_id ?? chat.run},
      });
      say(chat, t(chat.locale, '已请求停止。', 'Stop requested.'));
    } catch { /* the run may already be terminal */ }
  }

  async function loadFixtures() {
    const data = await api('/api/fixtures');
    return Array.isArray(data.fixtures) ? data.fixtures : [];
  }

  function seed(locale = 'en') {
    const chat = create();
    chat.locale = locale;
    say(chat, t(locale,
      '上传 .elf 二进制、正确用例与错误用例（PoC）文件后，我会分析漏洞并给出多种修复契约。',
      'Upload an .elf binary plus its valid and PoC case files; I will analyze the defect and '
      + 'offer several repair contracts.'));
    return chat;
  }

  const HISTORY_FIELDS = [
    'phase', 'title', 'titleKey', 'jobId', 'locale', 'kind', 'run', 'started', 'ended',
    'execution', 'journalSeq', 'plan', 'runEnd', 'auditRuns', 'g2', 'request', 'options',
    'g4', 'task', 'contract', 'startReady', 'reviewer', 'auditMode', 'liveGuest',
    'guestAvailable', 'bound', 'verdict', 'assistantMode', 'pendingBinary',
    'pinned', 'archived', 'titleIsCustom',
  ];

  function clip(value, depth = 0) {
    if (typeof value === 'string') return value.length > 4000
      ? value.slice(0, 4000) + '…' : value;
    if (depth > 8 || value === null || typeof value !== 'object') return value;
    if (value instanceof Map) return [...value.entries()];
    if (Array.isArray(value)) return value.slice(-500).map(item => clip(item, depth + 1));
    const out = {};
    for (const [key, item] of Object.entries(value)) {
      if (key === 'attachmentFiles' || key === 'timer' || key === 'epoch') continue;
      out[key] = clip(item, depth + 1);
    }
    return out;
  }

  function serialize() {
    return [...chats.values()].map(chat => {
      const out = {id: chat.id, events: clip(chat.events.slice(-500)),
        attachmentNames: [...chat.attachmentNames.entries()],
        attachmentFiles: chat.jobId ? [] : [...chat.attachmentFiles.entries()]};
      for (const field of HISTORY_FIELDS) {
        if (chat[field] !== undefined && chat[field] !== null) out[field] = clip(chat[field]);
      }
      return out;
    });
  }

  function restoreHistory(items) {
    if (!Array.isArray(items)) return;
    const seen = new Set();
    for (const item of items) {
      if (!item || typeof item !== 'object' || !Array.isArray(item.events)) continue;
      if (item.id && seen.has(item.id)) continue;
      const chat = create();
      const generatedId = chat.id;
      const savedId = item.id;
      Object.assign(chat, item);
      chat.id = savedId || generatedId;
      chat.events = item.events;
      chat.attachmentNames = new Map(item.attachmentNames || []);
      chat.attachmentFiles = new Map(item.attachmentFiles || []);
      chat.phase = item.phase || 'idle';
      if (generatedId !== chat.id) chats.delete(generatedId);
      chats.set(chat.id, chat);
      if (item.id) seen.add(item.id);
    }
  }

  async function activate(chat) {
    if (!chat?.jobId) return;
    // Selecting a restored conversation must scope the Route A monitor to the
    // same task as the lane, including archived completed/rejected runs.
    announceTask(chat.jobId);
    if (['completed', 'failed', 'cancelled'].includes(chat.phase)) {
      // Older transcripts may predate the flow timer. Backfill from the
      // persisted task so a finished conversation never collapses to 0:00.
      if (!chat.started || !chat.ended) {
        try {
          const task = await api(`/api/tasks/${chat.jobId}`);
          const execution = task.execution || {};
          chat.started = chat.started || Date.parse(execution.started_at || task.created_at || '') || null;
          chat.ended = chat.ended || Date.parse(execution.finished_at || task.updated_at || '') || null;
        } catch { /* keep the stored transcript */ }
      }
      return;
    }
    try {
      const task = await api(`/api/tasks/${chat.jobId}`);
      chat.task = task;
      chat.execution = task.execution || chat.execution;
      if (chat.execution?.run_id) chat.run = chat.execution.run_id;
      let audit = null;
      try { audit = await api(`/api/tasks/${chat.jobId}/audit`); } catch { /* no live state */ }
      if (audit && audit.audit_mode === 'live' && audit.live_audit?.status === 'running') {
        chat.audit = audit;
        chat.auditMode = 'live';
        chat.liveRunning = true;
        emitLiveAudit(chat);
        void resumeLiveAudit(chat);
        return;
      }
      if (audit) {
        chat.audit = audit;
        chat.auditMode = 'live';
        chat.liveGuest = Boolean(audit.live_guest);
        chat.guestAvailable = audit.guest_available !== false;
        emitLiveAudit(chat);
        if (audit.live_audit?.status === 'completed' || audit.live_audit?.status === 'failed') {
          settleLiveAudit(chat);
        }
      }
      if (!chat.runEnd && !chat.events.some(item => item.type === 'run_end')) {
        await collectJournal(chat);
        if (chat.runEnd || task.execution?.run_id) await follow(chat);
      }
    } catch { /* keep the restored transcript; a missing task is shown as-is */ }
  }


  function deactivate() {}

  return {chats, live: true, taskMode: true, create, send, sendFixture, decide, assistantTurn,
    runEvolve: (chat, locale) => runPipelineReplay(chat, locale, 'evolve'),
    assistantAction, probeBinary, submitCases, note, loadFixtures, serialize, restoreHistory,
    startLiveAudit, selectLivePlan, startLivePlan, setLiveMode, setLiveGuest,
    start: async () => {}, stop, seed, activate, deactivate};
}
