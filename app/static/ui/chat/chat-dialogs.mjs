import {assistantKey} from '../shared/assistant-key.mjs?v=20261120au';
import {LANGUAGES} from '../shared/languages.mjs?v=20261120au';
import {openSettingsDialog} from '../shared/settings-dialog.mjs?v=20261214a-chat1';
import {modelLabel, modelPicker} from '../shared/model-picker.mjs?v=20261120au';
import {enableDialogCloseMotion} from '../shared/dialog-motion.mjs?v=20261120au';
import {el} from '../shared/dom.mjs?v=20261120au';
import {control, displayTitle} from './chat-view.mjs?v=20261214a-chat1';

function dialog(title, content, t) {
  const trigger = document.activeElement;
  const popup = el('dialog', {class: 'popup', 'aria-label': title},
    el('header', {}, el('h2', {}, title), control(t('close'), () => popup.close(), {glyph: 'x', compact: true})), content);
  popup.addEventListener('close', () => {
    popup.remove();
    if (trigger?.isConnected) trigger.focus();
  });
  document.body.append(popup);
  enableDialogCloseMotion(popup);
  popup.showModal();
  return popup;
}

export function openSettings({t, locale, theme, preference, getTheme, getModel, setModel, clearDrafts, openModel, initialSection}) {
  return openSettingsDialog({
    locale,
    initialSection,
    getTheme: getTheme || (() => theme),
    setTheme: value => preference('theme', value),
    setLanguage: value => preference('language', value),
    getModel,
    setModel,
    clearDrafts,
    openModel,
  });
}

export function openSearch({t, engine, select}) {
  const matches = el('div', {class: 'search-results'});
  const input = el('input', {type: 'search', placeholder: t('search'), 'aria-label': t('search'),
    oninput: () => update()});
  function update() {
    const query = input.value.trim().toLowerCase();
    const results = [...engine.chats.values()].reverse().filter(chat => chat.events.length &&
      displayTitle(chat, t).toLowerCase().includes(query));
    matches.replaceChildren(...results.map(chat => control(displayTitle(chat, t), () => {
      popup.close();
      select(chat);
    }, {glyph: 'chat'})));
    if (!results.length) matches.append(el('p', {class: 'muted'}, t('noMatch')));
  }
  const popup = dialog(t('search'), el('div', {}, input, matches), t);
  update();
  input.focus();
}

export function openModel({t, model, preference}) {
  let selectedModel = model;
  const picker = modelPicker({value: model, defaultLabel: t('managedModel'),
    ariaLabel: t('modelChoice'), onChange: value => {
      selectedModel = value;
      preference('model', value);
    }});

  const status = el('output', {class: 'provider-status'}, t('managedKey'));
  const input = el('input', {type: 'password', id: 'assistant-key-input', class: 'key-input',
    autocomplete: 'off', spellcheck: 'false', placeholder: 'sk-…', 'aria-label': t('apiKey')});
  const result = el('p', {class: 'key-result muted', role: 'status'});
  const save = control(t('keySave'), () => saveKey(), {tone: 'primary'});
  const test = control(t('keyTest'), () => testKey());
  const clear = control(t('keyClear'), () => clearKey());
  const help = el('p', {class: 'muted model-help'}, t('keySetup'));
  const editor = el('div', {class: 'key-editor'}, input,
    el('div', {class: 'key-actions'}, save, test, clear));

  function testResult(outcome) {
    if (!outcome?.ok) return t('keyFailed').replace('{detail}', outcome?.error || 'unknown');
    const requestedId = selectedModel === 'default' ? null : selectedModel;
    const requested = requestedId ? modelLabel(requestedId, t('managedModel')) : null;
    const actual = typeof outcome.model === 'string' ? outcome.model : '';
    if (requestedId && actual && actual.toLowerCase() !== requestedId.toLowerCase()) {
      return t('keyPassed') + ' · ' + requested + ' → ' + actual
        + (t('keyAliasSuffix') || ' (provider-returned model)');
    }
    return t('keyPassed') + ' · ' + (requested || actual || '—');
  }

  function render(payload) {
    const key = payload?.key ?? payload ?? {};
    status.textContent = t('keyCurrent').replace('{status}',
      key.configured
        ? (key.source === 'environment' ? t('managedKey') : (key.masked || '•••'))
        : t('keyNotConfigured'));
    const environment = key.source === 'environment';
    editor.style.display = environment ? 'none' : '';
    help.hidden = Boolean(key.configured);
    clear.disabled = !key.can_clear;
    if (environment) result.textContent = t('managedKey');
  }

  async function refresh() {
    try { render(await assistantKey.status()); }
    catch { result.textContent = t('keyReadFailed'); }
  }

  async function saveKey() {
    const value = input.value.trim();
    if (!value) { result.textContent = t('keyRequired'); input.focus(); return; }
    save.disabled = true;
    test.disabled = true;
    result.textContent = t('keyTesting');
    try {
      const saved = await assistantKey.save(value);
      input.value = '';
      render(saved);
      result.textContent = t('keySaved');
      const outcome = await assistantKey.test(selectedModel === 'default' ? null : selectedModel);
      result.textContent = testResult(outcome);
      await refresh();
    } catch (error) {
      result.textContent = t('keyFailed').replace('{detail}', error.message);
    } finally {
      save.disabled = false;
      test.disabled = false;
    }
  }

  async function testKey() {
    test.disabled = true;
    result.textContent = t('keyTesting');
    try {
      const outcome = await assistantKey.test(selectedModel === 'default' ? null : selectedModel);
      result.textContent = testResult(outcome);
      await refresh();
    } catch (error) {
      result.textContent = t('keyFailed').replace('{detail}', error.message);
    } finally {
      test.disabled = false;
    }
  }

  async function clearKey() {
    clear.disabled = true;
    try {
      render(await assistantKey.clear());
      result.textContent = t('keyCleared');
    } catch (error) {
      result.textContent = t('keyFailed').replace('{detail}', error.message);
    } finally {
      clear.disabled = false;
    }
  }

  const modal = dialog(t('modelConfig'), el('div', {class: 'model-form'},
    el('section', {class: 'model-key'},
      el('div', {}, el('p', {class: 'model-label'}, t('apiKey')), status),
      editor, result, help),
    el('p', {class: 'model-label'}, t('modelChoice')),
    picker,
    el('p', {class: 'muted model-help'}, t('previewModel'))), t);
  refresh();
  return modal;
}

export function openLanguage({t, locale, choose}) {
  const field = el('fieldset', {},
    el('div', {class: 'segments'}, LANGUAGES.map(({code, native}) =>
      el('label', {}, el('input', {type: 'radio', name: 'language-picker', value: code,
        checked: code === locale,
        onchange: () => {
          popup.close();
          choose(code);
        }}), el('span', {}, native)))));
  const popup = dialog(t('language'), el('div', {class: 'settings'}, field), t);
}

// Issue #144 follow-up: a read-only GitHub / evolve dialog, opened from the
// chat header. It renders the same /api/github/* and /api/evolve/status data as
// the console page; the token is never fetched or displayed.
export function openGitHub({t}) {
  const status = el('p', {class: 'muted'}, '读取中…');
  const repo = el('pre', {});
  const commits = el('pre', {});
  const pulls = el('pre', {});
  const evolve = el('pre', {});
  const body = el('div', {},
    el('h3', {}, 'GitHub 连接'), status, repo,
    el('h3', {}, '最近提交'), commits,
    el('h3', {}, '未合并 PR'), pulls,
    el('h3', {}, '自进化 (evolve)'), evolve);
  const popup = dialog('GitHub / evolve', body, t);
  void loadGitHubPanel({status, repo, commits, pulls, evolve});
  return popup;
}

async function fetchJson(path) {
  const response = await fetch(path, {credentials: 'same-origin', cache: 'no-store'});
  return response.ok ? response.json() : null;
}

async function loadGitHubPanel({status, repo, commits, pulls, evolve}) {
  try {
    const st = await fetchJson('/api/github/status');
    status.textContent = st && st.configured
      ? '已连接 · ' + st.repo + ' · token ' + (st.token || '已配置')
      : '未配置 GitHub token';
    if (st && st.configured) {
      const info = await fetchJson('/api/github/repo');
      if (info) {
        repo.textContent = info.full_name + ' · ' + (info.default_branch || '')
          + ' · ★' + (info.stars ?? 0) + ' · open issues ' + (info.open_issues ?? 0);
      }
      const recent = await fetchJson('/api/github/commits?limit=5');
      commits.textContent = (recent?.commits || []).map(c => c.sha + '  ' + c.message).join('\n') || '无';
      const prs = await fetchJson('/api/github/pulls?state=open');
      pulls.textContent = (prs?.pulls || []).map(p => '#' + p.number + '  ' + p.title).join('\n') || '无';
    }
    const ev = await fetchJson('/api/evolve/status');
    evolve.textContent = ev && ev.available
      ? 'ledger ' + (ev.ledger_id || '') + ' · rev ' + (ev.revision ?? '—')
        + ' · active ' + ev.active_skills + ' · retired ' + ev.retired_skills
        + ' · routes ' + ev.routes + ' · '
        + (ev.wired ? '已接线' : '未接入修复流水线') + '\n'
        + (ev.history_rows || []).map(h => 'rev ' + h.revision + ' · '
          + (h.accepted ? 'accepted' : 'rejected') + ' · '
          + (h.baseline_rate ?? '—') + ' → ' + (h.candidate_rate ?? '—')).join('\n')
      : '不可用：' + (ev?.reason || 'unknown');
  } catch (error) {
    status.textContent = '读取失败：' + (error && (error.message || error));
  }
}
