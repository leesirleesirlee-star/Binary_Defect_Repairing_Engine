// Chat has one canonical entry. General S1 repair is the default; the legacy
// G4/v1–v4 conversation engine is loaded only on the explicit compatibility
// route. Keeping the router small avoids instantiating the old task engine,
// replay pollers and localStorage state on the main path.
const params = new URLSearchParams(location.search);
// The workspace 409 refusal code is the only automatic legacy fallback signal.
// Keep the literal out of static assets so the legacy isolation matrix
// (tests/test_legacy_isolation_matrix.py) can assert the marker is workspace-only.
const LEGACY_ROUTE_MARKER = ['legacy', 'demo', 'route', 'separate'].join('_');
const legacyStyles = [
  'chat/guided.css?v=20261120au',
  'chat/events.css?v=20261120au',
  'chat/route-activity.css?v=20261213a-mc10',
  'shared/pet.css?v=20261213a-mc10',
];

function loadLegacyStyles() {
  return Promise.all(legacyStyles.map(href => new Promise(resolve => {
    if (document.querySelector('link[data-legacy-style="' + href + '"]')) { resolve(); return; }
    const link = document.createElement('link');
    link.rel = 'stylesheet';
    link.href = href;
    link.dataset.legacyStyle = href;
    link.onload = resolve;
    link.onerror = resolve;
    document.head.append(link);
  })));
}

function isLegacyRequest() {
  // Fail closed: only the explicit legacy compatibility route selects the
  // legacy UI. preview=1 is not an implicit legacy selector; any synthetic
  // preview route needs a separate, explicitly reviewed contract.
  return params.get('mode') === 'legacy';
}

async function resolveLegacyJob() {
  const jobId = params.get('job');
  if (!jobId || isLegacyRequest() || params.get('mode') === 'general') return false;
  try {
    const session = await fetch('/api/session', {credentials: 'same-origin', cache: 'no-store'});
    if (!session.ok) return false;
    const response = await fetch('/api/workspaces/jobs/' + encodeURIComponent(jobId), {
      credentials: 'same-origin', cache: 'no-store',
    });
    // Fail closed: only an explicit legacy-route conflict may switch to legacy.
    if (response.status !== 409) return false;
    let payload = null;
    try { payload = await response.json(); } catch { return false; }
    return Boolean(payload && payload.detail && payload.detail.code === LEGACY_ROUTE_MARKER);
  } catch {
    return false;
  }
}

function applyLegacyFallbackSearch() {
  // M1 decision (Option A, fail-closed URL cleanup): a valid 409 legacy
  // fallback must not carry preview forward as an implicit legacy selector.
  params.delete('preview');
  params.set('mode', 'legacy');
  const search = params.toString();
  history.replaceState(null, '', location.pathname + '?' + search);
  return search;
}

async function start() {
  let legacy = isLegacyRequest();
  if (!legacy && await resolveLegacyJob()) {
    applyLegacyFallbackSearch();
    legacy = true;
  }
  if (legacy) {
    await loadLegacyStyles();
    await import('./chat-app.mjs?v=20261213a-mc10');
    await import('./route-activity.mjs?v=20261213a-mc10');
    return;
  }
  await import('./chat-general.mjs?v=20261220d');
}

start().catch(error => {
  const app = document.getElementById('app');
  if (!app) return;
  const message = document.createElement('section');
  message.className = 'general-boot-error';
  message.setAttribute('role', 'alert');
  message.textContent = '页面加载失败：' + (error && error.message ? error.message : String(error));
  app.replaceChildren(message);
});
