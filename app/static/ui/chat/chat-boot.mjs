// Chat has one canonical entry. General S1 repair is the default; the legacy
// G4/v1–v4 conversation engine is loaded only on the explicit compatibility
// route. Keeping the router small avoids instantiating the old task engine,
// replay pollers and localStorage state on the main path.
const params = new URLSearchParams(location.search);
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
  return params.get('mode') === 'legacy' || params.get('preview') === '1';
}

async function resolveLegacyJob() {
  const jobId = params.get('job');
  if (!jobId || isLegacyRequest() || params.get('mode') === 'general') return false;
  try {
    await fetch('/api/session', {credentials: 'same-origin', cache: 'no-store'});
    const response = await fetch('/api/workspaces/jobs/' + encodeURIComponent(jobId), {
      credentials: 'same-origin', cache: 'no-store',
    });
    return !response.ok;
  } catch {
    return false;
  }
}

async function start() {
  let legacy = isLegacyRequest();
  if (!legacy && await resolveLegacyJob()) {
    params.set('mode', 'legacy');
    history.replaceState(null, '', location.pathname + '?' + params.toString());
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
