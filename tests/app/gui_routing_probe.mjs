// Routing probe for #418 fail-closed successor; evaluates only the boot router.
// It never imports the legacy engine: source is cut before start() and only
// resolveLegacyJob/isLegacyRequest are exported into a temporary module.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { pathToFileURL } from 'node:url';

const bootPath = process.argv[2];
const source = fs.readFileSync(bootPath, 'utf8');
const cut = source.lastIndexOf('start().catch');
if (cut < 0) throw new Error('start() not found');
const routerSource = source.slice(0, cut)
  + '\nglobalThis.__routingTest = { resolveLegacyJob, isLegacyRequest, applyLegacyFallbackSearch };\n';

async function load(search) {
  const tmp = path.join(os.tmpdir(), 'boot-probe-' + process.pid + '-' + Math.random().toString(36).slice(2) + '.mjs');
  fs.writeFileSync(tmp, routerSource, 'utf8');
  globalThis.location = { search, pathname: '/ui/chat/' };
  globalThis.history = { replaceState() {} };
  await import(pathToFileURL(tmp).href);
  return globalThis.__routingTest;
}

const results = [];
function check(name, got, expected) {
  results.push({ name, pass: got === expected, got, expected });
}

function stubFetch({ status = 200, payload = null, sendSessionOk = true, sessionOk = true, sessionThrows = false, jobThrows = false } = {}) {
  let calls = 0;
  const fetchImpl = async (url) => {
    calls += 1;
    if (String(url).includes('/api/session')) {
      if (sessionThrows) throw new Error('session timeout');
      return sessionOk && sendSessionOk ? { ok: true, status: 200 } : { ok: false, status: 401 };
    }
    if (jobThrows) throw new Error('timeout');
    return {
      ok: status >= 200 && status < 300,
      status,
      json: async () => { if (payload === null) throw new Error('bad json'); return payload; },
    };
  };
  return { fetchImpl, calls: () => calls };
}

async function runJobCases(search, rows) {
  const { resolveLegacyJob } = await load(search);
  for (const [name, opts, expected, expectedCalls] of rows) {
    const mock = stubFetch(opts);
    globalThis.fetch = mock.fetchImpl;
    check(name, await resolveLegacyJob(), expected);
    check(name + ' fetch calls', mock.calls(), expectedCalls);
  }
}

// Only 409 + JSON detail.code === legacy_demo_route_separate may switch to
// legacy; every other response/error fails closed and performs no legacy call.
const jobRows = [
  ['200 general', { status: 200, payload: { ok: true } }, false, 2],
  ['409 legacy marker', { status: 409, payload: { detail: { code: 'legacy_demo_route_separate' } } }, true, 2],
  ['409 plain conflict', { status: 409, payload: { detail: { code: 'other_conflict' } } }, false, 2],
  ['409 wrong marker location', { status: 409, payload: { code: 'legacy_demo_route_separate' } }, false, 2],
  ['409 detail not object', { status: 409, payload: { detail: 'legacy_demo_route_separate' } }, false, 2],
  ['409 invalid json', { status: 409, payload: null }, false, 2],
  ['302 redirect', { status: 302, payload: {} }, false, 2],
  ['400 bad request', { status: 400, payload: { detail: { code: 'bad_request' } } }, false, 2],
  ['401 auth', { status: 401, payload: { detail: { code: 'unauthorized' } } }, false, 2],
  ['403 auth', { status: 403, payload: { detail: { code: 'forbidden' } } }, false, 2],
  ['404 not found', { status: 404, payload: { detail: { code: 'task_not_found' } } }, false, 2],
  ['429 rate limit', { status: 429, payload: { detail: { code: 'rate_limited' } } }, false, 2],
  ['500 server', { status: 500, payload: {} }, false, 2],
  ['502 gateway', { status: 502, payload: {} }, false, 2],
  ['503 unavailable', { status: 503, payload: {} }, false, 2],
  ['job timeout', { jobThrows: true }, false, 2],
  ['session not ok', { status: 200, payload: { detail: { code: 'ok' } }, sessionOk: false }, false, 1],
  ['session timeout', { sessionThrows: true }, false, 1],
];
await runJobCases('?job=tsk_abc', jobRows);

// preview=1 is not a legacy selector and never expands legacy routing: it is
// not consulted by isLegacyRequest, is ignored by the general route, and only
// the job's own 409 legacy marker can still trigger the documented fallback.
const previewRows = [
  ['preview=1 + 200 general', { status: 200, payload: { ok: true } }, false, 2],
  ['preview=1 + 409 plain conflict', { status: 409, payload: { detail: { code: 'other_conflict' } } }, false, 2],
  ['preview=1 + 409 invalid json', { status: 409, payload: null }, false, 2],
  ['preview=1 + 404', { status: 404, payload: { detail: { code: 'task_not_found' } } }, false, 2],
  ['preview=1 + 500', { status: 500, payload: {} }, false, 2],
  ['preview=1 + job timeout', { jobThrows: true }, false, 2],
  ['preview=1 + session not ok', { status: 200, payload: {}, sessionOk: false }, false, 1],
  ['preview=1 + 409 legacy marker routes only by marker', { status: 409, payload: { detail: { code: 'legacy_demo_route_separate' } } }, true, 2],
];
await runJobCases('?job=tsk_abc&preview=1', previewRows);

const previewAlone = await load('?preview=1');
check('preview=1 alone is not legacy', previewAlone.isLegacyRequest(), false);
{
  const mock = stubFetch();
  globalThis.fetch = mock.fetchImpl;
  check('preview=1 alone stays general without fetching', await previewAlone.resolveLegacyJob(), false);
  check('preview=1 alone fetch calls', mock.calls(), 0);
}

const legacyPreview = await load('?mode=legacy&job=tsk_abc&preview=1');
check('mode=legacy+preview=1 is explicit legacy only', legacyPreview.isLegacyRequest(), true);
{
  const mock = stubFetch({ status: 409, payload: { detail: { code: 'legacy_demo_route_separate' } } });
  globalThis.fetch = mock.fetchImpl;
  check('mode=legacy short-circuits without fetch', await legacyPreview.resolveLegacyJob(), false);
  check('mode=legacy fetch calls', mock.calls(), 0);
}

// M1 Option A fail-closed URL cleanup: only a valid 409 legacy fallback
// invokes applyLegacyFallbackSearch(), which strips preview=1 and sets
// mode=legacy so preview can never persist as an implicit legacy selector.
{
  const fallback = await load('?job=tsk_abc&mode=other&preview=1');
  let replaced = null;
  globalThis.history = { replaceState(_state, _title, url) { replaced = url; } };
  const cleaned = fallback.applyLegacyFallbackSearch();
  const cleanedParams = new URLSearchParams(cleaned);
  check('legacy fallback strips preview=1 from fallback search', cleanedParams.get('preview'), null);
  check('legacy fallback sets mode=legacy', cleanedParams.get('mode'), 'legacy');
  check('legacy fallback preserves job id', cleanedParams.get('job'), 'tsk_abc');
  check('legacy fallback replaceState URL', replaced, '/ui/chat/?' + cleaned);
  check('legacy fallback replaceState has no preview', replaced.includes('preview'), false);
}

const mode = await load('?job=tsk_abc&mode=legacy');
check('mode=legacy selects legacy', mode.isLegacyRequest(), true);
const general = await load('?job=tsk_abc&mode=general');
check('mode=general does not select legacy', general.isLegacyRequest(), false);
{
  const mock = stubFetch({ status: 409, payload: { detail: { code: 'legacy_demo_route_separate' } } });
  globalThis.fetch = mock.fetchImpl;
  check('mode=general + 409 marker stays general', await general.resolveLegacyJob(), false);
  check('mode=general + 409 marker fetch calls', mock.calls(), 0);
}

const failed = results.filter(r => !r.pass);
console.log(JSON.stringify({ total: results.length, failed: failed.length, results }));
process.exit(failed.length ? 1 : 0);
