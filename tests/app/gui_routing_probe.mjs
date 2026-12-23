// Routing probe for #418 fail-closed successor; evaluates only the boot router.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { pathToFileURL } from 'node:url';

const bootPath = process.argv[2];
const source = fs.readFileSync(bootPath, 'utf8');
const cut = source.lastIndexOf('start().catch');
if (cut < 0) throw new Error('start() not found');
const routerSource = source.slice(0, cut) + '\nglobalThis.__routingTest = { resolveLegacyJob, isLegacyRequest };\n';

async function load(search) {
  const tmp = path.join(os.tmpdir(), 'boot-probe-' + process.pid + '-' + Math.random().toString(36).slice(2) + '.mjs');
  fs.writeFileSync(tmp, routerSource, 'utf8');
  globalThis.location = { search };
  globalThis.history = { replaceState() {} };
  await import(pathToFileURL(tmp).href);
  return globalThis.__routingTest;
}

const results = [];
function check(name, got, expected) {
  results.push({ name, pass: got === expected, got, expected });
}

const { resolveLegacyJob } = await load('?job=tsk_abc');
const cases = [
  ['200 general', 200, {ok: true}, false, true],
  ['409 legacy marker', 409, {detail: {code: 'legacy_demo_route_separate'}}, true, true],
  ['409 plain conflict', 409, {detail: {code: 'other_conflict'}}, false, true],
  ['409 invalid json', 409, null, false, true],
  ['400 bad request', 400, {detail: {code: 'bad_request'}}, false, true],
  ['401 auth', 401, {detail: {code: 'unauthorized'}}, false, true],
  ['403 auth', 403, {detail: {code: 'forbidden'}}, false, true],
  ['404 not found', 404, {detail: {code: 'task_not_found'}}, false, true],
  ['429 rate limit', 429, {detail: {code: 'rate_limited'}}, false, true],
  ['500 server', 500, {}, false, true],
  ['502 gateway', 502, {}, false, true],
  ['timeout', 0, null, false, false],
  ['session not ok', 200, {detail: {code: 'ok'}}, false, true, false],
];
for (const [name, status, payload, expected, sendSessionOk, sessionOk = true] of cases) {
  globalThis.fetch = async (url) => {
    if (String(url).includes('/api/session')) {
      return sessionOk && sendSessionOk ? {ok: true, status: 200} : {ok: false, status: 401};
    }
    if (status === 0) throw new Error('timeout');
    return {
      ok: status >= 200 && status < 300,
      status,
      json: async () => { if (payload === null) throw new Error('bad json'); return payload; },
    };
  };
  check(name, await resolveLegacyJob(), expected);
}

const preview = await load('?job=tsk_abc&preview=1');
check('preview=1 does not select legacy', preview.isLegacyRequest(), false);
const mode = await load('?job=tsk_abc&mode=legacy');
check('mode=legacy selects legacy', mode.isLegacyRequest(), true);
const general = await load('?job=tsk_abc&mode=general');
check('mode=general does not select legacy', general.isLegacyRequest(), false);

const failed = results.filter(r => !r.pass);
console.log(JSON.stringify({ total: results.length, failed: failed.length, results }));
process.exit(failed.length ? 1 : 0);
