import {pathToFileURL} from 'node:url';

const root = process.argv[2];
const url = suffix => pathToFileURL(root + '/app/static/ui/' + suffix).href;
const gateModule = await import(url('workspaces/view-request-gate.mjs'));
const storeModule = await import(url('chat/transcript-store.mjs'));
const gate = gateModule.createLatestOnlyGate();
const a = gate.start('A');
const b = gate.start('B');
const c = gate.start('C');
gate.invalidate();
const gateOut = {
  aAborted: Boolean(a.signal && a.signal.aborted),
  bAborted: Boolean(b.signal && b.signal.aborted),
  cAborted: Boolean(c.signal && c.signal.aborted),
  aCurrent: gate.isCurrent(a),
  bCurrent: gate.isCurrent(b),
  cCurrent: gate.isCurrent(c),
  requestIds: [a.requestedId, b.requestedId, c.requestedId],
};
const ids = storeModule.createMessageIdFactory('msg', () => 1700000000000);
const id1 = ids();
const id2 = ids();
const msg1 = {role: 'user', text: 'hello', at: 1};
const msg2 = {role: 'user', text: 'hello', at: 2};
const sig1 = storeModule.messageRenderSignature(msg1);
const sig2 = storeModule.messageRenderSignature(msg2);
const plan = storeModule.planTranscriptRows(['a', 'b', 'c'], [{key: 'b'}, {key: 'c'}, {key: 'd'}], entry => entry.key);
const storeOut = {id1, id2, unique: id1 !== id2, sig1, sig2, sigChanged: sig1 !== sig2, plan};
console.log(JSON.stringify({gate: gateOut, store: storeOut}));
