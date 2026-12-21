// Render the real unified-workspace UI module (workspaces.mjs) against a
// persisted /api/workspaces projection using a minimal DOM shim.  Used by
// tests/app/test_p0_four_surface_audit.py to assert the GUI surface (rendered
// DOM text/attributes) without a browser.  The module source is loaded
// unmodified except for replacing the trailing boot() call with an exposure of
// the internal state/render functions; no application code is reimplemented.

import fs from 'node:fs';
import vm from 'node:vm';

class FakeNode {
  constructor(nodeType, tag, data) {
    this.nodeType = nodeType;
    this.tagName = tag;
    this.data = data === undefined ? '' : String(data);
    this.children = [];
    this.attributes = new Map();
    this.listeners = [];
    this.disabled = false;
    this.checked = false;
    this.selected = false;
    this.className = '';
    this.id = '';
  }

  get textContent() {
    if (this.nodeType === 3) return this.data;
    return this.children.map((child) => child.textContent).join('');
  }

  set textContent(value) {
    this.children = value === '' || value === null || value === undefined
      ? []
      : [new FakeNode(3, '#text', value)];
  }

  append(...nodes) {
    for (const node of nodes) {
      if (node instanceof FakeNode) this.children.push(node);
      else this.children.push(new FakeNode(3, '#text', String(node)));
    }
  }

  replaceChildren(...nodes) {
    this.children = [];
    this.append(...nodes);
  }

  setAttribute(name, value) {
    this.attributes.set(name, String(value));
    if (name === 'id') this.id = String(value);
    if (name === 'class') this.className = String(value);
  }

  getAttribute(name) {
    return this.attributes.has(name) ? this.attributes.get(name) : null;
  }

  addEventListener(type, handler) {
    this.listeners.push({ type, handler });
  }
}

const root = new FakeNode(1, 'div', '');
const documentShim = {
  getElementById(id) {
    return id === 'app' ? root : null;
  },
  createElement(tag) {
    return new FakeNode(1, String(tag), '');
  },
  createTextNode(text) {
    return new FakeNode(3, '#text', text);
  },
};

function escapeHTML(text) {
  return String(text)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function toHTML(node) {
  if (node.nodeType === 3) return escapeHTML(node.data);
  const attrs = [];
  if (node.className) attrs.push('class="' + escapeHTML(node.className) + '"');
  for (const [key, value] of node.attributes.entries()) {
    if (key === 'class') continue;
    attrs.push(escapeHTML(key) + '="' + escapeHTML(value) + '"');
  }
  if (node.disabled) attrs.push('disabled="true"');
  if (node.checked) attrs.push('checked="true"');
  if (node.selected) attrs.push('selected="true"');
  const open = '<' + node.tagName + (attrs.length ? ' ' + attrs.join(' ') : '') + '>';
  return open + node.children.map(toHTML).join('') + '</' + node.tagName + '>';
}

function collect(node, rows) {
  if (node.nodeType !== 1) return;
  const tag = node.tagName.toLowerCase();
  if (['button', 'input', 'span', 'div', 'section', 'h2', 'h3', 'p', 'td', 'dd'].includes(tag)) {
    rows.push({
      tag,
      class: node.className,
      id: node.id,
      disabled: Boolean(node.disabled),
      text: node.textContent,
    });
  }
  for (const child of node.children) collect(child, rows);
}

function main() {
  const input = JSON.parse(fs.readFileSync(0, 'utf8'));
  const modulePath = input.module_path;
  let source = fs.readFileSync(modulePath, 'utf8');
  // workspaces.mjs is an ES module for Chat's dynamic import. This audit
  // harness runs it as a classic vm script, so drop only the export keywords
  // while keeping every function and its body verbatim.
  // wave 6C-8: inline the small pure view-request-gate helper so the classic
  // vm harness can keep loading workspaces.mjs without a bundler.
  source = source.replace(
    /^import\s+\{createLatestOnlyGate\}\s+from\s+['"][^'"]+['"];\s*$/m,
    '',
  );
  const helperPath = modulePath.replace(/workspaces\.mjs$/, 'view-request-gate.mjs');
  if (fs.existsSync(helperPath)) {
    const helper = fs.readFileSync(helperPath, 'utf8').replace(/^export\s+/gm, '');
    source = helper + '\n' + source;
  }
  source = source.replace(
    /^export\s+(?=(?:async\s+)?function\b|const\b|let\b|class\b)/gm,
    '',
  );
  const marker = '\nboot();';
  const index = source.lastIndexOf(marker);
  if (index === -1) {
    throw new Error('boot() call marker not found in workspaces.mjs');
  }
  source = source.slice(0, index) + '\n;globalThis.__auditWorkspaces = {state, render};\n';
  const context = vm.createContext({
    document: documentShim,
    Node: FakeNode,
    console,
    fetch: () => { throw new Error('network fetch is not expected in the DOM harness'); },
  });
  vm.runInContext(source, context, { filename: modulePath });
  const audit = context.__auditWorkspaces;
  if (!audit || typeof audit.render !== 'function') {
    throw new Error('workspaces.mjs did not expose state/render');
  }
  const tabs = input.tabs || ['job', 'binary', 'patch', 'evidence'];
  const output = {tabs: {}};
  for (const tab of tabs) {
    const viewBefore = JSON.stringify(input.view === undefined ? null : input.view);
    audit.state.csrf = 'audit-csrf';
    audit.state.tasks = input.tasks || [];
    audit.state.taskId = input.task_id || null;
    audit.state.view = input.view === undefined ? null : JSON.parse(viewBefore);
    audit.state.error = input.error || null;
    audit.state.busy = false;
    audit.state.tab = tab;
    audit.render();
    const elements = [];
    collect(root, elements);
    output.tabs[tab] = {
      html: toHTML(root),
      text: root.textContent,
      elements,
      buttons: elements.filter((row) => row.tag === 'button'),
      inputs: elements.filter((row) => row.tag === 'input'),
      notices: elements.filter((row) => (row.class || '').split(' ').includes('notice')),
    };
    const viewAfter = JSON.stringify(audit.state.view);
    output.tabs[tab].view_mutated = viewBefore !== viewAfter;
  }
  process.stdout.write(JSON.stringify(output));
}

main();
