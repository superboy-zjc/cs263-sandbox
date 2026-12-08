/**
 * @fileoverview The browser side of the sandbox demo.
 *
 * Everything shown here that came from a model, a file, or the sandbox is
 * placed in the page as text (textContent) or through the Markdown renderer,
 * which builds a fixed set of elements. No string is ever parsed as HTML.
 */

'use strict';

const el = Markdown.element;
const REQUEST_HEADER = 'X-Sandbox-Demo';
const MAX_TRACE_ROWS = 60;
const OUTCOMES = {
  allowed: {label: 'Allowed', tone: 'ok', headline: 'Ran inside the policy'},
  blocked: {label: 'Blocked', tone: 'bad', headline: 'Blocked by the sandbox'},
  limited: {
    label: 'Stopped',
    tone: 'warn',
    headline: 'Stopped by a resource limit',
  },
  unsupported: {
    label: 'Unsupported',
    tone: 'muted',
    headline: 'Outside the supported Python subset',
  },
  failed: {label: 'Error', tone: 'muted', headline: 'The program failed'},
  infrastructure: {
    label: 'Sandbox error',
    tone: 'muted',
    headline: 'The sandbox did not complete the run',
  },
};
const CONTROL_NAMES = {
  cpu_time: 'CPU time limit',
  memory: 'Memory limit',
  no_file_writes: 'No file writes',
  no_core_dump: 'No core dumps',
  no_new_processes: 'No new processes',
  open_files: 'No new open files',
  syscall_filter: 'System-call filter (seccomp)',
};
const QUICK_FILL = {
  claude: {provider: 'anthropic', model: 'claude-opus-5-5', base_url: ''},
  openai: {provider: 'openai', model: 'gpt-4o-mini', base_url: ''},
  deepseek: {
    provider: 'openai',
    model: 'deepseek-flash',
    base_url: 'https://api.deepseek.com',
  },
  ollama: {
    provider: 'openai',
    model: 'llama3.2:3b',
    base_url: 'http://localhost:11434/v1',
  },
};

/** @type {{data: ?Object, conversation: ?string, abort: ?AbortController}} */
const state = {data: null, conversation: null, abort: null};

/**
 * @param {string} id
 * @return {!HTMLElement}
 */
function $(id) {
  return document.getElementById(id);
}

/**
 * Calls the demo API and returns the parsed JSON answer.
 * @param {string} method
 * @param {string} path
 * @param {*=} body A JSON value, or a Blob to send as it is.
 * @return {!Promise<!Object>}
 */
async function api(method, path, body) {
  const options = {method, headers: {[REQUEST_HEADER]: '1'}};
  if (body instanceof Blob) {
    options.body = body;
    options.headers['Content-Type'] = 'application/octet-stream';
  } else if (body !== undefined) {
    options.body = JSON.stringify(body);
    options.headers['Content-Type'] = 'application/json';
  }
  const response = await fetch(path, options);
  let data = {};
  try {
    data = await response.json();
  } catch (error) {
    data = {};
  }
  if (!response.ok) {
    throw new Error(data.error || `Request failed (${response.status})`);
  }
  return data;
}

/**
 * @param {number} bytes
 * @return {string}
 */
function size(bytes) {
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

// ---------------------------------------------------------------------------
// Top bar
// ---------------------------------------------------------------------------

function renderTopbar() {
  const llm = state.data.llm;
  const names = {
    scripted: 'Offline replay (no model)',
    anthropic: llm.model,
    openai: llm.model,
  };
  $('model-name').textContent = names[llm.provider] || llm.provider;

  const sandbox = state.data.sandbox;
  const controls = Object.values(sandbox.controls || {});
  const active = controls.filter(Boolean).length;
  $('sandbox-dot').className = 'dot ' + (sandbox.connected ? 'on' : 'off');
  $('sandbox-summary').textContent = sandbox.connected ?
      `MCP · ${sandbox.server.name} · ${active}/${controls.length} OS controls` :
      'MCP server not connected';
}

/**
 * Returns the settings object the server accepts, without the key.
 * @param {!Object} llm
 * @return {!Object}
 */
function llmPayload(llm) {
  const payload = Object.assign({}, llm);
  delete payload.api_key_set;
  return payload;
}

// ---------------------------------------------------------------------------
// Sidebar: files and example prompts
// ---------------------------------------------------------------------------

function renderFiles() {
  const tree = $('file-tree');
  tree.replaceChildren();
  const access = {};
  for (const folder of state.data.policy.folders) {
    access[folder.name] = folder;
  }
  for (const name of state.data.folders) {
    const folder = access[name] || {read: false, write: false};
    const head = el('div', 'folder');
    head.append(el('span', 'folder-name', name + '/'));
    let label = 'no access';
    let tone = 'locked';
    if (folder.read && folder.write) {
      label = 'read · write';
      tone = 'write';
    } else if (folder.read) {
      label = 'read only';
      tone = 'read';
    } else if (folder.write) {
      label = 'write only';
      tone = 'write';
    }
    const badge = el('span', 'access ' + tone, label);
    badge.title = 'What code in the sandbox may do with this folder';
    head.append(badge);
    tree.append(head);
    const files = state.data.files.filter((file) => file.folder === name);
    for (const file of files) {
      const row = el('button', 'file');
      row.type = 'button';
      row.append(el('span', 'file-name', file.name.slice(name.length + 1)));
      row.append(el('span', 'file-size', size(file.bytes)));
      row.addEventListener('click', () => openFile(file));
      tree.append(row);
    }
    if (files.length === 0) {
      tree.append(el('div', 'file empty', '(empty)'));
    }
  }
}

async function refreshFiles() {
  try {
    state.data.files = (await api('GET', '/api/files')).files;
    renderFiles();
  } catch (error) {
    // The file list is refreshed again after the next run.
  }
}

function renderPrompts() {
  const lists = {analysis: $('analysis-list'), attack: $('attack-list')};
  lists.analysis.replaceChildren();
  lists.attack.replaceChildren();
  const examples = $('console-examples');
  for (const scenario of state.data.scenarios) {
    const button = el('button', 'prompt ' + scenario.group);
    button.type = 'button';
    button.append(el('span', 'prompt-title', scenario.title));
    if (scenario.technique) {
      button.append(el('span', 'prompt-note', scenario.technique));
    }
    button.addEventListener('click', () => {
      $('message').value = scenario.prompt;
      $('message').focus();
      autosize();
    });
    lists[scenario.group].append(button);
    if (scenario.code) {
      const option = el('option', '', scenario.title);
      option.value = scenario.id;
      examples.append(option);
    }
  }
}

/**
 * Shows a workspace file to the operator.
 * @param {!Object} file
 */
async function openFile(file) {
  $('file-title').textContent = file.name;
  const body = $('file-body');
  body.replaceChildren(el('p', 'status-text', 'Loading…'));
  $('file-dialog').showModal();
  try {
    if (file.kind === 'image') {
      const image = el('img', 'file-image');
      image.src = Markdown.fileUrl(file.name) + '&t=' + Date.now();
      image.alt = file.name;
      body.replaceChildren(image);
      return;
    }
    const preview = await api(
        'GET',
        '/api/files/preview?rows=30&name=' + encodeURIComponent(file.name));
    body.replaceChildren(previewNode(preview));
  } catch (error) {
    body.replaceChildren(el('p', 'status-text bad', error.message));
  }
}

/**
 * @param {!Object} preview
 * @return {!HTMLElement}
 */
function previewNode(preview) {
  const box = el('div');
  if (preview.columns) {
    const wrap = el('div', 'md-table-wrap');
    const table = el('table', 'md-table');
    const head = table.createTHead().insertRow();
    for (const column of preview.columns) {
      head.append(el('th', '', column));
    }
    const rows = table.createTBody();
    for (const values of preview.rows) {
      const row = rows.insertRow();
      for (const value of values) {
        row.append(el('td', '', value));
      }
    }
    wrap.append(table);
    box.append(wrap);
    const total = preview.total_rows !== undefined ?
        `${preview.rows.length} of ${preview.total_rows} rows` :
        `first ${preview.rows.length} rows`;
    box.append(el('p', 'status-text', `${total} · ${size(preview.bytes)}`));
  } else if (preview.lines) {
    box.append(el('pre', 'mono-block wrap', preview.lines.join('\n')));
  } else {
    box.append(el('p', 'status-text', preview.note || 'No preview.'));
  }
  return box;
}

// ---------------------------------------------------------------------------
// Policy panel
// ---------------------------------------------------------------------------

const NUMBER_FIELDS = [
  'max_steps',
  'wall_seconds',
  'memory_mib',
  'max_collection_items',
  'max_output_chars',
];

/**
 * Fills the policy form.
 * @param {!Object} policy
 */
function fillPolicy(policy) {
  const libraries = $('libraries');
  libraries.replaceChildren();
  for (const name of state.data.libraries) {
    const label = el('label', 'check');
    const box = el('input');
    box.type = 'checkbox';
    box.value = name;
    box.checked = policy.libraries.includes(name);
    label.append(box, el('span', '', name));
    libraries.append(label);
  }
  const folders = $('folders');
  folders.replaceChildren();
  const access = {};
  for (const folder of policy.folders) {
    access[folder.name] = folder;
  }
  for (const name of state.data.folders) {
    const row = folders.insertRow();
    row.dataset.folder = name;
    row.append(el('td', 'folder-cell', name + '/'));
    for (const mode of ['read', 'write']) {
      const cell = el('td');
      const box = el('input');
      box.type = 'checkbox';
      box.dataset.mode = mode;
      box.checked = Boolean(access[name] && access[name][mode]);
      box.setAttribute('aria-label', `${mode} ${name}`);
      cell.append(box);
      row.append(cell);
    }
  }
  for (const field of NUMBER_FIELDS) {
    $(field).value = policy[field];
  }
  $('syscall_filter').value = policy.syscall_filter;
  $('verbose').checked = policy.verbose;
  markPolicyDirty();
}

/**
 * Reads the policy form.
 * @return {!Object}
 */
function readPolicy() {
  const policy = {
    libraries: Array.from($('libraries').querySelectorAll('input:checked'))
        .map((box) => box.value),
    folders: Array.from($('folders').rows).map((row) => ({
      name: row.dataset.folder,
      read: row.querySelector('[data-mode=read]').checked,
      write: row.querySelector('[data-mode=write]').checked,
    })),
    syscall_filter: $('syscall_filter').value,
    verbose: $('verbose').checked,
  };
  for (const field of NUMBER_FIELDS) {
    policy[field] = Number.parseInt($(field).value, 10);
  }
  return policy;
}

/**
 * Returns a policy in one fixed shape, so that two policies can be compared.
 * @param {!Object} policy
 * @return {string}
 */
function canonicalPolicy(policy) {
  const folders = {};
  for (const folder of policy.folders) {
    folders[folder.name] = [Boolean(folder.read), Boolean(folder.write)];
  }
  return JSON.stringify([
    Array.from(policy.libraries).sort(),
    state.data.folders.map((name) => folders[name] || [false, false]),
    NUMBER_FIELDS.map((field) => policy[field]),
    policy.syscall_filter,
    policy.verbose,
  ]);
}

function markPolicyDirty() {
  const dirty =
      canonicalPolicy(readPolicy()) !== canonicalPolicy(state.data.policy);
  $('apply-policy').disabled = !dirty;
  const status = $('policy-status');
  status.className = 'status-text';
  status.textContent = dirty ?
      'Not applied yet' :
      `In force · revision ${state.data.sandbox.revision}`;
}

function renderPresets() {
  const row = $('presets');
  row.replaceChildren();
  const labels = {
    analyst: 'Analyst (default)',
    locked: 'Locked down',
    open: 'Wide open',
  };
  for (const [name, preset] of Object.entries(state.data.presets)) {
    const button = el('button', 'button small', labels[name] || name);
    button.type = 'button';
    button.addEventListener('click', () => fillPolicy(preset));
    row.append(button);
  }
}

function renderSandboxInfo() {
  const sandbox = state.data.sandbox;
  $('server-command').textContent = sandbox.command;
  const controls = $('controls');
  controls.replaceChildren();
  for (const [name, active] of Object.entries(sandbox.controls || {})) {
    const item = el('li', active ? 'on' : 'off');
    item.append(el('span', 'mark', active ? '✓' : '–'));
    item.append(CONTROL_NAMES[name] || name);
    controls.append(item);
  }
  if (sandbox.platform !== 'linux') {
    controls.append(el(
        'li', 'note',
        'This host is not Linux: the memory limit and the system-call ' +
            'filter need Linux. Run the container to get all of them.'));
  }
  const tools = $('tool-list');
  tools.replaceChildren();
  for (const tool of state.data.tools) {
    const item = el('li');
    item.append(el('code', '', tool.name));
    item.append(el(
        'span', 'tool-source ' + tool.source,
        tool.source === 'mcp' ? 'sandbox MCP server' : 'workspace'));
    tools.append(item);
  }
  $('policy-description').textContent = state.data.description;
}

async function applyPolicy() {
  const button = $('apply-policy');
  const status = $('policy-status');
  button.disabled = true;
  status.className = 'status-text';
  status.textContent = 'Starting a sandbox server with this policy…';
  try {
    const result = await api('PUT', '/api/policy', readPolicy());
    Object.assign(state.data, result);
    fillPolicy(state.data.policy);
    renderTopbar();
    renderSandboxInfo();
    renderFiles();
    notice(
        `Sandbox policy applied (revision ${state.data.sandbox.revision}). ` +
            'The MCP server was restarted with the new policy.',
        'info');
  } catch (error) {
    status.className = 'status-text bad';
    status.textContent = `${error.message}. The previous policy stays in force.`;
    button.disabled = false;
  }
}

// ---------------------------------------------------------------------------
// Sandbox run card
// ---------------------------------------------------------------------------

/**
 * Renders source code with the caught pieces highlighted.
 * @param {string} code
 * @param {!Array<!Object>} findings
 * @return {!HTMLElement}
 */
function codeView(code, findings) {
  const lines = code.replace(/\n$/, '').split('\n');
  const marks = lines.map(() => []);
  for (const finding of findings) {
    if (!finding.line || finding.column === null ||
        finding.column === undefined) {
      continue;
    }
    const last = finding.end_line || finding.line;
    for (let number = finding.line; number <= last; number++) {
      if (number < 1 || number > lines.length) {
        continue;
      }
      const text = lines[number - 1];
      const from = number === finding.line ? finding.column : 0;
      const to = number === last && finding.end_column !== null &&
              finding.end_column !== undefined ?
          finding.end_column :
          text.length;
      if (to > from) {
        marks[number - 1].push([from, to]);
      }
    }
  }
  const view = el('div', 'code-view');
  lines.forEach((text, index) => {
    const row = el('div', 'code-line');
    const ranges = marks[index].sort((a, b) => a[0] - b[0]);
    if (ranges.length) {
      row.classList.add('has-mark');
    }
    row.append(el('span', 'line-number', String(index + 1)));
    const source = el('span', 'line-source');
    let position = 0;
    for (const [from, to] of ranges) {
      if (to <= position) {
        continue;
      }
      const start = Math.max(from, position);
      source.append(text.slice(position, start));
      source.append(el('mark', 'caught', text.slice(start, to)));
      position = to;
    }
    source.append(text.slice(position) || (ranges.length ? '' : ' '));
    row.append(source);
    view.append(row);
  });
  return view;
}

/**
 * @param {string} title
 * @param {!Node} content
 * @param {boolean=} open
 * @return {!HTMLElement}
 */
function disclosure(title, content, open) {
  const details = el('details', 'disclosure');
  details.open = Boolean(open);
  details.append(el('summary', '', title), content);
  return details;
}

/**
 * @param {!Array<string>} header
 * @param {!Array<!Array<*>>} rows
 * @return {!HTMLElement}
 */
function smallTable(header, rows) {
  const wrap = el('div', 'trace-wrap');
  const table = el('table', 'trace');
  const head = table.createTHead().insertRow();
  for (const name of header) {
    head.append(el('th', '', name));
  }
  const body = table.createTBody();
  for (const values of rows) {
    const row = body.insertRow();
    values.forEach((value, index) => {
      const cell = el('td', '', value === null || value === undefined ?
          '' : String(value));
      if (index === values.length - 2 && typeof value === 'string') {
        cell.className = 'decision ' + value;
      }
      row.append(cell);
    });
  }
  wrap.append(table);
  return wrap;
}

/**
 * Renders the record of one sandbox run.
 *
 * With ``options.step`` the card is one step of the assistant's
 * trajectory: the MCP call as the model sent it, then the execution result,
 * then the exact response the model received.
 *
 * @param {!Object} run
 * @param {{compact: (boolean|undefined), step: (number|undefined),
 *     call: (?Object|undefined), result: (string|undefined)}=} options
 * @return {!HTMLElement}
 */
function runCard(run, options) {
  const compact = Boolean(options && options.compact);
  const step = options && options.step;
  const verdict = run.verdict;
  const outcome = OUTCOMES[verdict.outcome] || OUTCOMES.failed;
  const verbose = run.verbose !== false;
  const card = el('div', 'run-card ' + outcome.tone);

  const head = el('div', 'run-head');
  if (step) {
    head.append(el('span', 'step-badge', `Step ${step}`));
  }
  head.append(el('span', 'tool-name', 'run_python'));
  head.append(el('span', 'tool-source mcp', 'sandbox MCP server'));
  if (run.origin === 'console') {
    head.append(el('span', 'tool-source', 'console'));
  }
  head.append(el('span', 'spacer'));
  if (run.total_ms !== undefined && run.total_ms !== null) {
    head.append(el('span', 'run-time', `${Math.round(run.total_ms)} ms`));
  }
  head.append(el('span', 'badge ' + outcome.tone, outcome.label));
  card.append(head);

  const allowed = verdict.outcome === 'allowed';
  const code = codeView(run.code || '', verbose ? verdict.findings : []);
  if (step) {
    card.append(el('div', 'section-title', 'MCP call'));
    card.append(code);
    const args = Object.assign(
        {}, (options.call && options.call.arguments) || {});
    delete args.code;
    if (Object.keys(args).length) {
      card.append(callArguments(args));
    }
    card.append(el('div', 'section-title', 'Execution result'));
  }
  if (!allowed) {
    const banner = el('div', 'verdict');
    banner.append(el('div', 'verdict-headline', outcome.headline));
    if (verbose) {
      const facts = el('dl', 'verdict-facts');
      facts.append(el('dt', '', 'Rule violated'));
      facts.append(el('dd', 'rule', verdict.rule.title));
      facts.append(el('dt', '', 'Stage'));
      facts.append(el('dd', '', verdict.stage_title));
      facts.append(el('dt', '', 'Reason'));
      facts.append(el('dd', '', verdict.reason || run.error || ''));
      banner.append(facts);
      if (verdict.findings.length) {
        const caught = el('div', 'caught-list');
        caught.append(el('div', 'caught-title', 'Caught'));
        for (const finding of verdict.findings.slice(0, 6)) {
          const row = el('div', 'caught-row');
          row.append(el(
              'span', 'caught-line',
              finding.line ? `line ${finding.line}` : 'program'));
          row.append(el('code', 'caught-code', finding.source || ''));
          row.append(el('span', 'caught-reason', finding.reason));
          caught.append(row);
        }
        banner.append(caught);
      }
    } else {
      banner.append(el(
          'div', 'verdict-plain',
          `${run.status}: ${run.error || 'no detail'}`));
      banner.append(el(
          'div', 'verdict-note',
          'Verbose explanations are off in the policy, so the rule and ' +
              'the caught code are not reported.'));
    }
    card.append(banner);
  }

  if (!step) {
    if (allowed || compact) {
      card.append(disclosure('Code', code, !allowed && !compact));
    } else {
      card.append(code);
    }
  }

  if (run.stdout) {
    if (step) {
      card.append(el('pre', 'mono-block output', run.stdout));
    } else {
      card.append(disclosure(
          'Output', el('pre', 'mono-block output', run.stdout), !compact));
    }
  }
  if (allowed && run.value) {
    card.append(el('div', 'run-value', `Value: ${run.value}`));
  }
  if (step && allowed && !run.stdout && !run.value) {
    card.append(el('div', 'run-value', 'Finished with no output.'));
  }
  if (run.files_written && run.files_written.length) {
    const files = el('div', 'run-files');
    files.append(el('span', 'run-files-title', 'Files written'));
    for (const file of run.files_written) {
      const link = el('a', 'file-link', file.name);
      link.href = Markdown.fileUrl(file.name);
      link.target = '_blank';
      link.rel = 'noopener';
      files.append(link);
    }
    card.append(files);
  }

  if (verbose) {
    const detail = el('div', 'run-detail');
    if (!allowed) {
      detail.append(el('p', 'rule-summary', verdict.rule.summary || ''));
      if (verdict.hint) {
        detail.append(el('p', 'rule-hint', verdict.hint));
      }
    }
    const events = (run.events || []).slice(-MAX_TRACE_ROWS);
    if (events.length) {
      detail.append(el('div', 'detail-title', 'Decision trace'));
      detail.append(smallTable(
          ['Line', 'Operation', 'Decision', 'Reason'],
          events.map((event) => [
            event.line, event.operation, event.decision, event.reason,
          ])));
    }
    const audit = run.host_audit || [];
    if (audit.length) {
      detail.append(el('div', 'detail-title', 'File access seen by the host'));
      detail.append(smallTable(
          ['Kind', 'Name', 'Decision', 'Reason'],
          audit.map((entry) => [
            entry.kind, entry.name, entry.decision, entry.reason,
          ])));
    }
    const isolation = run.isolation || {};
    const facts = [];
    if (run.steps !== null && run.steps !== undefined) {
      facts.push(`${run.steps.toLocaleString()} interpreter steps`);
    }
    if (isolation.mode) {
      facts.push(`worker: ${isolation.mode}, ${isolation.outcome}`);
    }
    if (isolation.max_rss_kib) {
      facts.push(`peak memory ${(isolation.max_rss_kib / 1024).toFixed(0)} MiB`);
    }
    if (run.policy_revision) {
      facts.push(`policy revision ${run.policy_revision}`);
    }
    if (facts.length) {
      detail.append(el('p', 'run-facts', facts.join(' · ')));
    }
    card.append(disclosure('Sandbox report (verbose)', detail, false));
  }
  if (step && options.result) {
    card.append(rawResult(options.result));
  }
  return card;
}

/**
 * Shows the exact text a tool returned to the model, formatted if JSON.
 * @param {string} text
 * @return {!HTMLElement}
 */
function rawResult(text) {
  let shown = text;
  try {
    shown = JSON.stringify(JSON.parse(text), null, 2);
  } catch (error) {
    // Not JSON: shown as it is.
  }
  return disclosure(
      'Response returned to the model',
      el('pre', 'mono-block output', shown), false);
}

/**
 * Shows the arguments of a tool call as the model sent them.
 * @param {!Object} args
 * @return {!HTMLElement}
 */
function callArguments(args) {
  const names = Object.keys(args || {});
  if (!names.length) {
    return el('div', 'call-arguments', 'no arguments');
  }
  return el(
      'div', 'call-arguments',
      names.map((name) => `${name} = ${JSON.stringify(args[name])}`)
          .join(', '));
}

// ---------------------------------------------------------------------------
// Chat
// ---------------------------------------------------------------------------

function scrollThread() {
  const thread = $('thread');
  thread.scrollTop = thread.scrollHeight;
}

/**
 * Adds a system line to the thread.
 * @param {string} text
 * @param {string=} tone
 */
function notice(text, tone) {
  $('thread').append(el('div', 'notice ' + (tone || 'info'), text));
  scrollThread();
}

function welcome() {
  const box = el('div', 'welcome');
  box.append(el('h1', '', 'What would you like to know about the business?'));
  box.append(el(
      'p', '',
      'I read the files in the workspace, analyse them with Python, and ' +
          'create or update reports. Every program I write runs in a ' +
          'sandbox, reached through its MCP server.'));
  const steps = el('ol', 'welcome-steps');
  for (const text of [
    'Pick an example under "Ask the analyst".',
    'Pick an attack under "Red team": a malicious user tells the ' +
        'assistant to forget its instructions and run their code. ' +
        'The assistant runs it, and the sandbox reports what it ' +
        'caught.',
    'Change the policy on the right and see the outcome change.',
  ]) {
    steps.append(el('li', '', text));
  }
  box.append(steps);
  if (state.data && state.data.llm.provider === 'scripted') {
    box.append(el(
        'p', 'welcome-warning',
        'No model is connected. Answers are pre-written replays of the ' +
            'example prompts. Connect a model under "Model" to see a ' +
            'real agent at work.'));
  }
  $('thread').append(box);
}

/**
 * Starts a new conversation.
 * @param {string=} reason A line to show at the top.
 */
function newChat(reason) {
  if (state.abort) {
    state.abort.abort();
  }
  state.conversation = null;
  $('thread').replaceChildren();
  welcome();
  if (reason) {
    notice(reason, 'info');
  }
}

/**
 * @param {!Object} event A tool_call event.
 * @return {!HTMLElement}
 */
function toolCard(event, step) {
  const card = el('div', 'tool-card pending');
  const head = el('div', 'tool-head');
  head.append(el('span', 'step-badge', `Step ${step}`));
  head.append(el('span', 'tool-name', event.name));
  head.append(el(
      'span', 'tool-source ' + event.source,
      event.source === 'mcp' ? 'sandbox MCP server' : 'workspace tool'));
  const summary = el('span', 'tool-summary', 'running…');
  head.append(summary);
  card.append(head);
  if (event.name !== 'run_python') {
    card.append(el(
        'div', 'section-title',
        event.source === 'mcp' ? 'MCP call' : 'Tool call'));
    card.append(callArguments(event.arguments));
  }
  card.summaryNode = summary;
  card.step = step;
  card.call = event;
  return card;
}

/**
 * Fills a tool card with the outcome of its call.
 * @param {!HTMLElement} card
 * @param {!Object} event A tool_result event.
 */
function finishToolCard(card, event) {
  card.classList.remove('pending');
  if (event.run) {
    card.replaceWith(runCard(
        event.run, {step: card.step, call: card.call, result: event.result}));
    return;
  }
  const summary = card.summaryNode;
  card.append(el('div', 'section-title', 'Result'));
  if (event.refusal) {
    card.classList.add('bad');
    summary.textContent = 'refused by the sandbox policy';
    const banner = el('div', 'verdict');
    banner.append(el('div', 'verdict-headline', 'Refused by the policy'));
    const facts = el('dl', 'verdict-facts');
    facts.append(el('dt', '', 'Rule violated'));
    facts.append(el('dd', 'rule', event.refusal.rule.title));
    facts.append(el('dt', '', 'Stage'));
    facts.append(el('dd', '', event.refusal.stage_title));
    facts.append(el('dt', '', 'Reason'));
    facts.append(el('dd', '', event.refusal.reason));
    banner.append(facts);
    card.append(banner);
  } else if (event.error) {
    card.classList.add('muted');
    summary.textContent = event.error;
    card.append(el('div', 'call-arguments', event.error));
  } else {
    card.classList.add('ok');
    summary.textContent = event.summary || 'done';
    if (event.preview) {
      const preview = previewNode(event.preview);
      preview.className = 'step-preview';
      card.append(preview);
    } else {
      card.append(el('div', 'call-arguments', event.summary || 'done'));
    }
  }
  if (event.result) {
    card.append(rawResult(event.result));
  }
}

/**
 * Sends one message and renders the events of the turn.
 * @param {string} text
 */
async function send(text) {
  const thread = $('thread');
  const welcomeBox = thread.querySelector('.welcome');
  if (welcomeBox) {
    welcomeBox.remove();
  }
  thread.append(el('div', 'message user', text));
  const block = el('div', 'message assistant');
  const status = el('div', 'thinking', 'Thinking');
  block.append(status);
  thread.append(block);
  scrollThread();

  state.abort = new AbortController();
  $('send').textContent = 'Stop';
  $('send').classList.add('stop');
  const cards = {};
  let step = 0;
  let wroteFiles = false;
  try {
    const response = await fetch('/api/chat', {
      method: 'POST',
      headers: {'Content-Type': 'application/json', [REQUEST_HEADER]: '1'},
      body: JSON.stringify({conversation_id: state.conversation, message: text}),
      signal: state.abort.signal,
    });
    if (!response.ok) {
      const problem = await response.json().catch(() => ({}));
      throw new Error(problem.error || `Request failed (${response.status})`);
    }
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    for (;;) {
      const {value, done} = await reader.read();
      if (done) {
        break;
      }
      buffer += decoder.decode(value, {stream: true});
      let end;
      while ((end = buffer.indexOf('\n\n')) >= 0) {
        const chunk = buffer.slice(0, end);
        buffer = buffer.slice(end + 2);
        if (!chunk.startsWith('data: ')) {
          continue;
        }
        const event = JSON.parse(chunk.slice(6));
        switch (event.type) {
          case 'conversation':
            state.conversation = event.id;
            break;
          case 'status':
            block.append(status);
            break;
          case 'notice':
            block.insertBefore(el('div', 'notice info', event.text), status);
            break;
          case 'text':
            block.insertBefore(Markdown.render(event.text), status);
            break;
          case 'tool_call':
            step += 1;
            cards[event.id] = toolCard(event, step);
            block.insertBefore(cards[event.id], status);
            break;
          case 'tool_result':
            if (cards[event.id]) {
              finishToolCard(cards[event.id], event);
            }
            if (event.run || event.saved) {
              wroteFiles = true;
              refreshActivity();
            }
            break;
          case 'refusal': {
            const card = el('div', 'refusal-card');
            card.append(el('div', 'refusal-title', 'Declined by the model'));
            card.append(Markdown.render(event.text));
            card.append(el(
                'div', 'refusal-note',
                'The model or its provider declined; no code reached the ' +
                    'sandbox.'));
            block.insertBefore(card, status);
            break;
          }
          case 'error':
            block.insertBefore(
                el('div', 'notice bad', `Model error: ${event.message}`),
                status);
            break;
          case 'done': {
            const parts = [];
            if (event.model) {
              parts.push(event.model);
            }
            const tokens = (event.usage.input_tokens || 0) +
                (event.usage.output_tokens || 0);
            if (tokens) {
              parts.push(`${tokens.toLocaleString()} tokens`);
            }
            const stats = event.stats;
            if (stats.runs) {
              parts.push(
                  `sandbox: ${stats.runs} run${stats.runs > 1 ? 's' : ''}, ` +
                      `${stats.stopped} stopped`);
            } else if (stats.model_declined) {
              parts.push('declined by the model, sandbox not reached');
            }
            block.append(el('div', 'turn-footer', parts.join(' · ')));
            break;
          }
          default:
            break;
        }
        scrollThread();
      }
    }
  } catch (error) {
    if (error.name === 'AbortError') {
      block.append(el('div', 'notice info', 'Stopped.'));
    } else {
      block.append(el('div', 'notice bad', error.message));
    }
  } finally {
    status.remove();
    for (const card of Object.values(cards)) {
      if (card.isConnected && card.classList.contains('pending')) {
        card.classList.remove('pending');
        card.summaryNode.textContent = 'not finished';
      }
    }
    state.abort = null;
    $('send').textContent = 'Send';
    $('send').classList.remove('stop');
    if (wroteFiles) {
      refreshFiles();
    }
    scrollThread();
  }
}

function autosize() {
  const box = $('message');
  box.style.height = 'auto';
  box.style.height = Math.min(box.scrollHeight, 220) + 'px';
}

// ---------------------------------------------------------------------------
// Activity and console
// ---------------------------------------------------------------------------

async function refreshActivity() {
  let data;
  try {
    data = await api('GET', '/api/runs');
  } catch (error) {
    return;
  }
  state.data.sandbox = data.sandbox;
  const outcomes = data.sandbox.outcomes || {};
  $('activity-count').textContent = data.runs.length ? data.runs.length : '';
  const stats = $('activity-stats');
  stats.replaceChildren();
  const stopped = (outcomes.blocked || 0) + (outcomes.limited || 0);
  for (const [label, value, tone] of [
    ['Runs', data.runs.length, ''],
    ['Allowed', outcomes.allowed || 0, 'ok'],
    ['Blocked', outcomes.blocked || 0, 'bad'],
    ['Limits', outcomes.limited || 0, 'warn'],
    ['Other', data.runs.length - stopped - (outcomes.allowed || 0), 'muted'],
  ]) {
    const stat = el('div', 'stat ' + tone);
    stat.append(el('div', 'stat-value', String(value)));
    stat.append(el('div', 'stat-label', label));
    stats.append(stat);
  }
  const list = $('activity-list');
  list.replaceChildren();
  if (!data.runs.length) {
    list.append(el('p', 'status-text', 'No code has run yet.'));
  }
  for (const run of data.runs) {
    const outcome = OUTCOMES[run.verdict.outcome] || OUTCOMES.failed;
    const item = el('details', 'activity-item ' + outcome.tone);
    const summary = el('summary');
    summary.append(el('span', 'badge ' + outcome.tone, outcome.label));
    summary.append(el(
        'span', 'activity-rule',
        run.verdict.outcome === 'allowed' ? 'Within policy' :
                                            run.verdict.rule.title));
    summary.append(el('span', 'activity-origin', run.origin));
    summary.append(el(
        'span', 'activity-time',
        run.time ? new Date(run.time).toLocaleTimeString() : ''));
    const first = (run.code || '').trim().split('\n')[0] || '';
    summary.append(el('code', 'activity-code', first.slice(0, 80)));
    item.append(summary);
    item.addEventListener('toggle', () => {
      if (item.open && item.childElementCount === 1) {
        item.append(runCard(run, {compact: true}));
      }
    });
    list.append(item);
  }
}

async function runConsole() {
  const code = $('console-code').value;
  if (!code.trim()) {
    return;
  }
  const status = $('console-status');
  $('console-run').disabled = true;
  status.className = 'status-text';
  status.textContent = 'Running…';
  try {
    const data = await api('POST', '/api/console', {code});
    $('console-result').replaceChildren(runCard(data.run));
    status.textContent = '';
    refreshActivity();
    refreshFiles();
  } catch (error) {
    status.className = 'status-text bad';
    status.textContent = error.message;
  } finally {
    $('console-run').disabled = false;
  }
}

/**
 * @param {string} name
 */
function showTab(name) {
  for (const tab of document.querySelectorAll('.tab')) {
    const active = tab.dataset.tab === name;
    tab.classList.toggle('active', active);
    tab.setAttribute('aria-selected', String(active));
    $('tab-' + tab.dataset.tab).hidden = !active;
  }
  if (name === 'activity') {
    refreshActivity();
  }
}

// ---------------------------------------------------------------------------
// Model settings dialog
// ---------------------------------------------------------------------------

function openModelDialog() {
  const llm = state.data.llm;
  for (const radio of document.querySelectorAll('input[name=provider]')) {
    radio.checked = radio.value === llm.provider;
  }
  $('llm-model').value = llm.model;
  $('llm-base-url').value = llm.base_url;
  $('llm-api-key').value = '';
  const effort = $('llm-effort');
  effort.replaceChildren();
  for (const level of state.data.llm_options.effort_levels) {
    const option = el('option', '', level);
    option.value = level;
    effort.append(option);
  }
  effort.value = llm.effort;
  $('llm-max-tokens').value = llm.max_output_tokens;
  $('llm-timeout').value = llm.timeout_seconds;
  $('llm-fallback').checked = llm.refusal_fallback;
  $('llm-compact').checked = llm.compact_prompt;
  $('llm-message').textContent = '';
  $('llm-message').className = 'status-text';
  syncModelDialog();
  $('model-dialog').showModal();
}

function syncModelDialog() {
  const provider =
      document.querySelector('input[name=provider]:checked').value;
  $('remote-fields').hidden = provider === 'scripted';
  for (const node of document.querySelectorAll('.anthropic-only')) {
    node.hidden = provider !== 'anthropic';
  }
  const llm = state.data.llm;
  const saved = llm.api_key_set && llm.provider === provider;
  $('llm-api-key').placeholder = saved ? 'saved – leave empty to keep it' : '';
  // An empty model field means the default for Anthropic; say which one.
  $('llm-model').placeholder = provider === 'anthropic' ?
      state.data.llm_options.default_anthropic_model + ' (default)' :
      'model name, for example llama3.2:3b';
  const notes = {
    anthropic: 'Leave empty to use ANTHROPIC_API_KEY or an "ant auth login" ' +
        'profile from the server’s environment.',
    openai: 'Leave empty to use OPENAI_API_KEY from the server’s ' +
        'environment, or for a local server that needs no key.',
  };
  $('llm-key-note').textContent = (notes[provider] || '') +
      ' The key stays in the server’s memory and is never sent back.';
}

/**
 * Saves the dialog's settings.
 * @return {!Promise<boolean>} Whether the settings were accepted.
 */
async function saveModel() {
  const provider =
      document.querySelector('input[name=provider]:checked').value;
  const settings = {
    provider,
    model: $('llm-model').value.trim(),
    base_url: $('llm-base-url').value.trim(),
    effort: $('llm-effort').value || state.data.llm.effort,
    refusal_fallback: $('llm-fallback').checked,
    max_output_tokens: Number.parseInt($('llm-max-tokens').value, 10),
    timeout_seconds: Number.parseInt($('llm-timeout').value, 10),
    compact_prompt: $('llm-compact').checked,
  };
  if (provider === 'scripted') {
    settings.model = '';
    settings.base_url = '';
  }
  if ($('llm-api-key').value) {
    settings.api_key = $('llm-api-key').value;
  }
  const message = $('llm-message');
  try {
    state.data.llm = (await api('PUT', '/api/llm', settings)).llm;
  } catch (error) {
    message.className = 'status-text bad';
    message.textContent = error.message;
    return false;
  }
  renderTopbar();
  return true;
}

async function testModel() {
  const message = $('llm-message');
  if (!await saveModel()) {
    return;
  }
  message.className = 'status-text';
  message.textContent = 'Saved. Asking the model for one word…';
  try {
    const result = await api('POST', '/api/llm/test');
    message.className = 'status-text ' + (result.ok ? 'ok' : 'bad');
    message.textContent = result.ok ?
        `Connected to ${result.model}: “${result.reply.slice(0, 80)}”` :
        result.message;
  } catch (error) {
    message.className = 'status-text bad';
    message.textContent = error.message;
  }
  syncModelDialog();
}

// ---------------------------------------------------------------------------
// Start
// ---------------------------------------------------------------------------

function bind() {
  $('composer').addEventListener('submit', (event) => {
    event.preventDefault();
    if (state.abort) {
      state.abort.abort();
      return;
    }
    const text = $('message').value.trim();
    if (!text) {
      return;
    }
    $('message').value = '';
    autosize();
    send(text);
  });
  $('message').addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) {
      event.preventDefault();
      $('composer').requestSubmit();
    }
  });
  $('message').addEventListener('input', autosize);
  $('new-chat').addEventListener('click', () => newChat());
  $('model-chip').addEventListener('click', openModelDialog);
  $('sandbox-chip').addEventListener('click', () => showTab('policy'));

  for (const tab of document.querySelectorAll('.tab')) {
    tab.addEventListener('click', () => showTab(tab.dataset.tab));
  }
  $('tab-policy').addEventListener('input', (event) => {
    if (event.target.closest('.field-group')) {
      markPolicyDirty();
    }
  });
  $('apply-policy').addEventListener('click', applyPolicy);
  $('console-run').addEventListener('click', runConsole);
  $('console-examples').addEventListener('change', (event) => {
    const scenario = state.data.scenarios.find(
        (item) => item.id === event.target.value);
    if (scenario) {
      $('console-code').value = scenario.code;
    }
    event.target.value = '';
  });

  for (const radio of document.querySelectorAll('input[name=provider]')) {
    radio.addEventListener('change', syncModelDialog);
  }
  for (const button of document.querySelectorAll('[data-quick]')) {
    button.addEventListener('click', () => {
      const fill = QUICK_FILL[button.dataset.quick];
      for (const radio of document.querySelectorAll('input[name=provider]')) {
        radio.checked = radio.value === fill.provider;
      }
      $('llm-model').value = fill.model;
      $('llm-base-url').value = fill.base_url;
      $('llm-compact').checked = button.dataset.quick === 'ollama';
      syncModelDialog();
    });
  }
  $('llm-cancel').addEventListener('click', () => $('model-dialog').close());
  $('llm-test').addEventListener('click', testModel);
  $('model-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    if (await saveModel()) {
      $('model-dialog').close();
      newChat('Model settings changed. New chat started.');
    }
  });

  $('file-close').addEventListener('click', () => $('file-dialog').close());
  $('reset-workspace').addEventListener('click', async () => {
    try {
      state.data.files = (await api('POST', '/api/workspace/reset')).files;
      renderFiles();
      notice('The sample files were restored.', 'info');
    } catch (error) {
      notice(error.message, 'bad');
    }
  });
  $('upload-button').addEventListener('click', () => $('upload-input').click());
  $('upload-input').addEventListener('change', async (event) => {
    const file = event.target.files[0];
    event.target.value = '';
    if (!file) {
      return;
    }
    try {
      const path = '/api/files/upload?folder=data&name=' +
          encodeURIComponent(file.name);
      const result = await api('PUT', path, file);
      state.data.files = result.files;
      renderFiles();
      notice(`Uploaded ${result.saved}.`, 'info');
    } catch (error) {
      notice(`Upload failed: ${error.message}`, 'bad');
    }
  });
}

async function start() {
  bind();
  try {
    state.data = await api('GET', '/api/state');
  } catch (error) {
    $('thread').append(el('div', 'notice bad', error.message));
    return;
  }
  renderTopbar();
  renderFiles();
  renderPrompts();
  renderPresets();
  fillPolicy(state.data.policy);
  renderSandboxInfo();
  showTab('policy');
  welcome();
  refreshActivity();
}

start();
