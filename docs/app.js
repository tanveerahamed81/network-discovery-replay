(function () {
  'use strict';
  const engine = window.ReplayEngine;
  const data = window.ReplayData;
  const byId = id => document.getElementById(id);
  const state = {dataset: null, trace: null, cursor: -1, selected: null, stage: 'queue', field: 'release', timer: null, labOriginal: '', labResult: null, labSource: null};
  const labels = {vendor:'Vendor', os:'Operating system', platform:'Platform', release:'Software release', model:'Model'};
  const statusNames = {identified:'Identified', not_logged_in:'No successful login', unobserved:'No saved job', missing_reply:'No reply', conflicting_evidence:'Conflicting evidence', unsupported_family:'Unsupported OS or hardware', unrecognized:'Unrecognized reply', job_not_ok:'Discovery incomplete', missing_command:'Command missing', unsupported_command:'Unsupported command', invalid_input:'Input needs attention', unsupported_format:'Unsupported recording format'};
  const sourceNames = {seed:'Configured seed', previous_inventory:'Previous inventory', previouslyDiscovered:'Previously discovered', neighbor:'Neighbor advertisement', xdp:'Neighbor discovery'};

  function el(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = text;
    if (className) node.className = className;
    return node;
  }
  function add(parent, tag, text, className) {const node = el(tag, text, className); parent.append(node); return node;}
  function empty(parent, message) {add(parent, 'p', message, 'empty');}
  function friendly(value) {return statusNames[value] || value || 'Ready';}
  function currentJob() {return state.dataset.jobs[state.selected];}
  function currentCandidate() {return state.trace.report.candidates.find(item => item.address === state.selected);}
  function jobTitle(address) {return state.dataset.jobs[address]?.id || address;}
  function recordedResult(job) {return job ? engine.replayJob(job) : {status:'unobserved', identity:null, fields:{}, reason:'This candidate has no saved job in the selected input.'};}
  function badge(parent, status) {add(parent, 'span', friendly(status), 'status-label' + (status === 'identified' ? '' : ' warning'));}

  function showView(view) {
    if (view === 'lab' && state.selected && state.labSource !== state.selected && byId('reply-text').value === state.labOriginal) loadLab(state.selected);
    for (const tab of document.querySelectorAll('[data-view]')) {
      const active = tab.dataset.view === view;
      tab.setAttribute('aria-selected', String(active));
      tab.tabIndex = active ? 0 : -1;
      byId('view-' + tab.dataset.view).hidden = !active;
    }
    if (view !== 'explore') pause();
  }
  for (const tab of document.querySelectorAll('[data-view]')) {
    tab.addEventListener('click', () => showView(tab.dataset.view));
    tab.addEventListener('keydown', event => {
      const tabs = [...document.querySelectorAll('[data-view]')];
      if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
      event.preventDefault();
      const direction = event.key === 'ArrowRight' ? 1 : -1;
      let index = (tabs.indexOf(tab) + direction + tabs.length) % tabs.length;
      if (event.key === 'Home') index = 0;
      if (event.key === 'End') index = tabs.length - 1;
      showView(tabs[index].dataset.view); tabs[index].focus();
    });
  }
  function fillSelect(select, candidates, selected) {
    select.replaceChildren();
    for (const item of candidates) {
      const option = el('option', jobTitle(item.address) + ' · ' + item.address);
      option.value = item.address; select.append(option);
    }
    select.value = selected;
  }
  function loadDataset(id) {
    pause();
    state.dataset = data.datasets.find(item => item.id === id) || data.datasets[0];
    state.trace = engine.traceSnapshot(state.dataset.scenario, state.dataset.jobs);
    state.cursor = -1; state.stage = 'queue'; state.selected = state.trace.report.candidates[0]?.address;
    byId('dataset-description').textContent = state.dataset.description || '';
    byId('dataset-kind').textContent = state.dataset.kind === 'recorded' ? 'Recorded snapshot · 27 January 2022' : 'Synthetic examples';
    byId('policy').textContent = state.trace.report.policy || '';
    fillSelect(byId('device'), state.trace.report.candidates, state.selected);
    fillSelect(byId('lab-device'), state.trace.report.candidates, state.selected);
    renderPlayback(); renderInspector(); loadLab(state.selected);
  }
  function selectDevice(address) {
    if (!state.trace.report.candidates.some(item => item.address === address)) return;
    state.selected = address;
    byId('device').value = address;
    renderInspector(); renderQueues();
  }
  function setStage(stage) {state.stage = stage; renderInspector();}
  for (const button of document.querySelectorAll('[data-stage]')) button.addEventListener('click', () => setStage(button.dataset.stage));
  byId('device').addEventListener('change', event => selectDevice(event.target.value));
  byId('dataset').addEventListener('change', event => loadDataset(event.target.value));

  function deviceButton(address, outcome) {
    const button = el('button', null, 'device-button');
    button.setAttribute('aria-pressed', String(address === state.selected));
    add(button, 'strong', jobTitle(address)); add(button, 'span', address, 'address');
    if (outcome) add(button, 'small', friendly(outcome));
    button.addEventListener('click', () => selectDevice(address));
    return button;
  }
  function renderQueues() {
    const shown = state.trace.events.slice(0, state.cursor + 1);
    const pending = state.cursor < 0 ? [] : state.trace.events[state.cursor].pending || [];
    const done = shown.filter(event => event.type === 'result');
    const p = byId('pending-list'), d = byId('processed-list'); p.replaceChildren(); d.replaceChildren();
    byId('pending-count').textContent = pending.length; byId('processed-count').textContent = done.length;
    for (const address of pending) p.append(deviceButton(address));
    for (const event of done) d.append(deviceButton(event.address, event.candidate?.status));
    if (!pending.length) empty(p, state.cursor < 0 ? 'Next step admits the first target.' : 'The queue is empty.');
    if (!done.length) empty(d, 'Completed jobs will appear here.');
  }
  function eventMessage(event) {
    const who = jobTitle(event.address);
    if (event.type === 'admit') return [event.detail.startsWith('Already') ? 'Admission evidence retained for ' + who : who + ' enters the queue', (sourceNames[event.source] || event.source) + '. ' + event.detail];
    if (event.type === 'start') return ['Open ' + who + '’s saved session', 'The replay reads the job status before looking for device identity.'];
    if (event.type === 'command') return ['Read the saved command and reply', event.detail];
    if (event.type === 'parse') return ['Interpret ' + who + '’s reply', event.detail];
    if (event.type === 'result') return [who + ' · ' + friendly(event.candidate?.status), event.detail || 'The saved session supplied this result.'];
    if (event.type === 'neighbor') return ['A neighbor address was observed', jobTitle(event.observer) + ' reported ' + event.address + '. The candidate will need its own saved job.'];
    return ['Skipped an invalid address', event.detail || 'The candidate needs a valid IP address.'];
  }
  function renderPlayback() {
    const event = state.trace.events[state.cursor];
    const complete = state.cursor >= state.trace.events.length - 1;
    byId('progress').textContent = state.cursor < 0 ? 'Ready to replay' : complete ? 'Replay complete' : 'Step ' + (state.cursor + 1) + ' of ' + state.trace.events.length;
    byId('next').disabled = complete; byId('play').disabled = complete;
    const message = event ? eventMessage(event) : ['Start with an address', 'Use Next step to see why a target enters the queue. Inspect any saved device below.'];
    byId('event-title').textContent = message[0]; byId('event-detail').textContent = message[1];
    renderQueues();
    const history = byId('event-list'); history.replaceChildren();
    for (const item of state.trace.events.slice(0, state.cursor + 1)) {
      const li = add(history, 'li'); const m = eventMessage(item); add(li, 'strong', m[0]); add(li, 'div', m[1]);
    }
    byId('event-count').textContent = state.cursor < 0 ? '' : '· ' + (state.cursor + 1);
  }
  function step() {
    if (state.cursor + 1 >= state.trace.events.length) {pause(); return;}
    state.cursor += 1;
    const event = state.trace.events[state.cursor];
    if (event.address && state.trace.report.candidates.some(item => item.address === event.address)) state.selected = event.address;
    state.stage = {admit:'queue', start:'login', command:'command', parse:'parse', result:'inventory', neighbor:'neighbor', skip:'queue'}[event.type] || 'queue';
    if (event.type === 'neighbor' && event.observer) state.selected = event.observer;
    byId('device').value = state.selected;
    renderPlayback(); renderInspector();
    if (state.cursor === state.trace.events.length - 1) pause();
  }
  function pause() {if (state.timer) clearInterval(state.timer); state.timer = null; byId('play').textContent = 'Play';}
  byId('next').addEventListener('click', () => {pause(); step();});
  byId('play').addEventListener('click', () => {if (state.timer) {pause(); return;} step(); if (state.cursor < state.trace.events.length - 1) {state.timer = setInterval(step, 2400); byId('play').textContent = 'Pause';}});
  byId('restart').addEventListener('click', () => {pause(); state.cursor = -1; state.selected = state.trace.report.candidates[0]?.address; state.stage = 'queue'; byId('device').value = state.selected; renderPlayback(); renderInspector();});

  function transcript(parent, rows, highlightedLine) {
    const box = add(parent, 'div', null, 'transcript');
    if (!rows?.length) {empty(box, 'This input contains no device reply.'); return;}
    for (const row of rows) {
      const line = add(box, 'div', null, 'line' + (row.line === highlightedLine ? ' highlight' : ''));
      add(line, 'span', row.line ?? '—', 'line-number'); add(line, 'code', String(row.text).replace(/\u0007/g, ' '));
    }
  }
  function fieldExplanation(name, field, result) {
    if (field?.origin === 'unobserved' || !field?.value) return 'The supplied reply leaves this field unobserved. The result keeps an empty value.';
    const descriptions = {
      vendor:'The software banner names the vendor. The stored name uses lower case.',
      os:'The software banner selects the operating system family used to interpret this reply.',
      platform:result.identity?.os === 'asa' ? 'The Hardware line identifies the ASAv platform. Its stored value uses lower case.' : 'The image name identifies the software platform. The parser keeps the part before the first hyphen and uses lower case.',
      release:result.identity?.os === 'asa' ? 'The Adaptive Security Appliance software banner supplies the appliance release. Other product version lines have their own labels.' : 'The Version value in the recognized IOS software banner supplies this release.',
      model:'The Model Id line names the model, supported by the ASAv Hardware line.'
    };
    return descriptions[name];
  }
  function renderFields(parent, result, rows) {
    badge(parent, result.status);
    if (!result.identity) {add(parent, 'p', result.reason || 'The input does not establish an identity.', 'explanation'); return;}
    const grid = add(parent, 'div', null, 'identity');
    const detail = el('div', null, 'field-detail');
    function inspect(name) {
      const field = result.fields[name];
      detail.replaceChildren();
      add(detail, 'h4', labels[name]);
      add(detail, 'p', fieldExplanation(name, field, result));
      if (field?.input !== null && field?.input !== undefined) {
        const p = add(detail, 'p'); add(p, 'span', 'Observed token '); add(p, 'code', field.input);
        add(detail, 'p', 'Line ' + field.line + ' · ' + field.origin);
        const source = rows?.find(row => row.line === field.line);
        if (source) transcript(detail, [source], field.line);
      }
      for (const button of grid.children) button.setAttribute('aria-pressed', String(button.dataset.field === name));
    }
    for (const name of Object.keys(labels)) {
      const button = add(grid, 'button', null, 'field'); button.dataset.field = name;
      add(button, 'span', labels[name], 'field-label'); add(button, 'strong', result.identity[name] || 'Unobserved');
      button.addEventListener('click', () => {state.field = name; inspect(name);});
    }
    parent.append(detail); inspect(state.field);
  }
  function evidenceDetails(parent, record, title) {
    if (!record) return;
    const details = add(parent, 'details', null, 'evidence-details'); add(details, 'summary', title || 'Inspect saved evidence references'); add(details, 'pre', JSON.stringify(record, null, 2));
  }
  function facts(parent, entries) {
    const dl = add(parent, 'dl', null, 'facts');
    for (const [key, value] of entries) {const div = add(dl, 'div', null, 'fact'); add(div, 'dt', key); add(div, 'dd', String(value ?? 'Unobserved'));}
  }
  function renderInspector() {
    const job = currentJob(); const candidate = currentCandidate(); const result = recordedResult(job);
    byId('device-title').textContent = job?.id || state.selected || 'Select a recording';
    byId('device-meta').textContent = state.selected ? state.selected + ' · ' + (sourceNames[job?.origin] || job?.origin || 'Advertised address') : '';
    for (const button of document.querySelectorAll('[data-stage]')) {button.classList.toggle('active', button.dataset.stage === state.stage); button.setAttribute('aria-pressed', String(button.dataset.stage === state.stage));}
    const pane = byId('stage-content'); pane.replaceChildren();
    if (!candidate) {empty(pane, 'No candidates are present in this example.'); return;}
    if (state.stage === 'queue') {
      add(pane, 'h3', 'Why this address is a candidate');
      add(pane, 'p', 'A seed, an earlier inventory record, or an observed neighbor can supply an address. Each address is processed once and keeps the reasons it was admitted.');
      for (const admission of candidate.admissions || []) {
        const item = add(pane, 'div', null, 'admission'); add(item, 'strong', sourceNames[admission.source] || admission.source);
        if (admission.observer) add(item, 'p', jobTitle(admission.observer) + ' reported ' + admission.address + ' using ' + (admission.protocol || 'a neighbor protocol').toUpperCase() + '.');
        else add(item, 'p', admission.source === 'seed' ? 'This address was supplied as a discovery starting point.' : 'An earlier discovery record supplies this address again.');
        if (admission.reference) add(item, 'code', admission.reference);
      }
      evidenceDetails(pane, job?.provenance?.seed_configuration || job?.provenance?.job);
    } else if (state.stage === 'login') {
      add(pane, 'h3', 'Read the connection outcome');
      const transport = job?.provenance?.session?.transport_lines || [];
      const timedOut = transport.some(row => /ETIMEDOUT|timed? ?out/i.test(row.text));
      add(pane, 'p', !job ? 'The address was admitted, and this input has no saved session for it.' : job.logged_in === true ? 'The saved job records a successful login. Its status determines whether the replay may use the returned text as a completed discovery.' : timedOut ? 'The connection timed out before login. The device supplied no version reply in this session.' : 'The saved job records no successful login. Its reply cannot establish a device identity.');
      facts(pane, [['Recorded job status', job?.job_status], ['Successful login', job ? String(job.logged_in) : 'Unobserved'], ['Replay outcome', friendly(result.status)], ['Recorded origin', job?.origin]]);
      if (transport.length) transcript(pane, transport);
      evidenceDetails(pane, job?.provenance?.job, 'Inspect the saved job reference');
    } else if (state.stage === 'command') {
      add(pane, 'h3', 'The command and the device’s reply');
      add(pane, 'p', job?.command ? 'The version command asks the device to describe its software. The selected lines below keep their original transcript positions.' : 'This recording does not contain a completed version exchange.');
      const session = job?.provenance?.session || {};
      if (session.command_line_text || job?.command) transcript(pane, [{line:session.command_line, text:session.command_line_text || ((job.prompt || '') + ' ' + job.command)}]);
      transcript(pane, job?.reply_lines || []);
      const button = add(pane, 'button', 'Experiment with this reply', 'quiet'); button.style.marginTop = '17px'; button.addEventListener('click', () => {loadLab(state.selected); showView('lab');});
    } else if (state.stage === 'parse') {
      add(pane, 'h3', 'Interpret the returned text');
      add(pane, 'p', 'The parser reads the reply locally. It matches a software banner, captures the labeled values, and checks for incompatible evidence. Click a field to follow the decisive text.');
      renderFields(pane, result, job?.reply_lines);
    } else if (state.stage === 'inventory') {
      add(pane, 'h3', 'The reconstructed inventory identity');
      add(pane, 'p', 'Select a field to see its source line and the rule that produced it. Empty values remain visible so you can see what the reply established.');
      renderFields(pane, result, job?.reply_lines);
      evidenceDetails(pane, job?.provenance?.inventory, 'Compare with the saved inventory reference');
    } else if (state.stage === 'neighbor') {
      add(pane, 'h3', 'Continue to an observed neighbor');
      const neighbors = (state.dataset.scenario.neighbor_advertisements || []).filter(row => row.observer === state.selected);
      add(pane, 'p', neighbors.length ? 'A completed observer job can supply new candidates through its saved advertisements. The target’s own session supplies its identity.' : 'This selected example supplies no neighbor advertisements for this device. Other devices can still enter through seeds or previous inventory.');
      for (const neighbor of neighbors) {
        const item = add(pane, 'div', null, 'admission'); add(item, 'strong', (neighbor.protocol || 'Neighbor').toUpperCase() + ' · ' + neighbor.address);
        if (neighbor.text) transcript(item, [{line:neighbor.line, text:neighbor.text}]);
        if (neighbor.reference) add(item, 'p', neighbor.reference, 'small');
        const button = add(item, 'button', 'Inspect ' + jobTitle(neighbor.address), 'neighbor-button');
        button.addEventListener('click', () => {selectDevice(neighbor.address); setStage('command');});
      }
      if (state.dataset.kind === 'recorded' && neighbors.length) add(pane, 'p', 'The archive records this advertisement and the target’s separate xdp job. The saved target job leaves the enqueueing observer unspecified.', 'small');
    }
  }

  function loadLab(address) {
    state.labSource = address;
    byId('lab-device').value = address;
    const job = state.dataset.jobs[address];
    state.labOriginal = (job?.reply_lines || []).map(row => row.text).join('\n');
    byId('reply-text').value = state.labOriginal; byId('variation').value = 'original';
    runLab();
  }
  function runLab() {
    const text = byId('reply-text').value; const edited = text !== state.labOriginal;
    state.labResult = engine.explainVersion(text);
    byId('edit-state').textContent = edited ? 'Edited reply' : 'Original reply';
    const parent = byId('lab-result'); parent.replaceChildren();
    renderFields(parent, state.labResult, text.split(/\r?\n/).map((value, i) => ({line:i + 1, text:value})));
    if (edited) {
      const base = engine.explainVersion(state.labOriginal);
      const changes = Object.keys(labels).filter(key => base.identity?.[key] !== state.labResult.identity?.[key]);
      add(parent, 'p', changes.length ? 'Changed fields · ' + changes.map(key => labels[key]).join(', ') : 'The identity fields are the same for this edit.', 'muted small');
    }
  }
  byId('lab-device').addEventListener('change', event => loadLab(event.target.value));
  byId('restore').addEventListener('click', () => loadLab(byId('lab-device').value));
  byId('run-reply').addEventListener('click', runLab);
  byId('reply-text').addEventListener('input', () => {byId('edit-state').textContent = byId('reply-text').value === state.labOriginal ? 'Original reply' : 'Edited · run to evaluate';});
  byId('variation').addEventListener('change', event => {
    let text = state.labOriginal;
    if (event.target.value === 'model') text = text.split('\n').filter(line => !/^\s*Model\s+Id\s*:/i.test(line)).join('\n');
    if (event.target.value === 'release') text = text.split('\n').map(line => /^\s*Cisco (?:IOS Software|Adaptive Security Appliance Software)/i.test(line) ? line.replace(/(\bVersion\s+)\d+\.\d+\([^\s,]+/i, (_, prefix) => prefix + '9.18(4)12') : line).join('\n');
    if (event.target.value === 'conflict') text += '\nCisco Adaptive Security Appliance Software Version 9.1(1)2';
    if (event.target.value === 'empty') text = '';
    byId('reply-text').value = text; runLab();
  });
  byId('run-tests').addEventListener('click', () => {
    const rows = engine.runSelfTests(); const passed = rows.filter(row => row.passed).length;
    const summary = byId('test-summary'); summary.replaceChildren(); add(summary, 'strong', passed + ' of ' + rows.length + ' checks passed'); add(summary, 'p', 'Executed in this browser using the current application engine.', 'muted small');
    const results = byId('test-results'); results.replaceChildren();
    for (const row of rows) {
      const details = add(results, 'details', null, 'test-row panel');
      const head = add(details, 'summary'); add(head, 'span', row.name); add(head, 'span', row.passed ? 'Passed' : 'Failed', 'test-status' + (row.passed ? '' : ' fail'));
      add(details, 'p', row.detail); const comparison = add(details, 'div', null, 'test-compare');
      for (const [title, value] of [['Expected',row.expected], ['Actual',row.actual]]) {const section = add(comparison, 'div'); add(section, 'h3', title); add(section, 'pre', JSON.stringify(value, null, 2) ?? 'undefined');}
    }
  });
  byId('download').addEventListener('click', () => {
    const blob = new Blob([JSON.stringify(state.trace.report, null, 2)], {type:'application/json'});
    const url = URL.createObjectURL(blob); const link = el('a'); link.href = url; link.download = 'discovery-replay-result.json'; link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  function setTheme(theme) {document.documentElement.dataset.theme = theme; byId('theme').textContent = theme === 'dark' ? 'Light theme' : 'Dark theme'; byId('theme').setAttribute('aria-label', 'Switch to ' + (theme === 'dark' ? 'light' : 'dark') + ' theme');}
  let savedTheme; try {savedTheme = localStorage.getItem('replay-theme');} catch (_) {}
  setTheme(savedTheme || (matchMedia('(prefers-color-scheme:light)').matches ? 'light' : 'dark'));
  byId('theme').addEventListener('click', () => {const theme = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'; setTheme(theme); try {localStorage.setItem('replay-theme', theme);} catch (_) {}});
  if (!engine || !data?.datasets?.length) {byId('dataset-description').textContent = 'The application data could not be loaded. Refresh this page to retry.'; return;}
  for (const dataset of data.datasets) {const option = el('option', dataset.title); option.value = dataset.id; byId('dataset').append(option);}
  const guide = byId('guide-link'); if (data.guideURL) guide.href = data.guideURL; else guide.hidden = true;
  const source = byId('source-link'); if (data.sourceURL) source.href = data.sourceURL; else source.hidden = true;
  const receipt = data.testReceipt || {};
  byId('test-receipt').textContent = receipt.description || ('The Python application has ' + (receipt.pythonTests || 21) + ' tests. Its saved GitHub Actions run covers Python ' + (receipt.pythonVersions || ['3.11','3.12','3.13']).join(', ') + '. Browser checks above execute separately when you press Run tests.');
  if (receipt.testsURL) {const paragraph = add(byId('test-receipt').parentElement, 'p'); const link = add(paragraph, 'a', 'View the Python test run'); link.href = receipt.testsURL;}
  loadDataset(data.datasets[0].id);
})();
