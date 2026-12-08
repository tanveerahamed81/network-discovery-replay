/* Offline browser port of device_discovery.py and replay_snapshot.py. */
(function (root) {
  'use strict';
  const FIELD_NAMES = ['vendor', 'os', 'platform', 'release', 'model'];
  const IOS = /^\s*(?<vendor>Cisco)\s+(?<os>IOS)\s+Software,\s+[^,()]+?\s+Software\s+\((?<platform>[A-Za-z0-9_]+)-[\w.-]+\),\s+Version\s+(?<release>\d+\.\d+\([\w.]+\)[A-Za-z0-9.()]*)(?=[\s,]|$)/i;
  const ASA = /^\s*(?<vendor>Cisco)\s+(?<os>Adaptive Security Appliance)\s+Software\s+Version\s+(?<release>\d+\.\d+\(\d+\)\d*)(?=[\s,]|$)/i;
  const OTHER_OS = /(?:Cisco\s+IOS[\s_-]*(?:XE|XR)\b|\bIOS[\s_-]*(?:XE|XR)\s+Software|_IOSXE(?:[-_]|\b)|Cisco\s+(?:Nexus Operating System|NX[ -]?OS)\b|^\s*(?:NX[ -]?OS|FTD|IOS[ -]?(?:XE|XR))\b|\b(?:Firepower|Secure Firewall) Threat Defense\b)/i;
  const HARDWARE = /^\s*Hardware\s*:\s*([^,\s]+)/i;
  const MODEL = /^\s*Model\s+Id\s*:\s*(\S+)\s*$/i;
  const PROMPT = /^\s*([\w.()/:@-]+[>#])\s*(.*?)\s*$/;
  const CONNECTION = /^\s*Trying\s+(?:SSH|Telnet)\s+connect\s+to\s+(\[[^\]]+\]|[\w.-]+):\d+/i;
  const POLICY = 'Teaching reconstruction: process seeds then prior-inventory addresses in FIFO order. Expand the saved advertisements of each completed, logged-in observer. Process each address once and retain its admission evidence. The source material does not establish the historical queue order or enqueueing observer.';
  const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
  const clone = value => JSON.parse(JSON.stringify(value));
  const get = (object, key, fallback = null) => Object.hasOwn(object, key) ? object[key] : fallback;
  const field = (value, line, token, origin) => ({value, line, origin, input: token});
  const empty = (status, reason) => ({status, identity: null, fields: {}, reason});
  const blankCommand = () => ({prompt: null, value: null, line: null});

  function splitLines(text) {
    if (!text.length) return [];
    const lines = text.split(/\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]/);
    if (lines.at(-1) === '') lines.pop();
    return lines;
  }

  function assess(rows) {
    if (!rows.some(row => row[1].trim())) return empty('missing_reply', 'No reply text was supplied.');
    const fields = Object.create(null);
    const hardware = new Map();
    const models = new Map();
    for (const [number, text] of rows) {
      if (OTHER_OS.test(text)) return empty('unsupported_family', `Line ${number} names an unsupported OS.`);
      const ios = IOS.exec(text);
      const match = ios || ASA.exec(text);
      if (match) {
        const family = ios ? 'ios' : 'asa';
        for (const [name, token] of Object.entries(match.groups)) {
          let value = name === 'os' ? family : token;
          if (name === 'vendor' || name === 'platform') value = value.toLowerCase();
          if (fields[name] && fields[name].value !== value) return empty('conflicting_evidence', `Line ${number} conflicts with the earlier ${name}.`);
          if (!fields[name]) fields[name] = field(value, number, token, 'software banner');
        }
      }
      const hw = HARDWARE.exec(text);
      if (hw && !hardware.has(hw[1].toLowerCase())) hardware.set(hw[1].toLowerCase(), field(hw[1].toLowerCase(), number, hw[1], 'Hardware'));
      const model = MODEL.exec(text);
      if (model && !models.has(model[1])) models.set(model[1], field(model[1], number, model[1], 'Model Id'));
    }
    if (!Object.keys(fields).length) return empty('unrecognized', 'No supported software banner supplied a release.');
    if (fields.os.value === 'ios' && hardware.has('asav')) return empty('conflicting_evidence', 'The ASAv hardware disagrees with the IOS banner.');
    if (fields.os.value === 'asa') {
      if (hardware.size > 1 || models.size > 1) return empty('conflicting_evidence', 'The reply contains different hardware or model values.');
      if (hardware.size && !hardware.has('asav')) return empty('unsupported_family', 'The recorded ASA hardware is outside the ASAv scope.');
      if (hardware.has('asav')) {
        fields.platform = hardware.get('asav');
        for (const [token, model] of models) {
          if (/^ASAv\d+$/i.test(token)) fields.model = model;
          else if (/^ASA\d+[\w-]*$/i.test(token)) return empty('conflicting_evidence', 'The Model Id conflicts with the ASAv hardware.');
        }
      }
    }
    for (const name of FIELD_NAMES) if (!fields[name]) fields[name] = field('', null, null, 'unobserved');
    const identity = Object.fromEntries(FIELD_NAMES.map(name => [name, fields[name].value]));
    return {status: 'identified', identity, fields: {...fields}, reason: 'Recognized software banner.'};
  }

  function explainVersion(text) {
    if (typeof text !== 'string') throw new TypeError('text must be a string');
    return assess(splitLines(text).map((line, index) => [index + 1, line]));
  }

  function splitEcho(text) {
    text = text.replaceAll('\x07', ' ').trim();
    const match = PROMPT.exec(text);
    return [match ? match[1] : null, (match ? match[2] : text).toLowerCase().trim().split(/\s+/).join(' ')];
  }

  function commandFor(job, session) {
    const declared = get(job, 'command');
    const raw = get(session, 'command_line_text');
    const prompt = get(job, 'prompt');
    const number = get(session, 'command_line');
    const info = {prompt, value: null, line: number};
    if (number !== null && (!Number.isInteger(number) || number < 1)) return [info, empty('invalid_input', 'Command line numbers must be positive integers.')];
    if ([prompt, declared, raw].some(value => value !== null && typeof value !== 'string')) return [info, empty('invalid_input', 'Command and prompt fields must be strings.')];
    const prompts = new Set(prompt && prompt.trim() ? [prompt.trim()] : []);
    const commands = new Set();
    for (const text of [declared, raw]) {
      if (text !== null && text.trim()) {
        const [observedPrompt, command] = splitEcho(text);
        if (observedPrompt) prompts.add(observedPrompt);
        if (command) commands.add(command);
      }
    }
    if (prompts.size > 1 || commands.size > 1) return [info, empty('conflicting_evidence', 'Declared command or prompt and recorded echo disagree.')];
    info.prompt = prompts.values().next().value ?? null;
    info.value = commands.values().next().value ?? null;
    if (!commands.size) return [info, empty('missing_command', 'No recorded command was supplied.')];
    if (info.value !== 'show version') return [info, empty('unsupported_command', 'Only the show version command is supported.')];
    return [info, null];
  }

  function reply(job, command) {
    const rows = get(job, 'reply_lines', []);
    if (!Array.isArray(rows)) return empty('invalid_input', 'reply_lines must be an array.');
    let previous = 0;
    const body = [];
    for (const row of rows) {
      if (!isObject(row)) return empty('invalid_input', 'Each reply row must supply line and text.');
      const {line: number, text} = row;
      if (!Number.isInteger(number) || number <= previous || typeof text !== 'string') return empty('invalid_input', 'Reply lines require increasing positive integers and string text.');
      if (/[\n\r]/.test(text)) return empty('invalid_input', 'Each reply row must carry a single line.');
      previous = number;
      if (command.line !== null && number < command.line) continue;
      const [prompt, echoed] = splitEcho(text);
      if (command.line === number) {
        if (echoed !== command.value || (prompt && command.prompt && prompt !== command.prompt)) return empty('conflicting_evidence', 'The command row disagrees with the supplied command.');
        continue;
      }
      if (prompt) {
        if (!body.length && echoed === command.value && (command.prompt === null || command.prompt === prompt)) continue;
        break;
      }
      body.push([number, text]);
    }
    return assess(body);
  }

  function jobGate(job) {
    const facts = Object.fromEntries(['id', 'target', 'origin', 'job_status', 'logged_in'].map(key => [key, get(job, key)]));
    if (facts.logged_in === false) return [facts, empty('not_logged_in', 'The job recorded no successful login.')];
    if (facts.logged_in !== true) return [facts, empty('invalid_input', 'A boolean logged_in value is required.')];
    if (typeof facts.job_status !== 'string' || !facts.job_status) return [facts, empty('invalid_input', 'A recorded job status is required.')];
    if (facts.job_status !== 'ok') return [facts, empty('job_not_ok', 'The saved job status does not establish a completed discovery.')];
    return [facts, null];
  }

  function replayJob(job) {
    if (!isObject(job)) return empty('invalid_input', 'The job must be a JSON object.');
    const [facts, gate] = jobGate(job);
    let result = gate;
    let command = blankCommand();
    if (result === null) {
      const provenance = get(job, 'provenance', {});
      const session = isObject(provenance) ? get(provenance, 'session', {}) : null;
      if (!isObject(session)) result = empty('invalid_input', 'provenance and its session must be JSON objects.');
      else {
        [command, result] = commandFor(job, session);
        if (result === null) result = reply(job, command);
      }
    }
    return {...result, job: facts, command};
  }

  function canonicalIP(value) {
    if (typeof value !== 'string') return null;
    const text = value.trim();
    if (!text.includes(':')) {
      const parts = text.split('.');
      return parts.length === 4 && parts.every(p => /^(?:0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255) ? text : null;
    }
    const scopeParts = text.split('%');
    if (scopeParts.length > 2 || (scopeParts.length === 2 && !scopeParts[1])) return null;
    let host = scopeParts[0].toLowerCase();
    if (host.includes('.')) {
      const index = host.lastIndexOf(':');
      const ipv4 = canonicalIP(host.slice(index + 1));
      if (!ipv4 || ipv4.includes(':')) return null;
      const p = ipv4.split('.').map(Number);
      host = host.slice(0, index + 1) + ((p[0] << 8) + p[1]).toString(16) + ':' + ((p[2] << 8) + p[3]).toString(16);
    }
    const halves = host.split('::');
    if (halves.length > 2) return null;
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
    if (![...left, ...right].every(p => /^[0-9a-f]{1,4}$/.test(p))) return null;
    let parts;
    if (halves.length === 1) {
      if (left.length !== 8) return null;
      parts = left;
    } else {
      const missing = 8 - left.length - right.length;
      if (missing < 1) return null;
      parts = [...left, ...Array(missing).fill('0'), ...right];
    }
    parts = parts.map(p => parseInt(p, 16).toString(16));
    if (parts.slice(0, 5).every(p => p === '0') && parts[5] === 'ffff') {
      const high = parseInt(parts[6], 16), low = parseInt(parts[7], 16);
      return `::ffff:${high >> 8}.${high & 255}.${low >> 8}.${low & 255}` + (scopeParts.length === 2 ? '%' + scopeParts[1] : '');
    }
    let bestStart = -1, bestLength = 1;
    for (let start = 0; start < 8;) {
      if (parts[start] !== '0') {start++; continue;}
      let end = start;
      while (end < 8 && parts[end] === '0') end++;
      if (end - start > bestLength) {bestStart = start; bestLength = end - start;}
      start = end;
    }
    const compressed = bestStart < 0 ? parts.join(':') : parts.slice(0, bestStart).join(':') + '::' + parts.slice(bestStart + bestLength).join(':');
    return compressed + (scopeParts.length === 2 ? '%' + scopeParts[1] : '');
  }

  function endpoint(value) {
    const host = value.trim().replace(/^\[|\]$/g, '').toLowerCase();
    return canonicalIP(host) || host;
  }

  function scanTranscript(job, input) {
    let command = blankCommand();
    let prompt = get(job, 'prompt');
    const target = get(job, 'target');
    if ([prompt, target].some(value => value !== null && typeof value !== 'string')) return [command, empty('invalid_input', 'Target and prompt must be strings when supplied.')];
    prompt = prompt ? prompt.trim() : null;
    const lines = typeof input === 'string' ? splitLines(input) : input;
    if (!Array.isArray(lines)) return [command, empty('unsupported_format', 'Supply decoded terminal text or an iterable of text lines.')];
    const body = [];
    let otherPrompt = false;
    for (const [index, line] of lines.entries()) {
      const number = index + 1;
      if (typeof line !== 'string') return [command, empty('unsupported_format', 'Each terminal line must be decoded UTF-8 text.')];
      const text = line.replace(/[\r\n]+$/, '');
      if (/[\x00\n\r]/.test(text)) return [command, empty('unsupported_format', 'The recording must contain one terminal line per row.')];
      const connection = CONNECTION.exec(text);
      if (connection) {
        if (command.line !== null) break;
        if (target && endpoint(connection[1]) !== endpoint(target)) return [command, empty('conflicting_evidence', `The connection target on line ${number} differs from the job.`)];
      }
      const [observedPrompt, observedCommand] = splitEcho(text);
      if (command.line !== null) {
        if (observedPrompt) break;
        body.push([number, text]);
      } else if (observedPrompt && observedCommand === 'show version') {
        if (prompt && prompt !== observedPrompt) {otherPrompt = true; continue;}
        const pair = commandFor(job, {command_line: number, command_line_text: text});
        command = pair[0];
        if (pair[1]) return pair;
      }
    }
    if (command.line !== null) return [command, assess(body)];
    if (otherPrompt) return [command, empty('conflicting_evidence', 'The show version prompt differs from the supplied job prompt.')];
    return [command, empty('missing_command', 'No prompted show version command was found in the recording.')];
  }

  function replayTranscript(job, text) {
    if (!isObject(job)) return empty('invalid_input', 'The job must be a JSON object.');
    const [facts, gate] = jobGate(job);
    const [command, result] = gate ? [blankCommand(), gate] : scanTranscript(job, text);
    return {...result, job: facts, command};
  }

  function objects(scenario, key) {
    const rows = get(scenario, key, []);
    if (!Array.isArray(rows) || rows.some(row => !isObject(row))) throw new Error(`${key} must be an array of objects`);
    return rows;
  }

  function traceSnapshot(scenario, jobs) {
    if (!isObject(scenario)) throw new Error('The snapshot scenario must be a JSON object');
    if (!isObject(jobs)) throw new Error('jobs must map IP addresses to job objects');
    const snapshotId = get(scenario, 'snapshot_id');
    const saved = new Map();
    for (const [key, job] of Object.entries(jobs)) {
      const address = canonicalIP(key);
      if (!address || !isObject(job) || canonicalIP(job.target) !== address) throw new Error(`Saved job target does not match its key '${key}'`);
      if (saved.has(address)) throw new Error(`Repeated job for address ${address}`);
      const provenance = get(job, 'provenance', {});
      if (!isObject(provenance)) throw new Error(`Job provenance must be an object for ${address}`);
      if (snapshotId && provenance.snapshot_id && provenance.snapshot_id !== snapshotId) throw new Error(`Job for ${address} belongs to a different snapshot`);
      saved.set(address, job);
    }
    const files = get(scenario, 'job_files', {});
    if (!isObject(files)) throw new Error('job_files must map IP addresses to relative filenames');
    const references = new Map(Object.entries(files).map(([key, value]) => [canonicalIP(key), value]));
    const pending = [];
    const candidates = new Map();
    const skipped = [];
    const byObserver = new Map();
    const events = [];
    const emit = event => events.push({index: events.length, ...clone(event), pending: [...pending]});
    function admit(source, row) {
      const receipt = {...row, source};
      const address = canonicalIP(row.address);
      if (!address) {
        const rejection = {admission: receipt, reason: 'missing or invalid candidate IP'};
        skipped.push(rejection);
        emit({type: 'skip', address: row.address ?? null, source, detail: rejection.reason});
        return;
      }
      const fresh = !candidates.has(address);
      if (fresh) {
        candidates.set(address, {address, admission_sources: [], admissions: []});
        pending.push(address);
      }
      const entry = candidates.get(address);
      if (!entry.admission_sources.includes(source)) entry.admission_sources.push(source);
      if (!entry.admissions.some(existing => stable(existing) === stable(receipt))) entry.admissions.push(receipt);
      emit({type: 'admit', address, source, observer: row.observer ?? null, detail: fresh ? 'Added to the queue.' : 'Already queued or processed; retained admission evidence.', candidate: entry});
    }
    for (const row of objects(scenario, 'seeds')) admit('seed', row);
    for (const row of objects(scenario, 'previous_inventory')) admit('previous_inventory', row);
    for (const row of objects(scenario, 'neighbor_advertisements')) {
      const observer = canonicalIP(row.observer);
      if (!observer) {
        skipped.push({admission: {...row, source: 'neighbor'}, reason: 'missing or invalid observer IP'});
        emit({type: 'skip', address: row.address ?? null, source: 'neighbor', detail: 'missing or invalid observer IP'});
      } else {
        if (!byObserver.has(observer)) byObserver.set(observer, []);
        byObserver.get(observer).push(row);
      }
    }
    while (pending.length) {
      const address = pending.shift();
      const entry = candidates.get(address);
      const job = saved.get(address);
      emit({type: 'start', address, source: entry.admission_sources[0], detail: 'Read the saved job for this address.', candidate: entry});
      entry.job_reference = job ? references.get(address) ?? null : null;
      if (!job) {
        Object.assign(entry, {status: 'unobserved', identity: null, recorded_origin: null, job_id: null});
        emit({type: 'result', address, source: entry.admission_sources[0], detail: 'No saved job supplied this address’s identity.', candidate: entry});
        continue;
      }
      const result = replayJob(job);
      if (result.command?.value === 'show version') {
        const echo = `${result.command.prompt || ''} ${result.command.value}`.trim();
        emit({type: 'command', address, source: entry.admission_sources[0], detail: `Read the recorded command ${echo}.`, command: result.command, candidate: entry});
        emit({type: 'parse', address, source: entry.admission_sources[0], detail: 'Interpret the recorded reply and trace each identity field to its evidence.', candidate: entry});
      }
      Object.assign(entry, {status: result.status, identity: result.identity, recorded_origin: get(job, 'origin'), job_id: get(job, 'id')});
      emit({type: 'result', address, source: entry.admission_sources[0], detail: result.reason, candidate: entry});
      if (job.job_status === 'ok' && job.logged_in === true) {
        for (const row of byObserver.get(address) || []) {
          emit({type: 'neighbor', address: row.address ?? null, source: 'neighbor', observer: address, detail: `${row.protocol || 'Neighbor'} advertisement supplied a candidate address.`, evidence: row});
          admit('neighbor', row);
        }
      }
    }
    return {events, report: {snapshot_id: snapshotId, policy: POLICY, candidates: [...candidates.values()], skipped}};
  }

  function replaySnapshot(scenario, jobs) {return traceSnapshot(scenario, jobs).report;}
  function stable(value) {
    if (Array.isArray(value)) return '[' + value.map(stable).join(',') + ']';
    if (isObject(value)) return '{' + Object.keys(value).sort().map(k => JSON.stringify(k) + ':' + stable(value[k])).join(',') + '}';
    return JSON.stringify(value);
  }

  function runSelfTests() {
    const ios = 'Cisco IOS Software, Linux Software (I86BI_LINUX-ADVENTERPRISEK9-M), Version 15.4(3)M';
    const asa = 'Cisco Adaptive Security Appliance Software Version 9.12(4)7\nFirepower Extensible Operating System Version 2.3(1.121)\nDevice Manager Version 7.9(2)\nHardware: ASAv, 2048 MB\nModel Id: ASAv30';
    const job = text => ({target: '192.0.2.1', command: 'show version', job_status: 'ok', logged_in: true, reply_lines: splitLines(text).map((text, i) => ({line: i + 1, text}))});
    const checks = [
      ['IOS identity', () => explainVersion(ios).identity.os, 'ios', 'Read the classic IOS software banner.'],
      ['ASA release selection', () => explainVersion(asa).identity.release, '9.12(4)7', 'Choose the appliance release from three product versions.'],
      ['Field evidence', () => explainVersion(asa).fields.model.line, 5, 'Trace ASAv30 to its Model Id line.'],
      ['Missing model', () => explainVersion(asa.split('\n').slice(0, 4).join('\n')).identity.model, '', 'Keep an optional unobserved field empty.'],
      ['Conflicting replies', () => explainVersion(ios + '\n' + asa).status, 'conflicting_evidence', 'Refuse an identity from incompatible software headers.'],
      ['Unsupported OS', () => explainVersion('Cisco IOS XE Software, Version 17.9.1').status, 'unsupported_family', 'Report the supported parser boundary.'],
      ['Failed login', () => replayJob({...job(ios), logged_in: false}).status, 'not_logged_in', 'Respect the saved job before interpreting reply text.'],
      ['Independent answer key', () => replayJob({...job(ios), expected: {os: 'invented'}}).identity.os, 'ios', 'Derive the answer from the reply.'],
      ['Command boundary', () => replayTranscript(job(ios), 'edge# show version\n' + ios + '\nedge# next\n' + asa).identity.os, 'ios', 'Stop the version reply at the next prompt.'],
      ['Connection target', () => replayTranscript(job(ios), 'Trying SSH connect to 192.0.2.9:22\nedge# show version\n' + ios).status, 'conflicting_evidence', 'Check the recorded connection against the selected job.'],
      ['Duplicate candidate', () => replaySnapshot({seeds: [{address:'192.0.2.1'}, {address:'192.0.2.1'}]}, {'192.0.2.1':job(ios)}).candidates.length, 1, 'Process an address once.'],
      ['Missing saved job', () => replaySnapshot({seeds: [{address:'192.0.2.2'}]}, {}).candidates[0].status, 'unobserved', 'Keep a reached candidate without inventing its identity.']
    ];
    return checks.map(([name, action, expected, detail]) => {
      try {const actual = action(); return {name, passed: stable(actual) === stable(expected), expected, actual, detail};}
      catch (error) {return {name, passed: false, expected, actual: error.message, detail};}
    });
  }

  const api = {FIELD_NAMES, explainVersion, replayJob, replayTranscript, replaySnapshot, traceSnapshot, runSelfTests};
  root.ReplayEngine = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
