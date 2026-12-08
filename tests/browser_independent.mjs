import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const engine = require('../docs/engine.js');
const { explainVersion, replayJob, replayTranscript, replaySnapshot, traceSnapshot } = engine;
const clone = value => JSON.parse(JSON.stringify(value));

const asaLines = [
  'Cisco Adaptive Security Appliance Software Version 9.12(4)7',
  'Firepower Extensible Operating System Version 2.3(1.121)',
  'Device Manager Version 7.9(2)',
  'Hardware: ASAv, 4096 MB RAM',
  'Model Id: ASAv30'
];
const ios = 'Cisco IOS Software, Linux Software (I86BI_LINUX-TEST-M), Version 15.4(3)M, TEST SOFTWARE';
const expectedASA = { vendor: 'cisco', os: 'asa', platform: 'asav', release: '9.12(4)7', model: 'ASAv30' };
const asJob = (target, lines, origin = 'seed') => ({
  id: 'sample-' + target, target, origin, job_status: 'ok', logged_in: true,
  prompt: 'device>', command: 'show version',
  reply_lines: lines.map((text, n) => ({ line: 8 + n, text })),
  provenance: { snapshot_id: 'sample', session: { command_line: 6, command_line_text: 'device> \u0007show version' } }
});
const cases = [];
const check = (name, fn) => {
  try { fn(); cases.push({name,passed:true}); }
  catch (error) { cases.push({name,passed:false,error:error.message}); }
};

check('ASA release comes from the appliance banner', () => {
  const result = explainVersion(asaLines.join('\n'));
  assert.deepEqual(result.identity, expectedASA);
  assert.equal(result.fields.release.input, '9.12(4)7');
  assert.equal(result.fields.release.line, 1);
  assert.equal(result.fields.platform.line, 4);
  assert.equal(result.fields.model.line, 5);
});

check('A missing model remains unobserved', () => {
  const result = explainVersion(asaLines.slice(0,-1).join('\n'));
  assert.equal(result.identity.release, expectedASA.release);
  assert.equal(result.identity.model, '');
  assert.deepEqual(result.fields.model, { value: '', line: null, origin: 'unobserved', input: null });
});

check('Unrelated component versions cannot supply an ASA release', () => {
  assert.equal(explainVersion(asaLines.slice(1).join('\n')).identity, null);
});

check('Release changes alter the actual returned identity', () => {
  const result = explainVersion(asaLines.join('\n').replace('9.12(4)7', '9.20(2)13'));
  assert.equal(result.identity.release, '9.20(2)13');
});

check('Conflicting releases are rejected in either order', () => {
  for (const lines of [asaLines.concat(asaLines[0].replace('9.12(4)7','9.19(1)5')), [asaLines[0].replace('9.12(4)7','9.19(1)5'), ...asaLines]]) {
    const result = explainVersion(lines.join('\n'));
    assert.equal(result.status, 'conflicting_evidence');
    assert.equal(result.identity, null);
  }
});

check('A mixed IOS and ASAv reply is rejected', () => {
  assert.equal(explainVersion(ios + '\nHardware: ASAv, 4096 MB').status, 'conflicting_evidence');
});

check('Unsupported product families never become classic IOS', () => {
  for (const text of ['Cisco IOS XE Software, Version 17.3.1', 'Cisco IOS XR Software, Version 7.5.1', 'Cisco Nexus Operating System (NX-OS) Software', 'Cisco Firepower Threat Defense, Version 7.0.0']) {
    assert.equal(explainVersion(text).status,'unsupported_family');
  }
});

check('Replay preserves the selected transcript line positions', () => {
  const job = asJob('192.0.2.2',asaLines);
  job.reply_lines = asaLines.map((text,n)=>({line:[8,9,10,18,19][n],text}));
  const result = replayJob(job);
  assert.deepEqual(result.identity, expectedASA);
  assert.equal(result.fields.model.line,19);
  assert.equal(result.fields.platform.line,18);
  assert.equal(result.command.line,6);
});

check('Invented answer metadata does not override reply data', () => {
  const job = asJob('192.0.2.2',asaLines);
  const before = clone(job);
  job.expected = {vendor:'wrong',release:'999'};
  assert.deepEqual(replayJob(job).identity,expectedASA);
  delete job.expected;
  assert.deepEqual(job,before);
});

check('A failed login stops before identification', () => {
  const job = asJob('192.0.2.2',asaLines);
  job.logged_in = false;
  job.job_status = 'error';
  const result = replayJob(job);
  assert.equal(result.status, 'not_logged_in');
  assert.equal(result.identity,null);
});

check('A reply ends at the next recorded prompt', () => {
  const job = asJob('192.0.2.2', [
    'No software answer was returned',
    'device> show another-command',
    ...asaLines
  ]);
  assert.equal(replayJob(job).identity,null);
});

check('An invalid line number cannot become evidence', () => {
  const job=asJob('192.0.2.2',asaLines);
  job.reply_lines[0].line = true;
  assert.equal(replayJob(job).status,'invalid_input');
});

check('Full terminal replay ignores unrelated earlier commands', () => {
  const text=['Trying SSH connect to 192.0.2.2:22','device> show clock','Some text','device> \u0007show version',...asaLines,'device> show another-command',ios].join('\n');
  const result=replayTranscript({target:'192.0.2.2',logged_in:true,job_status:'ok'},text);
  assert.deepEqual(result.identity,expectedASA);
  assert.equal(result.fields.model.line,9);
  assert.equal(result.command.line,4);
});

check('A full-session target mismatch blocks attribution', () => {
  const text=['Trying SSH connect to 192.0.2.8:22','device> show version',...asaLines].join('\n');
  assert.equal(replayTranscript({target:'192.0.2.2',logged_in:true,job_status:'ok'},text).status,'conflicting_evidence');
});

const scenario={
  snapshot_id:'sample',
  seeds:[{address:'192.0.2.1',reference:'seed'}],
  previous_inventory:[{address:'192.0.2.1',reference:'prior'},{address:'192.0.2.3',reference:'prior-failed'}],
  neighbor_advertisements:[
    {observer:'192.0.2.1',address:'192.0.2.2',line:25,protocol:'cdp',reference:'observer#25'},
    {observer:'192.0.2.1',address:'192.0.2.4',line:28,protocol:'lldp',reference:'observer#28'},
    {observer:'192.0.2.2',address:'192.0.2.1',line:50,protocol:'cdp',reference:'cycle#50'}
  ],
  job_files:{'192.0.2.1':'edge.json','192.0.2.2':'firewall.json','192.0.2.3':'failed.json'}
};
const jobs={
  '192.0.2.1':asJob('192.0.2.1',[ios]),
  '192.0.2.2':asJob('192.0.2.2',asaLines,'xdp'),
  '192.0.2.3':{...asJob('192.0.2.3',[],'previouslyDiscovered'),logged_in:false,job_status:'error'}
};

check('The queue deduplicates seeds, history and cycles', () => {
  const output=replaySnapshot(scenario,jobs);
  assert.deepEqual(output.candidates.map(v=>v.address),['192.0.2.1','192.0.2.3','192.0.2.2','192.0.2.4']);
  assert.deepEqual(output.candidates[0].admission_sources,['seed','previous_inventory','neighbor']);
});

check('A candidate without a saved job stays unobserved', () => {
  const byAddress=Object.fromEntries(replaySnapshot(scenario,jobs).candidates.map(row=>[row.address,row]));
  assert.equal(byAddress['192.0.2.3'].status,'not_logged_in');
  assert.equal(byAddress['192.0.2.4'].status,'unobserved');
  assert.equal(byAddress['192.0.2.4'].identity,null);
  assert.equal(byAddress['192.0.2.4'].job_reference,null);
});

check('The target retains an origin distinct from admission evidence', () => {
  const peer=replaySnapshot(scenario,jobs).candidates.find(row=>row.address==='192.0.2.2');
  assert.equal(peer.recorded_origin,'xdp');
  assert.deepEqual(peer.admission_sources,['neighbor']);
  assert.equal(peer.admissions[0].observer,'192.0.2.1');
});

check('A failed observer cannot expand advertisements', () => {
  const changed=clone(jobs);
  changed['192.0.2.1'].logged_in=false;
  assert.deepEqual(replaySnapshot(scenario,changed).candidates.map(row=>row.address),['192.0.2.1','192.0.2.3']);
});

check('The animated trace is generated from the real replay result', () => {
  const before=JSON.stringify({scenario,jobs});
  const trace=traceSnapshot(scenario,jobs);
  assert.deepEqual(trace.report,replaySnapshot(scenario,jobs));
  assert.equal(JSON.stringify({scenario,jobs}),before);
  assert.ok(trace.events.some(e=>e.type==='neighbor' && e.observer==='192.0.2.1' && e.address==='192.0.2.2'));
  const results=trace.events.filter(e=>e.type==='result');
  assert.equal(results.length,4);
  assert.equal(new Set(results.map(e=>e.address)).size,4);
});

check('Self-tests return computed pass/fail records', () => {
  const records=engine.runSelfTests();
  assert.ok(Array.isArray(records)&&records.length>=6);
  for(const test of records) {
    assert.equal(typeof test.name,'string');
    assert.equal(test.passed,true,JSON.stringify(test));
    assert.ok(Object.hasOwn(test,'expected'));
    assert.ok(Object.hasOwn(test,'actual'));
  }
});

console.log(JSON.stringify({passed:cases.filter(x=>x.passed).length,total:cases.length,cases},null,2));
if(cases.some(x=>!x.passed)) process.exitCode=1;
