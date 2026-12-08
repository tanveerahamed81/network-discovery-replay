import {createRequire} from 'node:module';
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
const require = createRequire(import.meta.url);
const engine = require('../docs/engine.js');
const corpus = JSON.parse(readFileSync(process.argv[2] || new URL('browser_parity.json', import.meta.url), 'utf8'));
const functions = {job:engine.replayJob,text:engine.explainVersion,transcript:engine.replayTranscript,snapshot:engine.replaySnapshot};
let failures = 0;
for (const test of corpus) {
  let actual;
  try {actual=functions[test.kind](...test.args);}
  catch {actual={error:true};}
  try {assert.deepEqual(actual,test.expected);}
  catch (error) {failures++; console.error(test.kind,test.name,error.message);}
}
for (const test of engine.runSelfTests()) {
  if (!test.passed) {failures++; console.error(test);}
}
for (const test of corpus.filter(test=>test.kind==='snapshot' && !test.expected.error)) {
  const trace=engine.traceSnapshot(...test.args);
  assert.deepEqual(trace.report,test.expected);
  const starts=trace.events.filter(event=>event.type==='start');
  assert.equal(new Set(starts.map(event=>event.address)).size,starts.length);
  const finalEvents=trace.events.filter(event=>event.type==='result');
  assert.equal(finalEvents.length,trace.report.candidates.length);
  for (const event of trace.events.filter(event=>event.type==='command')) {
    const steps=trace.events.filter(step=>step.address===event.address && ['start','command','parse','result'].includes(step.type));
    assert.deepEqual(steps.map(step=>step.type),['start','command','parse','result']);
    assert.equal(event.command.value,'show version');
  }
  for (const result of finalEvents.filter(event=>['not_logged_in','unobserved','job_not_ok'].includes(event.candidate.status))) {
    assert.equal(trace.events.some(event=>event.address===result.address && ['command','parse'].includes(event.type)),false);
  }
}
console.log(`${corpus.length} Python parity cases and ${engine.runSelfTests().length} browser checks; ${failures} failures.`);
process.exitCode = failures ? 1 : 0;
