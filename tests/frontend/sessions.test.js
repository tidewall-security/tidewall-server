// @vitest-environment jsdom
import { it, expect, vi } from 'vitest';
import { readFileSync } from 'node:fs';

const load = path => readFileSync(new URL('../../app/static/' + path, import.meta.url), 'utf8');
const tick = () => new Promise(resolve => setTimeout(resolve, 0));
const page = (items, next_cursor = null) => ({ ok: true, status: 200, json: async () => ({ items, next_cursor }) });

function start() {
  document.body.innerHTML = new DOMParser().parseFromString(load('pages/sessions.html'), 'text/html').body.innerHTML;
  let change;
  let key = 'first';
  window.TidewallAuth = {
    getKey: () => key, onReady: fn => fn(), onCredentialChange: fn => { change = fn; },
    clearKey: vi.fn(), checkAuth: vi.fn(),
  };
  const calls = [];
  globalThis.fetch = (url, options) => new Promise(resolve => calls.push({url, options, resolve}));
  new Function(load('js/api.js') + '\n' + load('js/sessions.js'))();
  return {calls, switchKey: () => { key = 'second'; change(); }};
}
const session = id => ({ session_id: id, agent: 'claude-code', device_id: 'fixture', received_at: '2026-01-01T00:00:00Z', observation_count: 2 });
const obs = kind => ({ kind, assessment_status: 'not_assessed', availability: 'truncated', gaps: ['content_truncated'], channel:'hook', agent_version:'unknown' });

it('renders session details, source gaps and untrusted metadata as text, and fences a previous selection', async () => {
  const {calls} = start();
  calls.find(c => c.url === '/v1/agent-sessions').resolve(page([session('one'),session('two')]));
  calls.find(c => c.url.includes('unassigned')).resolve(page([]));
  calls.find(c => c.url.includes('health')).resolve(page([]));
  await tick();
  const buttons = [...document.querySelectorAll('#sessions button')];
  buttons[0].click(); buttons[1].click();
  const details = calls.filter(c => c.url.endsWith('/observations'));
  const native = calls.filter(c => c.url.endsWith('/native-prompts'));
  expect(details[0].options.signal.aborted).toBe(true);
  expect(native[0].options.signal.aborted).toBe(true);
  details[1].resolve(page([obs('<img src=x>')]));
  details[0].resolve(page([obs('old-session')]));
  native[1].resolve(page([]));
  native[0].resolve(page([{native_profile: 'old-native'}]));
  await tick();
  const detail = document.querySelector('#observations');
  for (const word of ['Not assessed','truncated','content_truncated','<img src=x>','unknown']) {
    expect(detail.textContent).toContain(word);
  }
  expect(detail.querySelector('img')).toBeNull();
  expect(detail.textContent).not.toContain('old-session');
  expect(document.querySelector('#native-prompts').textContent).toBe('No retained native prompts.');
});

it('clears data synchronously and ignores old successes and unauthorized responses after a credential change', async () => {
  const {calls, switchKey} = start();
  const [a,b,c] = calls;
  a.resolve(page([session('old-principal')]));
  await tick();
  expect(document.body.textContent).toContain('old-principal');
  switchKey();
  expect(document.body.textContent).not.toContain('old-principal');
  expect(b.options.signal.aborted).toBe(true);
  calls.slice(3).forEach(call => call.resolve(page(call.url === '/v1/agent-sessions' ? [session('new-principal')] : [])));
  await tick();
  b.resolve(page([obs('stale-success')]));
  c.resolve({ok:false, status:401});
  await tick();
  expect(window.TidewallAuth.clearKey).not.toHaveBeenCalled();
  expect(document.body.textContent).toContain('new-principal');
  expect(document.body.textContent).not.toContain('stale-success');
});

it('preserves the first page through a failed next page and clears retry feedback after success', async () => {
  const {calls} = start();
  calls[0].resolve(page([session('page-one')], 'opaque-cursor'));
  await tick();
  const list = document.querySelector('#sessions');
  list.querySelector('.more').click();
  expect(calls.at(-1).url).toBe('/v1/agent-sessions?cursor=opaque-cursor');
  calls.at(-1).resolve({ok:false, status:503, json:async () => ({})});
  await tick();
  expect(list.textContent).toContain('page-one');
  expect(list.textContent).toContain('Metadata unavailable');
  list.querySelector('.more').click();
  calls.at(-1).resolve(page([session('page-two')]));
  await tick();
  expect(list.textContent).toContain('page-two');
  expect(list.querySelector('.progress-message')).toBeNull();
});

it('keeps the new credential when a startup auth failure arrives late and clears a cross-tab storage reset', async () => {
  document.body.innerHTML = new DOMParser().parseFromString(load('pages/sessions.html'), 'text/html').body.innerHTML;
  localStorage.setItem('tidewall_api_key', 'old');
  const calls = [];
  globalThis.fetch = (url, options) => new Promise(resolve => calls.push({url, options, resolve}));
  new Function(load('js/auth.js') + '\n' + load('js/api.js') + '\n' + load('js/sessions.js'))();
  localStorage.setItem('tidewall_api_key', 'new');
  window.dispatchEvent(new StorageEvent('storage', {key:'tidewall_api_key'}));
  calls.find(c => c.url === '/v1/agent-sessions').resolve(page([session('valid-session')]));
  await tick();
  calls[0].resolve({ok:false, status:401});
  await tick();
  expect(localStorage.getItem('tidewall_api_key')).toBe('new');
  expect(document.body.textContent).toContain('valid-session');
  localStorage.clear();
  window.dispatchEvent(new StorageEvent('storage', {key:null}));
  expect(document.body.textContent).not.toContain('valid-session');
});

it('shows native policy preparation and separately attributed reports with unknown stages', async () => {
  const {calls, switchKey} = start();
  calls[0].resolve(page([session('native/one')]));
  await tick();
  document.querySelector('#sessions button').click();
  const request = calls.find(c => c.url === '/v1/agent-sessions/native%2Fone/native-prompts');
  expect(request).toBeDefined();
  const source = {event_id:'event', occurrence_id:'occurrence', agent:'claude-code', agent_version:'2.1.330',
    native_profile:'<img src=x>', prompt:'synthetic-forbidden-body', content_ref:'synthetic-forbidden-ref', received_at:'2026-01-01T00:00:00Z'};
  const identity = {base:'<img alt="reported model">', base_revision:'historical-base-revision',
    adapter:'historical-adapter', adapter_revision:'historical-adapter-revision', scoring_implementation:'<svg aria-label="reported scorer">'};
  const decision = {status:'committed', mode:'report', policy_revision:'actual-revision', reason:'classifier_positive',
    evaluated_action:'deny', prepared_action:'allow', response_prepared:true, assessment:{status:'assessed', unsafe_score:0,
      score_kind:'two_class_softmax_uncalibrated', input_tokens:72, reason:'classifier_positive', profile:'test-profile', model_identity:identity},
    delivery_reports:[{stage:'stdout_failed', evidence_source:'hook', report_count:2, token_count:0, marker_present:false,
      received_at:'2026-01-01T01:02:00Z'}]};
  request.resolve(page([{...source, decision}, {...source, decision:null},
    {...source, decision:{...decision, assessment:{status:'unsupported', reason:'input_too_large', unsafe_score:0.99, model_identity:identity},
      reason:'access_rule_block', delivery_reports:[]}}], 'next'));
  await tick();
  const panel = document.querySelector('#native-prompts');
  const [assessed, bare, unsupported] = [...panel.querySelectorAll('article')].map(n => n.textContent);
  for (const value of ['<img src=x>', '2.1.330', 'actual-revision', 'report', 'Evaluated action · deny',
      'Prepared action · allow', 'Response prepared · yes', 'Raw unsafe score · 0', 'two_class_softmax_uncalibrated',
      'Reporter assertions', 'stdout_failed', 'hook', '2 reports', 'tokens 0', 'marker false',
      'Native acknowledgement · unknown', 'Controlled effect · unknown']) expect(assessed).toContain(value);
  for (const value of Object.values(identity)) {
    expect(assessed).toContain(value);
    expect(unsupported).not.toContain(value);
    expect(bare).not.toContain(value);
  }
  expect(panel.querySelector('img, svg')).toBeNull();
  expect(panel.textContent).not.toContain('synthetic-forbidden');
  expect(bare).toContain('Not assessed');
  expect(unsupported).toContain('input_too_large');
  expect(unsupported).toContain('access_rule_block');
  expect(unsupported).not.toContain('Raw unsafe score');
  expect(unsupported).not.toContain('0.99');
  panel.querySelector('.more').click();
  const follow = calls.at(-1);
  expect(follow.url).toBe('/v1/agent-sessions/native%2Fone/native-prompts?cursor=next');
  switchKey();
  expect(follow.options.signal.aborted).toBe(true);
  follow.resolve(page([{...source, native_profile:'stale-native', decision}]));
  await tick();
  expect(panel.textContent).not.toContain('stale-native');
  expect(panel.textContent).not.toContain('actual-revision');
});

it('shows selected transcript provenance, incomplete coverage and recorded linkage as text', async () => {
  const {calls} = start();
  calls[0].resolve(page([session('selected-transcript')]));
  await tick();
  document.querySelector('#sessions button').click();
  const transcript = {...obs('tool.call'), agent:'codex-cli', channel:'transcript', agent_version:'0.174.0',
    source_profile:'codex-cli.transcript.1', adapter_version:'1.0.0', availability:'metadata_only', gaps:[],
    received_at:'2026-12-08T04:06:00Z', event_id:'transcript-event', device_id:'fixture-device',
    source_at:'2026-12-08T04:05:06.123Z', tool_name:'exec_command', tool_call_correlation:'<img src=x>',
    provenance:{record_origin:'parser_generated', byte_position:97, part:1, parser_evidence_version:1}};
  calls.find(c => c.url.endsWith('/observations')).resolve(page([
    transcript, {...transcript, kind:'tool.result', gaps:['missing_tool_call'], tool_name:null, tool_call_correlation:null},
  ]));
  calls.find(c => c.url.endsWith('/native-prompts')).resolve(page([]));
  await tick();
  const detail = document.querySelector('#observations');
  const [call, orphan] = [...detail.querySelectorAll('article')].map(node => node.textContent);
  for (const label of ['Selected Codex transcript', 'Reported version', '0.174.0', 'codex-cli.transcript.1',
      'Not assessed', 'Recorded call correlation · <img src=x>', 'Recorded tool · exec_command', 'parser_generated',
      '2026-12-08T04:05:06.123Z']) expect(call).toContain(label);
  expect(call).not.toContain('undefined');
  expect(orphan).toContain('Incomplete coverage · missing_tool_call');
  expect(orphan).not.toContain('Recorded call correlation');
  expect(detail.querySelector('img')).toBeNull();
  expect(detail.textContent).not.toMatch(/executed|blocked|allowed/i);
});
