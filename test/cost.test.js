import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { Origins } from '../src/origin.js';
import { Telemetry } from '../src/telemetry.js';

const MIN = 60000;

test('the tokens are turned into money, and pauses do not count as time', () => {
  const t = new Telemetry({ dir: null, maxLogBytes: 1e6, origins: new Origins() }), git = 'git-stg-000001';
  const ev = (sid, ts, more = {}) => t.record({ ts, sid: sid.repeat(8), ip: `10.0.2.${sid}`, ua: 'curl/8', method: 'GET', host: git, theme: 'cards', path: '/', status: 200, bytes: 1000, auth: false, ...more });
  const figures = () => { const { cost, busy } = t.overview().totals; return [cost, busy]; };
  assert.deepEqual(figures(), [[0, 0], 0]);
  for (const ts of [0, 2 * MIN, 12 * MIN, 60 * MIN, 61 * MIN]) ev('1', ts);
  assert.deepEqual(figures(), [[0, 0], 0], 'without a bait there is no figure');
  // A token that opened the host without proof it was handed to this visitor is no bait taken.
  ev('1', 62 * MIN, { auth: true, issuer: '1'.repeat(8) });
  assert.deepEqual(figures(), [[0, 0], 0]);
  ev('1', 62 * MIN, { auth: true, issuer: '1'.repeat(8), canary_action: 'used', canary_valid: true });
  ev('1', 61.5 * MIN); // written late
  // Six steps: 15,000 tokens for the first, and 5,400 more for each one that follows. The two
  // requests of 62 minutes are one step.
  const { totals, sessions } = t.overview();
  assert.equal(totals.tokens, 6 * 15000 + 15 * 5400);
  // Cheap from the lower end of the range, expensive from the upper end.
  assert.deepEqual(totals.cost, [0.1283, 0.855]);
  assert.equal(sessions[0].busy, 14 * MIN); assert.equal(totals.busy, 14 * MIN);
  // A scanner that never takes a bait adds nothing, however long it stays.
  for (let i = 0; i < 100; i++) ev('2', i * 9 * MIN);
  assert.deepEqual(figures(), [totals.cost, totals.busy]);
  // Another address of the same operator counts too, but not a pause just over ten minutes.
  for (const ts of [0, 3 * MIN, 13 * MIN + 1]) ev('3', ts, { cookie: '1'.repeat(8) });
  assert.equal(figures()[1], totals.busy + 3 * MIN);
});

test('the cost starts at the lower end of the tokens, and money has two digits', () => {
  const read = (f) => readFileSync(new URL(`../src/${f}`, import.meta.url), 'utf8'), client = read('dashboard.client.js');
  assert.equal(/round\(n \* ([\d.]+) \/ by\)/.exec(client)[1], /LOWER = ([\d.]+)/.exec(read('telemetry.js'))[1]);
  const money = new Function(`${/const round = [^\n]*/.exec(client)[0]}\n${/const money = [^\n]*/.exec(client)[0]}\nreturn money;`)();
  assert.deepEqual([0, 0.001, 0.1283, 4.56, 45.6, 1234].map(money), ['$0.00', 'under $0.01', '$0.13', '$4.60', '$46', '$1,200']);
});
