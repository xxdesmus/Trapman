import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadConfig } from '../src/config.js';
import { startApp } from '../src/app.js';
import { Origins } from '../src/origin.js';
import { Telemetry } from '../src/telemetry.js';

const SECRET = 'test-secret-test-secret-test-secret';
const ev = (ts, sid) => ({ ts, sid, ip: '192.0.2.1', ua: 'curl/8', method: 'GET', host: 'api', path: '/', status: 200, bytes: 1, auth: false });
const counts = (t) => t.runs.map((r) => [r.id, r.stats.sessions.size, [...r.stats.sessions.values()].reduce((n, s) => n + s.requests, 0)]);
// Loads the log and says how often it was read.
const load = async (dir) => {
  const t = new Telemetry({ dir, maxLogBytes: 1e9, origins: new Origins() }), lines = t.lines.bind(t);
  let reads = 0;
  t.lines = (end) => { reads++; return lines(end); };
  await t.load();
  return { t, reads };
};

test('a restart reads the log once when every run starts after what it counted', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'traphouse-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const log = [ev(1000, 'a'), ev(1001, 'a'), { ts: 2000, run: { id: 'r2', name: 'Two', from: 2000 } }, ev(2000, 'b'), ev(1500, 'a'), { ts: 3000, run: { id: 'r3', name: 'Three', from: 3001 } }, ev(3001, 'c'), ev(3002, 'b')];
  await writeFile(join(dir, 'events.jsonl'), log.map((l) => `${JSON.stringify(l)}\n`).join(''));
  const { t: got, reads } = await load(dir);
  assert.equal(reads, 1);
  assert.deepEqual(counts(got), [['first', 1, 3], ['r2', 1, 1], ['r3', 2, 2]]);
});

test('a run in the past splits what was counted before it, after a restart too', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'traphouse-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const log = [ev(1000, 'a'), ev(2500, 'b'), { ts: 3000, run: { id: 'r2', name: 'Two', from: 2000 } }, ev(3001, 'c')];
  await writeFile(join(dir, 'events.jsonl'), log.map((l) => `${JSON.stringify(l)}\n`).join(''));
  const { t: got } = await load(dir);
  assert.deepEqual(counts(got), [['first', 1, 1], ['r2', 2, 2]]);
  assert.equal(got.all.sessions.size, 3);
});

test('a request that comes while the log is read back is answered, and not counted', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'traphouse-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await writeFile(join(dir, 'events.jsonl'), `${JSON.stringify(ev(1000, 'a'))}\n`);
  const s = net.createServer().listen(0, '127.0.0.1'); await new Promise((r) => s.once('listening', r)); const port = s.address().port; await new Promise((r) => s.close(r));
  const real = Telemetry.prototype.load;
  let go, loading;
  const gate = new Promise((r) => { go = r; }), started = new Promise((r) => { loading = r; });
  Telemetry.prototype.load = async function () { loading(); await gate; return real.call(this); };
  t.after(() => { Telemetry.prototype.load = real; });
  const app = startApp(loadConfig({ TRAP_DATA_DIR: dir, TRAP_PORT: String(port), DASH_PORT: '0', TRAP_DELAY_MS: '0' }), SECRET);
  await started;
  const res = await fetch(`http://127.0.0.1:${port}/`, { headers: { host: 'www.tarnwick.localhost' } });
  assert.equal(res.status, 503);
  assert.equal(res.headers.get('server'), 'nginx');
  assert.equal(res.headers.get('retry-after'), '5');
  go();
  const a = await app;
  try {
    assert.equal(a.telemetry.sessions.size, 1);
    assert.notEqual((await fetch(`http://127.0.0.1:${port}/`, { headers: { host: 'www.tarnwick.localhost' } })).status, 503);
  } finally { await a.close(); }
});
