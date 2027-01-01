import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs, { link, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadConfig } from '../src/config.js';
import { startApp } from '../src/app.js';
import { Origins } from '../src/origin.js';
import { Telemetry } from '../src/telemetry.js';
import { header } from '../src/logfiles.js';

const SECRET = 'test-secret-test-secret-test-secret';
const ev = (ts, sid, more = {}) => ({ ts, sid, ip: '192.0.2.1', ua: 'curl/8', method: 'GET', host: 'www', path: `/p${ts}`, status: 200, bytes: 1, ...more });
const dirOf = async (t) => { const dir = await mkdtemp(join(tmpdir(), 'traphouse-')); t.after(() => rm(dir, { recursive: true, force: true })); return dir; };
// The checkpoint saved right after a whole read is waited for, so that every test starts quiet.
const open = async (dir, opts = {}) => { const log = new Telemetry({ dir, maxLogBytes: 1e8, origins: new Origins(), ...opts }); await log.load(); await log.ticking; return log; };
const requests = (log) => [...log.sessions.values()].reduce((n, s) => n + s.requests, 0);
// Counts how many lines a load reads.
const counted = async (dir, opts = {}) => {
  const log = new Telemetry({ dir, maxLogBytes: 1e8, origins: new Origins(), ...opts }), lines = log.lines.bind(log);
  let read = 0;
  log.lines = async function* (parts) { for await (const e of lines(parts)) { read++; yield e; } };
  await log.load();
  clearInterval(log.timer);
  const error = log.checkpointError;
  await log.ticking; // a log read whole is saved at once
  return { log, error, read: () => read };
};

test('a stuck disk holds back a bounded number of bytes, and says how many requests were not written', async (t) => {
  const dir = await dirOf(t), append = fs.appendFile;
  t.after(() => { t.mock.restoreAll(); syncBuiltinESMExports(); });
  let release;
  const stuck = new Promise((r) => { release = r; });
  t.mock.method(fs, 'appendFile', async (...args) => { await stuck; return append(...args); });
  syncBuiltinESMExports();
  const log = await open(dir, { pending: 4096 });
  for (let i = 0; i < 200; i++) log.record(ev(1000 + i, 'a'));
  assert.ok(log.queued + log.inflight <= 4096, `${log.queued + log.inflight} bytes waiting`);
  assert.ok(log.dropped > 0);
  assert.equal(log.gaps, true);
  assert.equal(log.sessions.get('a').requests, 200); // counted all the same
  assert.equal(log.overview().log.dropped, log.dropped);
  release();
  while (log.writing) await log.writing;
  const written = (await readFile(join(dir, 'events.jsonl'), 'utf8')).trim().split('\n').length;
  assert.equal(written, 200 - log.dropped);
  assert.equal(log.logBytes, (await fs.stat(join(dir, 'events.jsonl'))).size);
});

test('a restart after a checkpoint reads only what came after it, and counts the same', async (t) => {
  const dir = await dirOf(t), log = await open(dir, { checkpointMs: 3600000 });
  for (let i = 0; i < 50; i++) log.record(ev(1000 + i, `s${i % 5}`));
  await log.startRun({ name: 'Two' });
  assert.equal(await log.checkpoint(), true);
  for (let i = 0; i < 7; i++) log.record(ev(Date.now() + i, 's9'));
  await log.close();
  const full = await counted(dir), quick = await counted(dir, { checkpointMs: 3600000 });
  assert.equal(quick.log.restored, 'checkpoint');
  assert.ok(quick.read() < 10, `${quick.read()} lines read`);
  assert.ok(full.read() > 50);
  for (const l of [full.log, quick.log]) assert.deepEqual(l.overview().runs.map((r) => [r.name, r.requests]), log.overview().runs.map((r) => [r.name, r.requests]));
  assert.deepEqual(quick.log.overview().sessions.map((s) => [s.sid, s.requests]), full.log.overview().sessions.map((s) => [s.sid, s.requests]));
});

test('lines still waiting for the disk when a checkpoint is taken are counted once after a restart', async (t) => {
  const dir = await dirOf(t), log = await open(dir, { checkpointMs: 3600000 });
  for (let i = 0; i < 20; i++) log.record(ev(1000 + i, 'a'));
  const saving = log.checkpoint(); // taken while all 20 are still queued
  for (let i = 0; i < 5; i++) log.record(ev(2000 + i, 'a'));
  assert.equal(await saving, true);
  while (log.writing) await log.writing;
  const again = await counted(dir, { checkpointMs: 3600000 });
  assert.equal(again.log.restored, 'checkpoint');
  assert.equal(again.read(), 5);
  assert.equal(again.log.sessions.get('a').requests, 25);
});

test('a checkpoint that does not fit the log on the disk is not used', async (t) => {
  const dir = await dirOf(t), file = join(dir, 'events.jsonl'), log = await open(dir, { checkpointMs: 3600000 });
  for (let i = 0; i < 10; i++) log.record(ev(1000 + i, 'a'));
  await log.close();
  // The same number of bytes, but another visitor.
  await writeFile(file, (await readFile(file, 'utf8')).replaceAll('"sid":"a"', '"sid":"b"'));
  const again = await counted(dir, { checkpointMs: 3600000 });
  assert.equal(again.log.restored, 'log');
  assert.match(again.error, /changed/);
  assert.deepEqual([...again.log.sessions.keys()], ['b']);
  // A new one is saved for the log as it is now.
  assert.equal((await counted(dir, { checkpointMs: 3600000 })).log.restored, 'checkpoint');
});

test('sealed segments keep every line, each new one starts with a header, and a restart reads them all', async (t) => {
  const dir = await dirOf(t), log = await open(dir, { segmentBytes: 600 });
  for (let i = 0; i < 40; i++) { log.record(ev(1000 + i, `s${i % 3}`)); if (i % 4 === 3) while (log.writing) await log.writing; }
  while (log.writing) await log.writing;
  const names = (await readdir(dir)).sort(), sealed = names.filter((n) => /^events\.\d{10}\.jsonl$/.test(n));
  assert.ok(sealed.length >= 2, names.join(' '));
  assert.equal(sealed[0], 'events.0000000001.jsonl'); // a fresh log with rotation starts at 1
  let lines = 0;
  for (const n of [...sealed, 'events.jsonl']) {
    const text = await readFile(join(dir, n), 'utf8'), [first, ...rest] = text.trim().split('\n');
    assert.match(first, /^\{"log":1,"gen":"[0-9a-f]{32}","seq":\d+,"ts":\d+\}$/);
    lines += rest.length;
  }
  assert.equal(lines, 40);
  const again = await open(dir, { segmentBytes: 600 });
  assert.equal(requests(again), 40);
  assert.equal(again.logBytes, log.logBytes);
  assert.equal(again.seq, log.seq);
});

test('a legacy log without header seals as segment 0 when rotation is turned on', async (t) => {
  const dir = await dirOf(t), file = join(dir, 'events.jsonl');
  await writeFile(file, `${JSON.stringify(ev(1, 'old'))}\n`.repeat(20));
  const log = await open(dir, { segmentBytes: 100 });
  assert.equal(log.seq, 0);
  log.record(ev(2, 'new'));
  while (log.writing) await log.writing;
  assert.ok((await readdir(dir)).includes('events.0000000000.jsonl'));
  assert.equal(log.seq, 1);
  assert.equal(requests(await open(dir)), 21);
});

test('a rotation cut off between its two steps is finished at the next start', async (t) => {
  const dir = await dirOf(t), file = join(dir, 'events.jsonl'), first = header(1);
  await writeFile(file, `${first.line}${JSON.stringify(ev(1, 'a'))}\n`);
  await link(file, join(dir, 'events.0000000001.jsonl'));
  await writeFile(join(dir, '.events.next.tmp'), header(2).line);
  const log = await open(dir, { segmentBytes: 1e6 });
  assert.equal(log.seq, 2);
  assert.equal(requests(log), 1);
  assert.ok(!(await readdir(dir)).includes('.events.next.tmp'));
  assert.match(await readFile(file, 'utf8'), /"seq":2/);
});

test('pruning deletes only what the collector acknowledged and a checkpoint holds, and never a run', async (t) => {
  const dir = await dirOf(t), opts = { segmentBytes: 400, prune: true, checkpointMs: 3600000 };
  const log = await open(dir, opts);
  const fill = async (n, at) => { for (let i = 0; i < n; i++) { log.record(ev(at + i, `s${i % 4}`)); while (log.writing) await log.writing; } };
  await fill(8, 1000);
  await log.startRun({ name: 'Kept' });
  await fill(12, 5000);
  const sealed = () => readdir(dir).then((n) => n.filter((x) => /^events\.\d{10}\.jsonl$/.test(x)));
  const before = await sealed();
  log.maxLogBytes = log.logBytes + 100; // nearly full
  // Nothing acknowledged: nothing is deleted, however full.
  await log.tick();
  assert.deepEqual(await sealed(), before);
  await writeFile(join(dir, 'collector.ack'), `${log.seq - 1}\n`);
  await log.tick();
  const after = await sealed();
  assert.ok(after.length < before.length, `${before} -> ${after}`);
  assert.ok(log.logBytes <= log.maxLogBytes * 0.8);
  for (const seq of log.pinned) assert.ok(after.includes(`events.${String(seq).padStart(10, '0')}.jsonl`) || seq === log.seq, `run segment ${seq} kept`);
  assert.ok(log.saved.seq > Math.max(...before.filter((n) => !after.includes(n)).map((n) => Number(n.slice(7, 17)))));
  assert.equal(log.partial, false);
  const total = requests(log);
  await log.close();
  const again = await open(dir, opts);
  clearInterval(again.timer);
  assert.equal(again.restored, 'checkpoint');
  assert.equal(requests(again), total);
  // Read without the checkpoint, the numbers say they miss something, and a run in the past is refused.
  const bare = await open(dir, { segmentBytes: 400 });
  assert.equal(bare.partial, true);
  assert.ok(requests(bare) < total);
  await assert.rejects(bare.startRun({ from: 1500 }), /everything is in the log/);
});

test('requests of the operator are left out of the numbers, also those written before the setting', async (t) => {
  const dir = await dirOf(t), file = join(dir, 'events.jsonl');
  await writeFile(file, [ev(1, 'me', { ip: '198.51.100.7' }), ev(2, 'you', { ip: '203.0.113.9' }), ev(3, 'v6', { ip: '2001:db8:1:2' }), ev(4, 'tag', { operator: true })].map((e) => `${JSON.stringify(e)}\n`).join(''));
  const operator = loadConfig({ TRAP_OPERATOR_IPS: '198.51.100.0/24, 2001:db8:1:2::/64' }).operator;
  const opts = { checkpointMs: 3600000 }, log = await open(dir, { ...opts, operator });
  assert.deepEqual([...log.sessions.keys()], ['you']);
  assert.equal(log.overview().log.operator, 3);
  await log.close();
  // A checkpoint made with one setting is not used with another.
  const { log: other, error } = await counted(dir, { ...opts, operator: loadConfig({}).operator });
  assert.equal(other.restored, 'log');
  assert.match(error, /TRAP_OPERATOR_IPS/);
  assert.deepEqual([...other.sessions.keys()].sort(), ['me', 'v6', 'you']);
});

test('a token only proves a taken bait when it was handed to this visitor', () => {
  const log = new Telemetry({ dir: null, maxLogBytes: 0, origins: new Origins() });
  const hit = (host, more) => log.record({ ...ev(Date.now(), 'x'), host, ...more });
  hit('www', { reveals: ['db-a', 'db-b', 'db-c'], leaks: ['db-a', 'db-b', 'db-c'], method: 'HEAD', delivered: false });
  hit('db-a', { auth: true, issuer: 'x' }); // after a restart: nothing says it was handed over
  hit('db-b', { auth: true, issuer: 'y', canary_action: 'shared' });
  hit('db-c', { auth: true, issuer: 'x', canary_action: 'used', canary_valid: true });
  const s = log.overview().sessions[0], hosts = log.all.sessions.get('x').hosts;
  assert.deepEqual([s.taken, s.opened], [1, 3]);
  assert.ok(hosts.get('db-c').proved);
  assert.equal(hosts.get('db-c').leak, null); // offered by a HEAD, never shown
});

test('requests turned away while the log is read are counted and written down', async (t) => {
  const dir = await dirOf(t);
  await writeFile(join(dir, 'events.jsonl'), `${JSON.stringify(ev(1000, 'a'))}\n`);
  const s = net.createServer().listen(0, '127.0.0.1'); await new Promise((r) => s.once('listening', r)); const port = s.address().port; await new Promise((r) => s.close(r));
  const real = Telemetry.prototype.load;
  let go, loading;
  const gate = new Promise((r) => { go = r; }), started = new Promise((r) => { loading = r; });
  Telemetry.prototype.load = async function () { loading(); await gate; return real.call(this); };
  t.after(() => { Telemetry.prototype.load = real; });
  const app = startApp(loadConfig({ TRAP_DATA_DIR: dir, TRAP_PORT: String(port), DASH_PORT: '0', TRAP_DELAY_MS: '0' }), SECRET);
  await started;
  for (let i = 0; i < 2; i++) assert.equal((await fetch(`http://127.0.0.1:${port}/`, { headers: { host: 'www.tarnwick.localhost' } })).status, 503);
  go();
  const a = await app;
  try {
    assert.equal(a.telemetry.overview().log.startup.rejected, 2);
  } finally { await a.close(); }
  const again = await open(dir);
  assert.equal(again.startups.at(-1).rejected, 2);
  assert.equal(again.sessions.size, 1);
});

test('the dashboard stays on this machine unless that is asked for', () => {
  assert.throws(() => loadConfig({ DASH_HOST: '0.0.0.0' }), /DASH_HOST/);
  assert.equal(loadConfig({ DASH_HOST: '0.0.0.0', DASH_ALLOW_NONLOCAL: '1' }).dashHost, '0.0.0.0');
  for (const host of ['127.0.0.1', '::1', 'localhost']) assert.equal(loadConfig({ DASH_HOST: host }).dashHost, host);
  assert.throws(() => loadConfig({ TRAP_LOG_PRUNE: '1' }), /TRAP_LOG_PRUNE/);
  assert.equal(loadConfig({ TRAP_LOG_PRUNE: '1', TRAP_LOG_SEGMENT_MB: '64' }).prune, true);
});
