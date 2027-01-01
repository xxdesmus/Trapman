import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs, { mkdir, mkdtemp, readFile, rm, rmdir, writeFile } from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Capture } from '../src/capture.js';
import { Origins } from '../src/origin.js';
import { Telemetry } from '../src/telemetry.js';

const parsed = (text) => text.split('\n').flatMap((l) => { try { return [JSON.parse(l)]; } catch { return []; } });

test('the event log limit counts UTF-8 bytes', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'traphouse-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const file = join(dir, 'events.jsonl');
  const event = { ts: Date.now(), sid: '0a0b0c0d', ip: '192.0.2.1', ua: 'curl/8', method: 'GET', host: 'api', path: '/caf\u00e9', status: 200, bytes: 1, auth: false };
  const line = `${JSON.stringify(event)}\n`;
  const maxLogBytes = Buffer.byteLength(line) * 2 - 1;
  const log = new Telemetry({ dir, maxLogBytes, origins: new Origins() });
  await log.load();
  log.record(event);
  log.record(event);
  await log.writing;
  assert.equal(await readFile(file, 'utf8'), line);
  assert.equal(log.logFull, true);
  assert.equal(log.sessions.get(event.sid).requests, 2);
});

test('no write path goes past the event log limit', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'traphouse-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const file = join(dir, 'events.jsonl');
  const event = { ts: Date.now(), sid: '0a0b0c0d', ip: '192.0.2.1', ua: 'curl/8', method: 'GET', host: 'api', path: '/', status: 200, bytes: 1, auth: false };
  const line = `${JSON.stringify(event)}\n`;
  const maxLogBytes = Buffer.byteLength(line) + 10;
  const log = new Telemetry({ dir, maxLogBytes, origins: new Origins() });
  await log.load();
  log.record(event);
  // The path that adapt.write uses is the same gate.
  assert.equal(log.append(`${JSON.stringify({ ts: event.ts, adapt: { pin: 'www', lean: null } })}\n`), false);
  assert.equal(log.logFull, true);
  await assert.rejects(() => log.startRun(), /log/i);
  await assert.rejects(() => log.startRun({ from: event.ts }), /log/i);
  await log.writing;
  const text = await readFile(file, 'utf8');
  assert.equal(text, line);
  assert.ok(Buffer.byteLength(text) <= maxLogBytes);
  assert.equal(log.runs.length, 1);
});

test('a run starts only when its mark is written', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'traphouse-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const log = new Telemetry({ dir, maxLogBytes: 1e6, origins: new Origins() });
  await log.load();
  // The file cannot be written: the directory of the log is gone.
  log.file = join(dir, 'missing', 'events.jsonl');
  await assert.rejects(() => log.startRun(), /log cannot be written/);
  assert.deepEqual(log.runs.map((r) => r.id), ['first']);
  await assert.rejects(() => log.startRun({ from: Date.now() - 1000 }), /log cannot be written/);
  assert.deepEqual(log.runs.map((r) => r.id), ['first']);
});

test('a line cut off by a crash does not take the next one with it', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'traphouse-')), file = join(dir, 'events.jsonl');
  const open = async () => { const t = new Telemetry({ dir, maxLogBytes: 1e6, origins: new Origins() }); await t.load(); return t; };
  const ev = (path) => ({ ts: Date.now(), sid: '0a0b0c0d', ip: '10.0.0.1', ua: 'curl/8', method: 'GET', host: 'api', path, status: 200, bytes: 1, auth: false });
  await writeFile(file, `${JSON.stringify(ev('/before'))}\n{"rid":"cut o`);
  const t = await open(); t.record(ev('/after')); await t.writing;
  assert.deepEqual(parsed(await readFile(file, 'utf8')).map((e) => e.path), ['/before', '/after']);
  assert.equal((await open()).sessions.get('0a0b0c0d').requests, 2);
  // A log that ends well stays as it is.
  const whole = await readFile(file, 'utf8'); await open(); assert.equal(await readFile(file, 'utf8'), whole);
});

test('nor does one in the full capture', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'traphouse-')), file = join(dir, `${new Date().toISOString().slice(0, 10)}.jsonl`);
  await writeFile(file, '{"ts":1}\n{"ts":2,"ta');
  const c = new Capture({ dir, maxBytes: 1e6 }); await c.load({ version: 'x' }); await c.writing;
  assert.deepEqual(parsed(await readFile(file, 'utf8')).map((e) => e.start?.version ?? e.ts), [1, 'x']);
});

test('repairing a capture at startup respects its byte limit', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'traphouse-')), file = join(dir, '2026-12-31.jsonl');
  t.after(() => rm(dir, { recursive: true, force: true }));
  const text = '{"ts":1}\n{"ts":2,"ta';
  await writeFile(file, text);
  const capture = new Capture({ dir, maxBytes: Buffer.byteLength(text) });
  await capture.load({ version: 'x' });
  await capture.writing;
  assert.equal(await readFile(file, 'utf8'), text);
  assert.equal(capture.state().full, true);
});

test('a failed capture write releases its space and capture can resume', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'traphouse-')), file = join(dir, '2026-12-31.jsonl');
  t.after(() => rm(dir, { recursive: true, force: true }));
  await mkdir(file);
  const event = { ts: Date.parse('2026-12-31T12:00:00Z'), target: '/example' };
  const line = `${JSON.stringify(event)}\n`;
  const maxBytes = Buffer.byteLength(line);
  const capture = new Capture({ dir, maxBytes });
  capture.record(event);
  capture.record(event);
  assert.equal(capture.state().full, true);
  await capture.writing;
  assert.ok(capture.state().error);
  assert.equal(capture.state().bytes, 0);
  assert.equal(capture.state().full, false);

  await rmdir(file);
  capture.record(event);
  await capture.writing;
  assert.equal(await readFile(file, 'utf8'), line);
  assert.equal(capture.state().bytes, maxBytes);
  assert.equal(capture.state().error, null);
});

test('a successful capture write for another day does not hide a failed write in the same batch', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'traphouse-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await mkdir(join(dir, '2026-12-30.jsonl'));
  const first = { ts: Date.parse('2026-12-30T12:00:00Z'), target: '/before' };
  const second = { ts: Date.parse('2026-12-31T12:00:00Z'), target: '/after' };
  const capture = new Capture({ dir, maxBytes: 1024 });
  capture.record(first);
  capture.record(second);
  await capture.writing;
  const text = await readFile(join(dir, '2026-12-31.jsonl'), 'utf8');
  assert.deepEqual(parsed(text), [second]);
  assert.equal(capture.state().bytes, Buffer.byteLength(text));
  assert.ok(capture.state().error);
});

test('a partial capture write keeps its bytes and the next line is readable', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'traphouse-')), file = join(dir, '2026-12-31.jsonl');
  t.after(() => rm(dir, { recursive: true, force: true }));
  const open = fs.open;
  const partialBytes = 10;
  const mockedOpen = t.mock.method(fs, 'open', async (...args) => {
    const handle = await open(...args);
    const write = handle.write.bind(handle);
    let first = true;
    t.mock.method(handle, 'write', (buffer, offset, length, position) => {
      if (!first) throw Object.assign(new Error('disk full'), { code: 'ENOSPC' });
      first = false;
      return write(buffer, offset, Math.min(length, partialBytes), position);
    });
    return handle;
  });
  syncBuiltinESMExports();
  t.after(() => {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  });

  const event = { ts: Date.parse('2026-12-31T12:00:00Z'), target: '/example' };
  const maxBytes = partialBytes + 1 + Buffer.byteLength(`${JSON.stringify(event)}\n`);
  const capture = new Capture({ dir, maxBytes });
  capture.record(event);
  await capture.writing;
  assert.equal(capture.state().error, 'ENOSPC');
  assert.equal(capture.state().bytes, partialBytes);
  mockedOpen.mock.restore();
  syncBuiltinESMExports();

  capture.record({ ...event, target: `${event.target}x` });
  assert.equal(capture.state().full, true);
  capture.record(event);
  await capture.writing;
  const text = await readFile(file, 'utf8');
  assert.deepEqual(parsed(text), [event]);
  assert.equal(Buffer.byteLength(text), maxBytes);
  assert.equal(capture.state().bytes, maxBytes);
  assert.equal(capture.state().error, null);
});

test('the event log goes on after a failed write, and says what is missing', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'traphouse-')), file = join(dir, 'events.jsonl');
  t.after(() => rm(dir, { recursive: true, force: true }));
  const ev = { ts: 1, sid: 'x', ip: '10.0.0.1', method: 'GET', host: 'a', path: '/one', status: 200 }, size = Buffer.byteLength(`${JSON.stringify(ev)}\n`);
  const log = new Telemetry({ dir, maxLogBytes: size, origins: new Origins() });
  await log.load();
  await mkdir(file); // nothing can be written to it
  log.record(ev);
  log.record(ev);
  assert.equal(log.logFull, true);
  await log.writing;
  assert.ok(log.logError);
  await rmdir(file);
  log.record(ev);
  await log.writing;
  assert.deepEqual(parsed(await readFile(file, 'utf8')), [ev]);
  assert.deepEqual([log.logBytes, log.logFull, log.logError], [size, false, null]);
  // A run in the past is counted again from the log, and two requests are not in it.
  await assert.rejects(log.startRun({ from: 1 }), /everything is in the log/);
});

test('half a line from a failed write does not take the next one with it', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'traphouse-')), file = join(dir, 'events.jsonl'), append = fs.appendFile;
  t.after(() => rm(dir, { recursive: true, force: true }));
  const mocked = t.mock.method(fs, 'appendFile', async (f, data, options) => { await append(f, data.slice(0, 10), options); throw Object.assign(new Error('disk full'), { code: 'ENOSPC' }); });
  syncBuiltinESMExports();
  t.after(() => { t.mock.restoreAll(); syncBuiltinESMExports(); });
  const ev = { ts: 1, sid: 'x', ip: '10.0.0.1', method: 'GET', host: 'a', path: '/one', status: 200 }, max = 10 + 1 + Buffer.byteLength(`${JSON.stringify(ev)}\n`);
  const log = new Telemetry({ dir, maxLogBytes: max, origins: new Origins() });
  await log.load();
  log.record(ev);
  await log.writing;
  assert.deepEqual([log.logBytes, log.logError], [10, 'ENOSPC']);
  mocked.mock.restore();
  syncBuiltinESMExports();
  log.record({ ...ev, path: '/one1' }); // one byte too long, with the line break that is missing
  assert.equal(log.logFull, true);
  log.record(ev);
  await log.writing;
  const text = await readFile(file, 'utf8');
  assert.deepEqual(parsed(text), [ev]);
  assert.deepEqual([Buffer.byteLength(text), log.logBytes], [max, max]);
});

test('a request that is lost while a run in the past is started stays in the numbers', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'traphouse-')), append = fs.appendFile;
  t.after(() => rm(dir, { recursive: true, force: true }));
  t.after(() => { t.mock.restoreAll(); syncBuiltinESMExports(); });
  const ev = { ts: Date.now() - 1000, sid: 'x', ip: '10.0.0.1', method: 'GET', host: 'a', path: '/one', status: 200 };
  const log = new Telemetry({ dir, maxLogBytes: 1e6, origins: new Origins() });
  await log.load();
  let calls = 0;
  t.mock.method(fs, 'appendFile', async (...args) => { if (calls++) return append(...args); log.record(ev); throw Object.assign(new Error('disk full'), { code: 'ENOSPC' }); });
  syncBuiltinESMExports();
  log.record(ev);
  await assert.rejects(log.startRun({ from: ev.ts - 1000 }), /everything is in the log/);
  assert.equal(log.logError, null); // the next request was written
  assert.equal(log.sessions.get('x').requests, 2);
  const restarted = new Telemetry({ dir, maxLogBytes: 1e6, origins: new Origins() });
  await restarted.load();
  assert.deepEqual(restarted.runs.map((r) => r.id), ['first']);
  assert.equal(restarted.overview('first').totals.requests, 1);
});

test('the event log also goes on when nothing about the file could be read', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'traphouse-')), file = join(dir, 'events.jsonl');
  t.after(() => rm(dir, { recursive: true, force: true }));
  t.after(() => { t.mock.restoreAll(); syncBuiltinESMExports(); });
  const ev = { ts: 1, sid: 'x', ip: '10.0.0.1', method: 'GET', host: 'a', path: '/one', status: 200 }, size = Buffer.byteLength(`${JSON.stringify(ev)}\n`);
  const log = new Telemetry({ dir, maxLogBytes: size * 3, origins: new Origins() });
  await log.load();
  log.record(ev);
  await log.writing;
  const denied = async () => { throw Object.assign(new Error('denied'), { code: 'EACCES' }); }, mocks = ['appendFile', 'stat', 'open'].map((f) => t.mock.method(fs, f, denied));
  syncBuiltinESMExports();
  for (let i = 0; i < 5; i++) { log.record(ev); await log.writing; }
  assert.equal(log.logError, 'EACCES');
  for (const m of mocks) m.mock.restore();
  syncBuiltinESMExports();
  log.record(ev);
  await log.writing;
  assert.deepEqual(parsed(await readFile(file, 'utf8')), [ev, ev]);
  assert.deepEqual([log.logBytes, log.logFull, log.logError], [size * 2, false, null]);
});

test('first seen uses request time even when events are recorded out of order', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'traphouse-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const open = async () => {
    const log = new Telemetry({ dir, maxLogBytes: 1e6, origins: new Origins() });
    await log.load();
    return log;
  };
  const first = 1000, last = 2000;
  const ev = { ts: last, sid: '0a0b0c0d', ip: '192.0.2.1', ua: 'curl/8', method: 'GET', host: 'www', path: '/missing', status: 404, bytes: 1 };
  const log = await open();
  log.record(ev);
  log.record({ ...ev, ts: first });
  await log.writing;

  for (const candidate of [log, await open()]) {
    const { sessions, learned } = candidate.overview();
    assert.deepEqual([sessions[0].first, sessions[0].last], [first, last]);
    assert.deepEqual([learned.tools[0].first, learned.tools[0].last], [first, last]);
    assert.deepEqual([learned.wanted[0].first, learned.wanted[0].last], [first, last]);
  }
});

test('a rejected backdated run leaves room for requests and stays absent after restart', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'traphouse-')), file = join(dir, 'events.jsonl');
  t.after(() => rm(dir, { recursive: true, force: true }));
  const first = { ts: 1000, sid: '0a0b0c0d', ip: '192.0.2.1', ua: 'curl/8', method: 'GET', host: 'www', path: '/first', status: 200, bytes: 1 };
  const second = { ...first, ts: 2000, path: '/second' };
  const maxLogBytes = Buffer.byteLength(`${JSON.stringify(first)}\n${JSON.stringify(second)}\n`);
  const log = new Telemetry({ dir, maxLogBytes, origins: new Origins() });
  await log.load();
  log.record(first);
  await log.writing;

  const run = log.startRun({ from: 1 });
  log.record(second);
  await assert.rejects(run, /log/i);
  assert.deepEqual(log.runs.map((r) => r.id), ['first']);
  assert.deepEqual(parsed(await readFile(file, 'utf8')), [first, second]);

  const restarted = new Telemetry({ dir, maxLogBytes, origins: new Origins() });
  await restarted.load();
  assert.deepEqual(restarted.runs.map((r) => r.id), ['first']);
  assert.equal(restarted.overview('first').totals.requests, 2);
});

test('a short run marker write has the same outcome before and after restart', async (t) => {
  for (const complete of [false, true]) await t.test(complete ? 'only the newline is missing' : 'the JSON is incomplete', async (t) => {
    const dir = await mkdtemp(join(tmpdir(), 'traphouse-')), file = join(dir, 'events.jsonl'), open = fs.open;
    t.after(() => rm(dir, { recursive: true, force: true }));
    t.after(() => { t.mock.restoreAll(); syncBuiltinESMExports(); });
    const first = { ts: 1000, sid: '0a0b0c0d', ip: '192.0.2.1', ua: 'curl/8', method: 'GET', host: 'www', path: '/first', status: 200, bytes: 1 };
    const second = { ...first, ts: 2000, path: '/during-write' };
    const log = new Telemetry({ dir, maxLogBytes: 1e6, origins: new Origins() });
    await log.load();
    log.record(first);
    await log.writing;

    t.mock.method(fs, 'open', async (path, flags, mode) => {
      const handle = await open(path, flags, mode);
      if (flags === 'a') {
        const write = handle.write.bind(handle);
        t.mock.method(handle, 'write', (data) => {
          log.record(second);
          return write(data, 0, data.length - (complete ? 1 : 2), null);
        });
      }
      return handle;
    });
    syncBuiltinESMExports();

    const saving = log.startRun({ from: 1500, name: 'Backdated run' });
    if (complete) await saving;
    else await assert.rejects(saving, /Incomplete run marker/);
    await log.writing;
    const text = await readFile(file, 'utf8');
    assert.deepEqual(parsed(text).filter((entry) => entry.sid), [first, second]);
    assert.equal(log.logBytes, Buffer.byteLength(text));

    const restarted = new Telemetry({ dir, maxLogBytes: 1e6, origins: new Origins() });
    await restarted.load();
    const counts = (candidate) => candidate.overview().runs.map((r) => [r.name, r.requests]);
    const expected = complete ? [['Run 1', 1], ['Backdated run', 1]] : [['Run 1', 2]];
    assert.deepEqual(counts(log), expected);
    assert.deepEqual(counts(restarted), expected);
  });
});

test('a request that comes in while a run starts is in the same run after a restart', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'traphouse-')), open = async () => { const log = new Telemetry({ dir, maxLogBytes: 1e8, origins: new Origins() }); await log.load(); return log; };
  t.after(() => rm(dir, { recursive: true, force: true }));
  const log = await open(), hit = () => log.record({ ts: Date.now(), sid: '0a0b0c0d', ip: '192.0.2.1', ua: 'curl/8', method: 'GET', host: 'www', path: '/', status: 200, bytes: 1 });
  for (let i = 0; i < 3000; i++) hit();
  // The log is still busy with those when the run is started.
  const busy = setInterval(hit, 1), started = log.startRun();
  try { await started; await new Promise((r) => setTimeout(r, 20)); } finally { clearInterval(busy); }
  while (log.writing) await log.writing;
  const counts = (l) => l.overview().runs.map((r) => r.requests);
  assert.equal(counts(log).length, 2); assert.ok(counts(log)[1] > 0);
  assert.deepEqual(counts(await open()), counts(log));
});

test('a request of the millisecond in which a run starts stays in the run before it', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'traphouse-')), open = async () => { const log = new Telemetry({ dir, maxLogBytes: 1e6, origins: new Origins() }); await log.load(); return log; };
  t.after(() => rm(dir, { recursive: true, force: true }));
  const log = await open(), ts = Date.now();
  t.mock.method(Date, 'now', () => ts);
  log.record({ ts, sid: '0a0b0c0d', ip: '192.0.2.1', ua: 'curl/8', method: 'GET', host: 'www', path: '/', status: 200, bytes: 1 });
  await log.startRun();
  for (const l of [log, await open()]) assert.deepEqual(l.overview().runs.map((r) => r.requests), [1, 0]);
});

test('a run starts also when requests never stop coming in', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'traphouse-')), append = fs.appendFile;
  t.after(() => rm(dir, { recursive: true, force: true }));
  t.after(() => { t.mock.restoreAll(); syncBuiltinESMExports(); });
  const log = new Telemetry({ dir, maxLogBytes: 1e7, origins: new Origins() }), hit = () => log.record({ ts: Date.now(), sid: '0a0b0c0d', ip: '192.0.2.1', ua: 'curl/8', method: 'GET', host: 'www', path: '/', status: 200, bytes: 1 });
  await log.load();
  // Each write brings the next request, so the log is never quiet.
  let writes = 0;
  t.mock.method(fs, 'appendFile', async (...args) => { if (++writes < 200) hit(); return append(...args); });
  syncBuiltinESMExports();
  hit(); await new Promise((r) => setImmediate(r));
  const before = writes;
  await log.startRun();
  assert.ok(writes - before < 5, `${writes - before} writes`);
  while (log.writing) await log.writing;
  const restarted = new Telemetry({ dir, maxLogBytes: 1e7, origins: new Origins() }), counts = (l) => l.overview().runs.map((r) => r.requests);
  await restarted.load();
  assert.equal(counts(log)[0] + counts(log)[1], 200); assert.deepEqual(counts(restarted), counts(log));
});

test('what a run has counted goes to the one before it when its mark cannot be written', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'traphouse-')), open = fs.open;
  t.after(() => rm(dir, { recursive: true, force: true }));
  t.after(() => { t.mock.restoreAll(); syncBuiltinESMExports(); });
  const log = new Telemetry({ dir, maxLogBytes: 1e6, origins: new Origins() }), hit = () => log.record({ ts: Date.now(), sid: '0a0b0c0d', ip: '192.0.2.1', ua: 'curl/8', method: 'GET', host: 'www', path: '/', status: 200, bytes: 1 });
  await log.load(); hit(); await log.writing;
  t.mock.method(fs, 'open', async (path, flags, mode) => {
    if (flags !== 'a') return open(path, flags, mode);
    hit();
    throw Object.assign(new Error('no space'), { code: 'ENOSPC' });
  });
  syncBuiltinESMExports();
  await assert.rejects(log.startRun(), /log cannot be written: ENOSPC/);
  while (log.writing) await log.writing;
  const restarted = new Telemetry({ dir, maxLogBytes: 1e6, origins: new Origins() });
  await restarted.load();
  // The request itself was written after it, so nothing is missing.
  for (const l of [log, restarted]) assert.deepEqual(l.overview().runs.map((r) => [r.id, r.requests]), [['first', 2]]);
  assert.deepEqual([log.gaps, log.logError], [false, null]);
});
