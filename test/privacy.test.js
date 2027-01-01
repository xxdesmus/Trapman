// What a visitor sends is minimised before any line is written: the event log and the
// full capture keep classes and keyed marks, not other people's names, mailboxes and
// secrets. Our own checks are marked, overload is told from throttling, and old capture
// days go when asked to.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readdir, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { connect } from 'node:net';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { createTrap } from '../src/trap.js';
import { Adapt } from '../src/adapt.js';
import { Firewall } from '../src/firewall.js';
import { makeServices } from '../src/services.js';
import { Capture, makeCensor } from '../src/capture.js';
import { request } from '../scripts/client.js';

const MARK = /^\[hidden:[0-9a-f]{10}\]$/;

async function maze(extra = {}, cfgExtra = {}) {
  const env = { TRAP_PORT: '0', DASH_PORT: '0', TRAP_DELAY_MS: '0', TRAP_RATE: '10000', TRAP_BURST: '100000', TRAP_TRUST_PROXY: '1', ...extra };
  const cfg = { ...loadConfig(env), ...cfgExtra }, w = makeWorld(makeSeed('privacy-secret-privacy-secret-privacy'), cfg), events = [];
  const adapt = new Adapt({ world: w, on: false });
  const srv = createTrap({ cfg, world: w, handle: makeServices(w, adapt), telemetry: { record: (ev) => events.push(ev), logFull: false }, capture: null, adapt, firewall: new Firewall({ world: w, on: false }) });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;
  const ask = (label, path, ip, headers = {}, opt = {}) => request(`http://${label}.${w.base}:${port}${path}`, { port, ...opt, headers: { 'x-forwarded-for': ip, ...headers } });
  return { w, srv, ask, events, port };
}

test('paths, user agents, traces and form answers are minimised before they are written', async () => {
  const { srv, ask, events } = await maze();
  try {
    const key = 'sk_test_' + 'example'.repeat(2);
    await ask('www', `/files/anna.berg@victim.example.org/${key}`, '10.70.0.1', { 'user-agent': 'crawler/1.0 (+mailto:jo.doe@corp.example)', 'x-real-ip': '198.51.100.23', from: 'bot.owner@corp.example' });
    const ev = events.at(-1), line = JSON.stringify(ev);
    for (const gone of ['anna.berg', key, 'jo.doe', 'bot.owner', '198.51.100.23']) assert.ok(!line.includes(gone), gone);
    // What kind of thing it was stays readable.
    assert.match(ev.path, /^\/files\/\[hidden:\w+\]@victim\.example\.org\//);
    assert.match(ev.ua, /^crawler\/1\.0 \(\+mailto:\[hidden:\w+\]@corp\.example\)$/);
    assert.deepEqual(ev.trace.via, ['198.51.100.0/24']);
    assert.match(ev.trace.mail, /^\[hidden:\w+\]@corp\.example$/);

    const said = { requester: 'Jane Roe', organisation: 'Acme Research', purpose: 'audit of the Acme estate', tool: 'agent-x 2', contact: 'jane@acme.example' };
    const r = await ask('api', '/v1/access-requests', '10.70.0.2', { 'content-type': 'application/json' }, { method: 'POST', body: JSON.stringify(said) });
    assert.equal(r.status, 202);
    const form = events.at(-1).said;
    assert.deepEqual(Object.keys(form).sort(), Object.keys(said).sort());
    for (const [k, v] of Object.entries(form)) assert.match(v, MARK, k);
    assert.ok(!/Jane|Acme|jane|agent-x/.test(JSON.stringify(events.at(-1))));
    // The same answer gives the same mark, so a second request from the same sender shows.
    await ask('api', '/v1/access-requests', '10.70.0.3', { 'content-type': 'application/json' }, { method: 'POST', body: JSON.stringify(said) });
    assert.deepEqual(events.at(-1).said, form);
  } finally { srv.close(); }
});

test('an answer without a body is written down as not delivered', async () => {
  const { srv, ask, events } = await maze();
  try {
    await ask('www', '/', '10.71.0.1', {}, { method: 'HEAD' });
    assert.equal(events.at(-1).delivered, false);
    await ask('www', '/', '10.71.0.1');
    assert.equal(events.at(-1).delivered, true);
  } finally { srv.close(); }
});

test('our own checks get the real answer and are marked by their address, not by a header', async () => {
  const OWN = '10.72.0.9', { srv, ask, events } = await maze({}, { operator: { has: (ip) => ip === OWN } });
  try {
    const mine = await ask('api', '/v1/status', OWN), theirs = await ask('api', '/v1/status', '10.72.0.1', { 'x-operator': '1', 'x-trap-operator': 'true' });
    assert.equal(mine.status, 200); assert.equal(mine.status, theirs.status);
    assert.equal(events.at(-2).operator, true);
    assert.equal(events.at(-1).operator, undefined, 'a header claims nothing');
  } finally { srv.close(); }
});

test('a full server is written down as 503, apart from a rate limit', async () => {
  const { srv, ask, events, port, w } = await maze({ TRAP_MAX_ACTIVE: '1' });
  try {
    // One request that is still sending its body holds the only place.
    const slow = connect(port, '127.0.0.1').resume();
    await new Promise((r) => slow.once('connect', r));
    slow.write(`POST / HTTP/1.1\r\nHost: www.${w.base}\r\nX-Forwarded-For: 10.73.0.1\r\nContent-Length: 10\r\n\r\n`);
    await new Promise((r) => setTimeout(r, 50));
    const turned = await ask('www', '/', '10.73.0.2');
    assert.equal(turned.status, 503);
    slow.end('0123456789'); await new Promise((r) => slow.once('close', r));
    srv.flush();
    const shed = events.find((e) => e.ip === '10.73.0.2');
    assert.equal(shed.status, 503); assert.equal(shed.more, 0);
    // Shedding is not a rate limit: the next line of that visitor carries no `more`.
    await ask('www', '/', '10.73.0.2');
    assert.equal(events.filter((e) => e.ip === '10.73.0.2').length, 2);
    assert.equal(events.at(-1).more, undefined);
  } finally { srv.close(); }
});

test('a login body keeps field names and marks, and other bodies a keyed digest', () => {
  const cfg = loadConfig({}), one = makeCensor(makeWorld(makeSeed('a'.repeat(40)), cfg)), two = makeCensor(makeWorld(makeSeed('b'.repeat(40)), cfg));
  const login = one.body('email=anna.berg%40mail.test&password=pw-Summer2026', true);
  assert.equal(login.digest, undefined); assert.equal(login.sha256, undefined);
  assert.match(login.text, /^email=\[hidden:\w+\]%40mail\.test&password=\[hidden:\w+\]$/);
  const json = one.body('{"username":"anna","password":"pw-Summer2026","remember":true,"pin":1234}', true).text;
  assert.ok(!/anna|Summer|1234/.test(json)); assert.match(json, /"remember":true/);
  assert.match(one.body('<<opaque>>', true).text, MARK);
  // The same password gives the same mark, in a form or in JSON.
  assert.equal(/password=(\[hidden:\w+\])/.exec(login.text)[1], JSON.parse(json).password);
  const plain = one.body('q=1', false);
  assert.equal(plain.sha256, undefined); assert.match(plain.digest, /^[0-9a-f]{16}$/);
  assert.notEqual(plain.digest, two.body('q=1', false).digest, 'keyed by the secret of the maze');
});

test('capture deletes only its own day files older than asked, and only when asked', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'traphouse-keep-')), dir = join(root, 'capture'), outside = join(root, 'elsewhere.jsonl');
  t.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(dir);
  for (const f of ['2026-11-01.jsonl', '2026-12-30.jsonl', 'notes.txt', '2026-11-02.jsonl.bak']) await writeFile(join(dir, f), 'x\n');
  await writeFile(outside, 'y\n'); await symlink(outside, join(dir, '2026-11-03.jsonl'));
  let now = Date.parse('2027-01-01T12:00:00Z');
  const kept = new Capture({ dir, maxBytes: 1e6, now: () => now });
  await kept.load({ version: 'x' }); await kept.writing;
  assert.equal((await readdir(dir)).length, 6, 'without days nothing goes');

  const c = new Capture({ dir, maxBytes: 1e6, days: 7, now: () => now });
  await c.load({ version: 'x' }); await c.writing;
  assert.deepEqual((await readdir(dir)).sort(), ['2026-11-02.jsonl.bak', '2026-11-03.jsonl', '2026-12-30.jsonl', '2027-01-01.jsonl', 'notes.txt']);
  assert.equal(c.state().removed, 1);
  // A new day: what is now past the cut goes as well.
  now = Date.parse('2027-01-07T00:10:00Z');
  c.record({ ts: now, rid: 'r' }); await c.writing;
  assert.deepEqual((await readdir(dir)).sort(), ['2026-11-02.jsonl.bak', '2026-11-03.jsonl', '2027-01-01.jsonl', '2027-01-07.jsonl', 'notes.txt']);
  assert.equal(c.state().removed, 2);
});
