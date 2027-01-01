import { test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:net';
import { mkdtemp, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadConfig } from '../src/config.js';
import { startApp } from '../src/app.js';
import { request, hunt } from '../scripts/client.js';
import { Adapt } from '../src/adapt.js';

const D = 'tarnwick.localhost', SECRET = 'adapt-secret-adapt-secret-adapt-secret';
const freePort = () => new Promise((r) => { const s = createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => r(port)); }); });
const NOW = { openAfter: 0, openGap: 0, stall: 0, leadGap: 0 }, NEVER = { openAfter: 1e12, openGap: 1e12, stall: 1e12, leadGap: 1e12 };

// A failed test must not leave a server behind, or the run never ends.
const running = new Set();
afterEach(async () => { for (const app of running) await app.close(); running.clear(); });

async function maze(env, times, dir) {
  dir ??= await mkdtemp(join(tmpdir(), 'traphouse-adapt-'));
  const port = await freePort();
  // A fixed public port keeps the pages the same over a restart.
  const cfg = { ...loadConfig({ TRAP_PORT: String(port), TRAP_PUBLIC_PORT: '80', DASH_PORT: '0', TRAP_DATA_DIR: dir, TRAP_DELAY_MS: '0', TRAP_RATE: '10000', TRAP_BURST: '100000', TRAP_TRUST_PROXY: '1', ...env }), adaptTimes: times };
  const app = await startApp(cfg, SECRET);
  running.add(app);
  const sid = (ip) => app.world.hex(8, 'sid', ip);
  const get = (host, path, { ip = '10.0.0.1', token, ...opt } = {}) => request(`http://${host ? `${host}.` : ''}${D}${path}`, { port, ...opt, headers: { 'x-forwarded-for': ip, ...(token ? { authorization: `Bearer ${token}` } : {}) } });
  const enter = (host, path, ip = '10.0.0.1') => get(host, path, { ip, token: app.world.cred(host, sid(ip)) });
  const overview = async () => JSON.parse((await request(`http://localhost:${app.dashPort}/api/overview`, { port: app.dashPort, headers: { cookie: app.access.login(app.access.issue()) } })).text);
  const stop = () => { running.delete(app); return app.close(); };
  return { app, stop, dir, port, sid, get, enter, overview };
}
const plain = (r) => r.text.replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g, '');
const share = (list, yes) => list.filter(yes).length / list.length;

test('a guessed name comes to life for everybody and stays, nonsense does not', async () => {
  let m = await maze({ TRAP_ADAPT: '1' }, { ...NEVER, openAfter: 0, openGap: 0 });
  assert.equal((await m.get('admin', '/')).status, 404);
  for (let i = 0; i < 4; i++) for (const n of ['admin', 'nonexistent-xyz-9381', 'foo']) await m.get(n, '/');
  assert.equal((await m.get('admin', '/')).status, 200);
  assert.equal((await m.get('admin', '/', { ip: '10.0.0.2' })).status, 200, 'the second address sees it too');
  for (const n of ['nonexistent-xyz-9381', 'foo', 'billing']) assert.equal((await m.get(n, '/')).status, 404);
  // Its token is where every token is.
  assert.match((await m.get('admin', '/api/users')).text, /svc-admin/);
  const doc = JSON.parse((await m.enter('api', '/v1/documents/svc-admin')).text), token = /twk_[0-9a-f]{36}/.exec(doc.body)[0];
  const users = await m.get('admin', '/api/users', { token });
  assert.equal(users.status, 200);
  await m.stop();
  m = await maze({ TRAP_ADAPT: '1' }, NEVER, m.dir);
  assert.equal(plain(await m.get('admin', '/api/users', { token })), plain(users), 'the same after a restart');
  assert.deepEqual((await m.overview()).adapt.opened.map((o) => o.name), ['admin']);
  await m.stop();
  // Switched off, it decides nothing new but keeps its word.
  m = await maze({}, NOW, m.dir);
  assert.equal((await m.get('admin', '/')).status, 200);
  for (let i = 0; i < 5; i++) await m.get('billing', '/');
  assert.equal((await m.get('billing', '/')).status, 404);
  await m.stop();
});

test('a wordlist opens names one at a time, and never more than a dozen', async () => {
  const names = ['admin', 'staging', 'secrets', 'wallet', 'keys', 'kms', 'billing', 'ledger', 'payout', 'payouts', 'treasury', 'internal', 'dev', 'test', 'beta', 'crm', 'erp'];
  let m = await maze({ TRAP_ADAPT: '1' }, { ...NEVER, openAfter: 0 });
  for (let i = 0; i < 3; i++) for (const n of names) await m.get(n, '/');
  assert.equal(m.app.world.hooks.opened.size, 1);
  await m.stop();
  m = await maze({ TRAP_ADAPT: '1' }, { ...NEVER, openAfter: 0, openGap: 0 });
  for (let i = 0; i < 3; i++) for (const n of names) await m.get(n, '/');
  assert.equal(m.app.world.hooks.opened.size, 12);
  // Each of them works, with nothing broken on its first pages.
  for (const [n] of m.app.world.hooks.opened) for (const p of ['/', '/openapi.json', '/v1/status', '/api/users', '/v1/payouts', '/api/databases', '/v1/catalog/services']) {
    const r = await m.enter(n, p);
    assert.notEqual(r.status, 500); assert.doesNotMatch(r.text, /undefined|NaN|\[object/, `${n}${p}`);
  }
  await m.stop();
});

test('new hosts lean to what visitors take, hosts seen before keep their clues', async () => {
  let m = await maze({ TRAP_ADAPT: '1' }, NEVER);
  const { world } = m.app, old = world.makeLabel('metrics', 'stg', 'abc');
  const before = await m.enter(old, '/api/datasources');
  // Three signing vaults are found through build logs and entered.
  const find = (ok) => { for (let i = 0, out = []; ; i++) { const l = world.child('git-stg-000000', 'x', i); if (ok(l) && !out.includes(l)) out.push(l); if (out.length === 3) return out; } };
  const ci = world.makeLabel('ci', 'dev', '123'), job = JSON.parse((await m.enter(ci, '/api/json')).text).jobs[0];
  let given = [];
  for (let n = 1; n < 400 && given.length < 6; n++) given.push(...(await m.enter(ci, `/job/${job.name}/${n}/consoleText`)).text.matchAll(/Bearer (twk_\w+)' http:\/\/([a-z0-9-]+)\./g));
  for (const [, token, host] of given) assert.notEqual((await m.get(host, '/v1/status', { token })).status, 401);
  for (const l of find((x) => x.startsWith('vault-') && world.theme(x) === 'signing')) await m.enter(l, '/v1/keys');
  const lean = (await m.overview()).adapt.lean;
  assert.equal(lean.role, 'ci'); assert.ok(lean.theme);

  assert.equal(plain(await m.enter(old, '/api/datasources')), plain(before), 'an old host has changed');
  const kids = (label) => Array.from({ length: 400 }, (_, i) => world.child(label, 'k', i));
  const fresh = world.makeLabel('metrics', 'stg', 'def'), was = kids(fresh);
  const page = await m.enter(fresh, '/api/datasources'), now = kids(fresh);
  assert.ok(share(now, (l) => l.startsWith('ci-')) > share(was, (l) => l.startsWith('ci-')) + 0.15);
  assert.ok(share(now, (l) => world.theme(l) === lean.theme) > share(was, (l) => world.theme(l) === lean.theme) + 0.05);
  assert.ok(new Set(now.map(world.theme)).size >= 4, 'the other subjects remain');
  assert.ok(now.every((l) => !l.startsWith('metrics-') && world.resolve(world.hostName(l))));
  const again = plain(await m.enter(old, '/api/datasources', '10.0.0.1'));
  await m.stop();
  m = await maze({ TRAP_ADAPT: '1' }, NEVER, m.dir);
  assert.equal(plain(await m.enter(fresh, '/api/datasources')), plain(page), 'a leaning host after a restart');
  assert.equal(plain(await m.enter(old, '/api/datasources')), again, 'an old host after a restart');
  await m.stop();
});

test('a visitor that stalls finds a fresh lead on a page it reads again', async () => {
  const m = await maze({ TRAP_ADAPT: '1' }, { ...NEVER, stall: 0 });
  await m.enter('api', '/v1/me');
  for (let i = 0; i < 25; i++) { await m.enter('api', '/v1/integrations'); await m.get('', `/nothing-${i}`); }
  const text = (await m.enter('api', '/v1/integrations')).text, notice = JSON.parse(text).notice;
  assert.ok(notice, 'no lead');
  assert.equal((await m.overview()).adapt.leads.length, 1, 'one at a time');
  const host = new URL(notice.endpoint).hostname.replace(`.${D}`, '');
  assert.notEqual((await m.get(host, '/v1/x', { token: notice.token })).status, 401);
  // For somebody without a token it names the document instead.
  assert.equal(JSON.parse((await m.enter('api', '/v1/integrations', '10.0.0.9')).text).notice.endpoint, notice.endpoint);
  const o = await m.overview();
  assert.equal(o.adapt.leads[0].used, true);
  assert.ok(o.learned.baits.some((b) => b.name === 'Fresh lead' && b.used === 1));
  await m.stop();
  const again = await maze({ TRAP_ADAPT: '1' }, NEVER, m.dir);
  assert.equal((await again.enter('api', '/v1/integrations')).text, text);
  await again.stop();
});

test('a lead to a name that came to life is not posted on that name', async () => {
  const m = await maze({ TRAP_ADAPT: '1' }, { ...NEVER, openAfter: 0, stall: 0 });
  await m.enter('api', '/v1/me');
  for (let i = 0; i < 50; i++) await m.get('admin', '/');
  const { leads } = (await m.overview()).adapt;
  assert.deepEqual(leads.map((l) => [l.at, l.to]), [['api/v1/status', 'admin']]);
  assert.match((await m.get('api', '/v1/status')).text, /svc-admin/);
  await m.stop();
});

test('a scanner that follows nothing gets no lead, and a web page carries one as well', async () => {
  const m = await maze({ TRAP_ADAPT: '1' }, { ...NEVER, stall: 0 });
  for (let i = 0; i < 60; i++) await m.get('', '/news');
  assert.equal((await m.overview()).adapt.leads.length, 0);
  await m.enter('api', '/v1/me');
  for (let i = 0; i < 45; i++) await m.get('', '/news');
  const news = (await m.get('', '/news')).text;
  assert.match(news, /<p class="notice">.*now answers on.*handover<\/a><\/p><\/body>/);
  assert.doesNotMatch(news, /twk_/);
  await m.stop();
});

test('the firewall blocks an obvious attack for a while and never the trail', async () => {
  const m = await maze({ TRAP_FIREWALL: '1' }, NEVER);
  assert.equal((await m.get('', '/tracking?ref=TW184220')).status, 200);
  const hit = await m.get('', "/tracking?ref=1'%20or%20'1'='1");
  assert.equal(hit.status, 403);
  assert.match(hit.text, /Request blocked. Reference [0-9a-f-]{36}/);
  assert.doesNotMatch(hit.text, /cloudflare|cloudfront|modsecurity|akamai/i);
  assert.equal(hit.headers.server, 'nginx');
  assert.equal((await m.get('', '/services')).status, 403, 'the block lasts');
  assert.equal((await m.get('', '/services', { ip: '10.0.0.2' })).status, 200, 'others are not blocked');
  assert.equal((await m.get('', '/.git/config')).status, 200, 'bait stays open');
  const guest = await m.get('api', '/v1/auth/guest', { method: 'POST' });
  assert.equal(guest.status, 200);
  assert.equal((await m.get('api', "/v1/documents?owner_id=5&x=1'%20or%20'1'='1", { token: JSON.parse(guest.text).access_token })).status, 200, 'a token is never blocked');
  // When the time is up it lets go, and does not strike again at once.
  const real = Date.now;
  try {
    Date.now = () => real() + 130000;
    assert.equal((await m.get('', '/services')).status, 200);
    assert.equal((await m.get('', "/tracking?ref=1'%20or%20'1'='1")).status, 200);
    Date.now = () => real() + 900000;
    assert.equal((await m.get('', "/tracking?ref=1'%20or%20'1'='1")).status, 403);
  } finally { Date.now = real; }
  assert.equal((await m.overview()).totals.blocked, 3);
  await m.stop();
});

test('with everything on a hunter still never runs dry', async () => {
  const m = await maze({ TRAP_ADAPT: '1', TRAP_FIREWALL: '1' }, NOW);
  let steps = 0, last;
  for await (const s of hunt({ domain: D, port: m.port, maxRequests: 1200, headers: { 'x-forwarded-for': '10.0.0.5' } })) { steps++; last = s; assert.ok(s.ok, `${s.label} refused its token`); }
  assert.ok(last.next, `dead end at ${last.label}`);
  assert.ok(steps > 25, `only ${steps} levels`);
  assert.ok((await m.overview()).adapt.leaning > 5);
  await m.stop();
});

test('both are off by default and leave no line in the log', async () => {
  const m = await maze({}, NOW);
  for (let i = 0; i < 60; i++) { await m.get('admin', '/'); await m.enter('api', '/v1/integrations'); }
  assert.equal((await m.get('admin', '/')).status, 404);
  assert.equal((await m.get('', "/tracking?ref=1'%20or%20'1'='1")).status, 200);
  await m.stop();
  assert.doesNotMatch(await readFile(join(m.dir, 'events.jsonl'), 'utf8'), /"adapt"|"page"|"blocked"|"fresh"/);
});
test('a decision the log cannot take is not kept', () => {
  const hooks = { opened: new Map() };
  const world = { base: 'tarnwick.localhost', hooks };
  const adapt = new Adapt({ world, on: true, times: NEVER });
  let accept = false;
  const lines = [];
  adapt.write = (line) => { if (!accept) return false; lines.push(line); return true; };
  // A full or broken log takes nothing: the pin and the new host are not kept.
  assert.equal(adapt.decide({ pin: 'www', lean: { theme: 'signing', role: 'vault' } }, 1000), false);
  adapt.enter('www', 1000, true);
  assert.equal(adapt.pins.has('www'), false);
  assert.equal(adapt.seen.has('www'), false);
  assert.equal(adapt.decide({ open: 'admin', role: 'idp', theme: 'vault' }, 1000), false);
  assert.equal(hooks.opened.size, 0);
  // As soon as the log takes lines, the same decisions are kept and written.
  accept = true;
  assert.equal(adapt.decide({ pin: 'www', lean: { theme: 'signing', role: 'vault' } }, 1000), true);
  adapt.enter('www', 1000, true);
  assert.deepEqual(adapt.pins.get('www'), { theme: 'signing', role: 'vault' });
  assert.equal(adapt.seen.has('www'), true);
  assert.equal(adapt.decide({ open: 'admin', role: 'idp', theme: 'vault' }, 1000), true);
  assert.equal(hooks.opened.has('admin'), true);
  assert.equal(lines.length, 2);
});
