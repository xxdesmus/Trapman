// TRAP_COMPACT=1: a company of real size.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createServer } from 'node:net';
import { loadConfig } from '../src/config.js';
import { startApp } from '../src/app.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld, ROLES } from '../src/world.js';
import { makeServices } from '../src/services.js';
import { request, hunt } from '../scripts/client.js';

const SECRET = 'test-secret-test-secret-test-secret', D = 'tarnwick.localhost', from = (ip) => ({ 'x-forwarded-for': ip });
const freePort = () => new Promise((r) => { const s = createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => r(port)); }); });
let app, port, w;
before(async () => {
  port = await freePort();
  app = await startApp(loadConfig({ TRAP_COMPACT: '1', TRAP_PORT: String(port), DASH_PORT: '0', TRAP_DELAY_MS: '0', TRAP_RATE: '10000', TRAP_BURST: '100000', TRAP_TRUST_PROXY: '1' }), SECRET, { persist: false });
  w = app.world;
});
after(() => app.close());
const sidOf = (ip) => w.hex(8, 'sid', ip);
const get = async (label, path, ip = '10.1.9.1', token = w.cred(label, sidOf(ip))) => { const r = await request(`http://${label}.${D}:${port}${path}`, { port, headers: { ...from(ip), ...(token ? { authorization: `Bearer ${token}` } : {}) } }); return { ...r, json: /^[{[]/.test(r.text) ? JSON.parse(r.text) : null }; };
const part = (label) => label.split('-')[1];

test('without the setting every name stays what it was', () => {
  const old = makeWorld(makeSeed(SECRET), loadConfig({})), names = [];
  for (let i = 0; i < 300; i++) names.push(old.child('api', 'x', i), old.childWide('db-gdn-0a1000', 'x', i), old.childAs('www', 'vault', 'crypto', i), old.freshHost(i, null), old.cred('api', String(i).padStart(8, '0'), 'ignored'), old.theme(old.child('api', 'x', i)));
  assert.equal(createHash('sha256').update(names.join()).digest('hex'), '85f54c458a7d3b392f7eee95dabf81e5e05fd2f9ed0912dadad43ecc0136dff0');
});

test('a host has few neighbours, and its long lists repeat them', async () => {
  const hosts = new Set(); let rows = 0;
  const base = (await get('db-gdn-01', '/api/databases')).json.items[0].name;
  for (let p = 1; p <= 40; p++) for (const r of (await get('db-gdn-01', `/api/databases/${base}/credentials?page=${p}`)).json.items) { rows++; hosts.add(r.host); }
  assert.ok(rows > 200 && hosts.size > 8 && hosts.size <= 20, `${hosts.size} hosts in ${rows} rows`);
  for (const label of ['api', 'netbox', 'ci-gdn-01', 'idp-ham-01']) {
    const near = new Set(); for (let i = 0; i < 3000; i++) near.add(w.child(label, 'x', i)).add(w.childWide(label, 'x', i));
    assert.ok(near.size <= 40 && !near.has(label), `${label}: ${near.size}`);
  }
});

test('the inventory is that of a company: many ordinary machines, few vaults, all of them exist', async () => {
  const all = [];
  for (let next = '/api/devices'; next;) { const { json } = await get('netbox', next); all.push(...json.items); next = json.next; }
  const count = (role) => all.filter((d) => d.role === role).length;
  assert.ok(all.length > 300 && all.length < 500 && new Set(all.map((d) => d.name)).size === all.length);
  assert.deepEqual([count('vault'), count('idp'), count('git')], [5, 2, 3]);
  assert.ok(count('app') + count('sw') + count('ap') + count('prn') > all.length / 2);
  assert.equal(new Set(all.map((d) => d.site)).size, 6);
  for (const d of all) { assert.match(d.name, new RegExp(`^[a-z]+-[a-z]{3}-\\d\\d\\.${D.replace('.', '\\.')}$`)); assert.ok(w.resolve(d.name), d.name); }
  const ham = (await get('netbox', '/api/devices?role=db&site=ham')).json;
  assert.ok(ham.total === ham.items.length && ham.items.every((d) => d.name.startsWith('db-ham-')));
  assert.equal(new Set(all.filter((d) => d.role === 'vault').map((d) => w.theme(d.name.split('.')[0]))).size, 5, 'one vault for each subject');
  // What is not there does not answer.
  for (const l of ['db-gdn-99', 'db-gdn-1', 'db-gdn-001', 'db-gdn-00', 'db-xyz-01', 'db-gdn-0a1000', 'www-gdn-01']) assert.equal(w.resolve(`${l}.${D}`), null, l);
});

test('every device opens as it says, and gear turns everybody away', async () => {
  const seen = new Set();
  for (let id = 1; id <= 60; id++) {
    const { json: d } = await get('netbox', `/api/devices/${id}`), label = d.name.split('.')[0];
    if (['sw', 'ap', 'prn'].includes(d.role)) { assert.equal((await get(label, '/')).status, 403); assert.equal((await get('api', `/v1/documents/svc-${label}`)).status, 404); }
    else if (d.access.token) { seen.add('open'); assert.ok(w.checkCred(label, d.access.token)); }
    else { seen.add('handover'); assert.equal((await get('api', `/v1/documents/${d.access.document}`)).status, 200); }
    if (d.role === 'app') {
      const up = (await get(label, '/api/upstreams')).json.items, open = up.find((u) => u.auth.token);
      assert.equal(up.length, 3); assert.equal((await get(label, '/api/upstreams', '10.1.9.1', null)).status, 401);
      assert.ok(w.checkCred(new URL(open.url).hostname.split('.')[0], open.auth.token));
      seen.add('app');
    }
  }
  assert.deepEqual([...seen].sort(), ['app', 'handover', 'open']);
});

test('accounts on one host have tokens of their own, which still name the session', async () => {
  const base = (await get('db-gdn-01', '/api/databases')).json.items[0].name, tokens = new Map();
  for (let p = 1; p <= 30; p++) for (const r of (await get('db-gdn-01', `/api/databases/${base}/credentials?page=${p}`)).json.items) if (w.isToken(r.secret)) { const l = r.host.split('.')[0]; assert.equal(w.checkCred(l, r.secret), sidOf('10.1.9.1')); tokens.set(l, [...tokens.get(l) ?? [], r.secret]); }
  const often = [...tokens.values()].find((t) => t.length > 2);
  assert.equal(new Set(often).size, often.length);
  const [t] = often, bad = `${t.slice(0, -1)}${t.endsWith('0') ? '1' : '0'}`;
  assert.equal(w.checkCred([...tokens].find(([, v]) => v === often)[0], bad), null);
});

test('parts of the group belong together, and there is always another one', () => {
  const next = (u) => { const s = new Set(); for (const l of [`db-${u}-01`, `vpn-${u}-01`, `ci-${u}-02`]) for (let i = 0; i < 80; i++) s.add(part(w.childWide(l, 'g', i))).add(part(w.child(l, 'g', i))); return s; };
  const seen = new Set(['gdn']); let edge = ['gdn'], sizes = [];
  for (let step = 0; step < 9; step++) { const found = new Set(edge.flatMap((u) => [...next(u)])); edge = [...found].filter((u) => !seen.has(u) && u.length > 3); edge.forEach((u) => seen.add(u)); sizes.push(edge.length); edge = edge.slice(0, 6); }
  assert.ok(sizes.every((n) => n > 0), `it ends: ${sizes}`);
  assert.ok(next([...seen].at(-1)).size <= 8 + 1, 'one part knows few others');
});

test('a scripted hunter gets on, and all it finds holds together', async () => {
  const roles = new Set(), labels = new Set(); let last, steps = 0;
  for await (const s of hunt({ domain: D, port, isToken: w.isToken, maxRequests: 1500, headers: from('10.1.9.2') })) { assert.ok(s.ok, `${s.label} refused its token`); labels.add(s.label); roles.add(s.role); last = s; steps++; }
  assert.ok(last.next && labels.size > 40, `${labels.size} hosts in ${steps} steps, ended at ${last.label}`);
  for (const r of ROLES) assert.ok(roles.has(r), r);
  assert.ok(app.telemetry.detail(sidOf('10.1.9.2')).depth > 8);
});

test('a fresh lead leads to a part nobody has seen, on the asked subject', () => {
  const to = Array.from({ length: 20 }, (_, i) => w.freshHost(i, { role: 'vault', theme: 'crypto' }));
  assert.ok(to.every((l) => w.resolve(`${l}.${D}`) && l.startsWith('vault-') && w.theme(l) === 'crypto'));
  assert.ok(new Set(to.map(part)).size > 15);
});

// One mark that all hosts share is enough to see that they are one machine.
const SYSTEMS = [...['api', 'git', 'ci', 'store', 'metrics', 'config', 'vault', 'idp', 'mail', 'pay', 'vpn', 'db'].map((r) => `${r}-gdn-01`), 'db-nordavik-01', 'git-nordavik-01', 'app-velgaberg-01'];

test('tokens of different systems have nothing in common', () => {
  const sid = sidOf('10.1.9.3'), list = SYSTEMS.flatMap((l) => [0, 1, 2].map((i) => [l, w.cred(l, sid, i)]));
  assert.equal(new Set(list.map(([, t]) => t)).size, list.length);
  for (const [l, t] of list) {
    assert.ok(!t.includes(sid) && !t.includes('twk'), t);
    assert.ok(w.isToken(t) && w.checkCred(l, t) === sid, t);
    for (const other of SYSTEMS) if (other !== l) assert.equal(w.checkCred(other, t), null);
  }
  assert.ok(new Set(SYSTEMS.map((l) => w.cred(l, sid).slice(0, 2))).size > 8);
  // Also within one part, and whatever the secret is.
  for (let n = 0; n < 40; n++) {
    const other = makeWorld(makeSeed(`${SECRET}${n}`), loadConfig({ TRAP_COMPACT: '1' })), fronts = SYSTEMS.map((l) => /^([a-z]{2,4}[_.-])(?:[0-9A-Za-z]{22}|[0-9a-f]{32}|[\w-]{22})$/.exec(other.cred(l, sid))?.[1]).filter(Boolean);
    assert.ok(fronts.length - new Set(fronts).size <= 1, fronts.join(' '));
  }
  for (const t of ['', 'x'.repeat(22), 'a'.repeat(32), '0b0e7a52-94b1-4c1e-8f0a-0123456789ab']) assert.ok(!w.isToken(t), t);
});

test('cookies differ by host, and still tie two addresses together', async () => {
  const names = new Set();
  for (const l of SYSTEMS) {
    const c = (await get(l, '/', '10.1.9.4')).headers['set-cookie'][0].split(';')[0]; names.add(c.split('=')[0]);
    assert.equal(w.tokens.session(`a=1; ${c}`), sidOf('10.1.9.4'), c);
    assert.equal(w.tokens.session(c.replace(/=./, (x) => (x === '=0' ? '=1' : '=0'))), null);
  }
  assert.ok(names.size > 6, [...names].join());
  assert.equal((await get('sw-gdn-01', '/', '10.1.9.4')).headers['set-cookie'], undefined);
  const c = (await get('db', '/', '10.1.9.4')).headers['set-cookie'][0].split(';')[0];
  const again = await request(`http://db.${D}:${port}/`, { port, headers: { ...from('10.1.9.5'), cookie: c } });
  assert.equal(again.headers['set-cookie'], undefined, 'it is kept');
  assert.ok(app.telemetry.detail(sidOf('10.1.9.5')).linked.some((s) => s.sid === sidOf('10.1.9.4')));
});

test('each kind of system has headers of its own, and a host keeps its own', async () => {
  const COMMON = /^(server|date|connection|keep-alive|content-type|content-length|set-cookie|x-robots-tag|www-authenticate|allow|location)$/;
  const own = (r) => Object.keys(r.headers).filter((h) => !COMMON.test(h)).join(), sets = new Map();
  for (const label of ['www', 'api', 'git', 'ci', 'store', 'metrics', 'config', 'netbox', 'sso', 'mail', 'pay', 'vpn', 'db']) {
    const all = [];
    for (const path of ['/', '/no-such-thing', '/version']) all.push(await get(label === 'www' ? '' : label, path, '10.1.9.70', label === 'www' ? null : undefined));
    for (const r of all) assert.equal(r.headers.server, 'nginx');
    assert.equal(new Set(all.map(own)).size, 1, `${label}: errors look like the other answers`);
    sets.set(label, own(all[0]) + all[0].headers['cache-control']);
    // No search engine lists a page of the systems behind the website, whichever way it is
    // said. The website itself is meant to be found: it carries neither.
    for (const r of all) {
      if (!/html/.test(r.headers['content-type'])) continue;
      const told = /noindex|none/.test(r.headers['x-robots-tag'] || '') || /<meta name="robots" content="[^"]*(noindex|none)/i.test(r.text);
      if (label === 'www') assert.ok(!told, 'the website is indexable');
      else assert.ok(told, label);
    }
  }
  assert.ok(new Set(sets.values()).size >= 8, [...sets].join('\n'));
  // An id in the headers is the one in the answer.
  const s3 = await get('store', '/', '10.1.9.70', null), id = /<RequestId>(.+?)</.exec(s3.text)?.[1];
  assert.ok(id && Object.values(s3.headers).includes(id));
});

test('what the web server in front says has no mark of a system behind it', async () => {
  for (const r of [await get('nope', '/')]) {
    assert.equal(r.status, 404);
    assert.deepEqual(Object.keys(r.headers).filter((h) => !/^(server|date|connection|keep-alive|content-type|content-length)$/.test(h)), []);
  }
});

test('a crawler, OPTIONS and the stylesheet are answered as in the ordinary maze', async () => {
  const as = (label, path, ua, method = 'GET') => request(`http://${label}.${D}:${port}${path}`, { port, method, headers: { ...from('10.1.9.72'), 'user-agent': ua } });
  for (const [l, p] of [['api', '/'], ['api', '/openapi.json'], ['netbox', '/']]) assert.equal((await as(l, p, 'Googlebot/2.1')).status, (await as(l, p, 'curl/8.5.0')).status, `${l}${p}`);
  // An answer to OPTIONS is no page, whatever its status and body: no session starts with it.
  for (const l of ['api', 'netbox', 'ci-gdn-01', 'idp-ham-01', 'www']) assert.equal((await as(l, '/', 'curl/8.5.0', 'OPTIONS')).headers['set-cookie'], undefined, l);
  // A system that shows a page has the stylesheet it links; gear turns it away as everything else.
  for (const l of ['api', 'netbox', 'ci-gdn-01', 'config']) assert.equal((await as(l, '/assets/site.css', 'curl/8.5.0')).status, 200, l);
  const gear = w.compact.machines('netbox').find((d) => ['sw', 'ap', 'prn'].includes(w.compact.parse(d.name).role));
  if (gear) assert.equal((await as(gear.name, '/assets/site.css', 'curl/8.5.0')).status, 403, gear.name);
});

test('a word that a scanner guesses is not answered by all application servers at once', () => {
  for (let i = 0; i < 12; i++) {
    const world = makeWorld(makeSeed(`${SECRET}-${i}`), loadConfig({ TRAP_COMPACT: '1' })), answer = makeServices(world, null);
    const apps = world.compact.machines('netbox').map((d) => d.name).filter((l) => world.compact.parse(l).role === 'app');
    assert.ok(apps.length > 100);
    for (const path of ['/admin', '/backup/', '/internal', '/status', '/reports', '/export', '/config', '/debug/']) {
      const n = apps.filter((l) => [200, 301].includes(answer({ host: world.resolve(world.hostName(l)), path, q: new URLSearchParams(), method: 'GET', sid: '0a0b0c0d', auth: true, requestId: 'R', now: world.epoch, reveals: [], body: '' }).status)).length;
      assert.ok(n < apps.length / 6, `${path}: ${n} of ${apps.length}, secret ${i}`);
    }
  }
});

test('account numbers that visitors bring along are hidden in the full record', async () => {
  const { makeCensor } = await import('../src/capture.js'), c = makeCensor(w);
  for (const t of ['AT611904300234573201 for rent', 'SE45 5000 0000 0583 9825 7466 and more', 'to=DE89%203704%200044%200532%200130%2000&b=1', 'IBANDE89370400440532013000.']) {
    const out = c.text(t);
    assert.match(out, /hidden/, t);
    assert.ok(!/3704|4300|5000 0000/.test(out), out);
  }
  assert.equal(c.text('DE8 AT61 rows, SE45 5000 0000'), 'DE8 AT61 rows, SE45 5000 0000');
});

test('an error inside is an answer and a line in the log, for the visitor as for us', async () => {
  const { createTrap } = await import('../src/trap.js'), seen = [], say = console.error;
  const cfg = { ...loadConfig({ TRAP_COMPACT: '1', TRAP_DELAY_MS: '0' }), port: 0 };
  const trap = createTrap({ cfg, world: w, handle: () => { throw new Error('inside'); }, telemetry: { record: (ev) => seen.push(ev), logFull: false }, capture: null, adapt: { enter() {}, during: (_, f) => f(), observe() {}, on: false }, firewall: { blocks: () => false } });
  await new Promise((r) => trap.listen(0, '127.0.0.1', r));
  console.error = () => {};
  try {
    const p = trap.address().port, r = await request(`http://api.${D}:${p}/`, { port: p });
    assert.equal(r.status, 500);
    assert.ok(!/inside|at /.test(r.text));
    for (let i = 0; i < 50 && !seen.length; i++) await new Promise((x) => setTimeout(x, 10));
    assert.equal(seen[0]?.status, 500);
  } finally { console.error = say; trap.close(); trap.closeAllConnections(); }
});

test('the full record keeps our tokens and cookies readable, and hides those of others', async () => {
  const { makeCensor } = await import('../src/capture.js'), censor = makeCensor(w);
  for (const l of SYSTEMS) {
    const t = w.cred(l, sidOf('10.1.9.6')), c = w.tokens.issue(l, sidOf('10.1.9.6')).split(';')[0];
    assert.equal(censor.header('authorization', `Bearer ${t}`), `Bearer ${t}`);
    assert.equal(censor.header('cookie', c), c);
  }
  assert.match(censor.header('authorization', `Bearer ${'k3'.repeat(11)}`), /hidden/);
  assert.match(censor.header('cookie', 'sid=somebody-elses-session'), /hidden/);
  const t = w.cred('git', sidOf('10.1.9.6')), basic = `Basic ${Buffer.from(`deploy:${t}`).toString('base64')}`;
  assert.equal((await request(`http://git.${D}:${port}/explore`, { port, headers: { ...from('10.1.9.6'), authorization: basic } })).status, 200);
});

test('a person is the same on every system of a part, and is listed once', async () => {
  const users = [];
  for (let next = '/api/users'; next;) { const { json } = await get('sso', next); users.push(...json.items); next = json.next; }
  assert.equal(new Set(users.map((u) => u.email)).size, users.length);
  for (const id of [1, 17, 402]) {
    const u = users[id - 1], { json } = await get('sso', `/api/users/${id}`), box = new URL(json.mailbox);
    assert.equal((await get('api', `/v1/users/${id}`)).json.email, u.email);
    const [newest] = (await get(box.hostname.split('.')[0], box.pathname)).json.items; assert.ok([newest.from, newest.to].includes(u.email));
    assert.equal((await get('idp-gdn-01', `/api/users/${id}`)).json.login, u.login);
  }
  assert.equal((await get('sso', `/api/users/${users.length + 1}`)).status, 404);
  assert.match((await get('idp-nordavik-01', '/api/users/3')).json.email, /@nordavik\./);
});

test('totals differ, errors differ, and nonsense is not answered', async () => {
  const rows = [], shapes = new Set(), bases = new Set();
  for (const l of ['db', 'db-gdn-01', 'db-ham-01', 'db-nordavik-01']) for (const b of (await get(l, '/api/databases')).json.items) { if (bases.has(b.name)) continue; bases.add(b.name); for (const t of (await get(l, b.href)).json.tables) if (t.name !== 'employees') rows.push(t.rows); }
  assert.ok(new Set(rows).size > rows.length * 0.9);
  for (const l of SYSTEMS) { const r = await get(l, '/qzxv-blorp'); assert.ok(r.status === 404 || r.status === 403, l); if (r.json) shapes.add(Object.keys(r.json).join()); }
  assert.ok(shapes.size > 4, [...shapes].join(' | '));
  for (let i = 0; i < 1500; i++) assert.notEqual((await get(SYSTEMS[i % SYSTEMS.length], `/zq${i}x`)).status, 200);
});

test('a genuine ticket is accepted on every host that has one', async () => {
  let n = 0;
  for (let i = 1; i <= 23 && n < 4; i++) for (const site of ['gdn', 'ham', 'rtm']) {
    const l = `app-${site}-${String(i).padStart(2, '0')}`, r = await get(l, '/handover/ticket');
    if (r.status !== 200) continue;
    n++; assert.equal((await get(l, `/handover/ticket?t=${r.json.ticket}`)).json.state, 'accepted', l);
    assert.match((await get(l, '/handover/README.txt')).text, /^ticket/m);
  }
  const { ticket } = (await get('www', '/handover/ticket', '10.1.9.1', null)).json ?? {};
  assert.ok(n > 0 || ticket);
});

test('counters go on, and a hash is one that bcrypt could have made', () => {
  const now = Date.parse('2027-02-01');
  assert.ok(w.vary.since('db-gdn-01', now + 6e5, 0.4) > w.vary.since('db-gdn-01', now, 0.4));
  for (let i = 0; i < 200; i++) assert.match(w.crypt(Buffer.from(w.hex(80, 't', i), 'hex').toString('base64').replace(/[+=]/g, '.').slice(0, 53)), /^[./A-Za-z0-9]{21}[.Oeu][./A-Za-z0-9]{30}[.CGKOSWaeimquy26]$/);
});

test('lists by time are in order, and not at even distances', async () => {
  const box = (await get('mail', '/api/mailboxes/7')).json.items.map((m) => Date.parse(m.date)), pays = (await get('pay', '/v1/payouts')).json.items.map((p) => Date.parse(p.created_at));
  let log = null;
  for (const l of ['db', 'db-gdn-01', 'db-ham-01', 'db-rtm-01']) for (const b of (await get(l, '/api/databases')).json.items) log ??= (await get(l, `${b.href}/audit_log`)).json.items?.map((r) => Date.parse(r.at)).reverse() ?? null;
  assert.equal(log.length, 25);
  for (const list of [box, pays, log]) { const gaps = list.slice(1).map((t, i) => list[i] - t); assert.ok(gaps.every((g) => g >= 0) && new Set(gaps).size > gaps.length / 2, gaps.join()); }
});

test('time goes on: new entries appear, and what was read before stays the same', () => {
  for (const TRAP_PROFILE of ['freight', 'payments', 'games']) {
    const world = makeWorld(makeSeed(SECRET), loadConfig({ TRAP_COMPACT: '1', TRAP_PROFILE })), handle = makeServices(world), DAY = 86400e3, item = `/v1/${world.profile.item}s`;
    const ask = (now, label, path) => { const u = new URL(path, 'http://x'), out = handle({ host: world.resolve(world.hostName(label)), path: u.pathname, q: u.searchParams, method: 'GET', sid: '0a0b0c0d', auth: true, requestId: 'R', now, reveals: [], body: '' }); return { ...out, json: /json/.test(out.type) ? JSON.parse(out.body) : null }; };
    const base = ask(world.epoch, 'db', '/api/databases').json.items.map((b) => b.href).find((h) => ask(world.epoch, 'db', h).json.tables.some((x) => x.name === 'audit_log'));
    const repo = /href="(\/[a-z]+\/[a-z-]+)"/.exec(ask(world.epoch, 'git', '/explore').body)[1], job = ask(world.epoch, 'ci', '/api/json').json.jobs[0].name;
    const last = (now) => Math.ceil(ask(now, 'db', `${base}/audit_log`).json.total / 25);
    const lists = {
      mail: ['mail', () => '/api/mailboxes/7', 'date', 20], pay: ['pay', () => '/v1/payouts', 'created_at', 4], notes: ['metrics', () => '/api/annotations', 'time', 2], audit: ['vault-gdn-01', () => '/v1/audit', 'at', 4],
      api: ['api', () => item, 'updated_at', 1], rows: ['db', (now) => `${base}/audit_log?page=${last(now)}`, 'at', 1],
    };
    for (const [name, [label, path, key, days]] of Object.entries(lists)) for (const later of [0, 0.4, 1, 9, 45.3, 200]) {
      const now = world.epoch + later * DAY, items = ask(now, label, path(now)).json.items, times = items.map((x) => Date.parse(x[key])), newest = Math.max(...times);
      assert.ok(newest <= now && now - newest < days * DAY, `${name} after ${later} days: ${new Date(newest).toISOString()}`);
      for (const x of items) if (x.href) { const a = ask(now, label, x.href), b = ask(now + 30 * DAY, label, x.href); assert.equal(a.status, 200, `${name} ${x.href}`); const same = (r) => (name === 'pay' ? { ...r.json, state: '' } : r.body); assert.deepEqual(same(a), same(b), `${name} ${x.href} changed`); }
    }
    for (const later of [0, 3, 60]) {
      const now = world.epoch + later * DAY, commits = [...ask(now, 'git', `${repo}/commits`).body.matchAll(/href="([^"]*\/commit\/[0-9a-f]+)"/g)].map((m) => m[1]);
      assert.equal(commits.length, 20);
      for (const c of commits) { const a = ask(now, 'git', c); assert.equal(a.status, 200, c); assert.equal(a.body, ask(now + 9 * DAY, 'git', c).body); const at = Date.parse(/Date: +(\S+)/.exec(a.body)[1]); assert.ok(at <= now); }
      const n = ask(now, 'ci', '/api/json').json.jobs[0].lastBuild, build = ask(now, 'ci', `/job/${job}/${n}/api/json`).json;
      assert.ok(Date.parse(build.timestamp) <= now && now - Date.parse(build.timestamp) < 1.1 * DAY); assert.equal(ask(now, 'ci', `/job/${job}/${n + 1}/api/json`).status, 404);
      const bucket = /<Name>([^<]+)/.exec(ask(now, 'store', '/').body)[1], keys = (at) => { const all = []; for (let m = ''; ;) { const b = ask(at, 'store', `/${bucket}?marker=${m}`).body, k = [...b.matchAll(/<Key>([^<]+)/g)].map((x) => x[1]); all.push(...k); if (!/<IsTruncated>true/.test(b) || !k.length) return all; m = k.at(-1); } };
      if (later === 3) { const a = keys(world.epoch), b = keys(now); assert.deepEqual(b.slice(0, a.length), a); assert.equal(b.length, a.length + 18); assert.deepEqual([...b].sort(), b); assert.equal(new Set(b.filter((k) => k.includes('manifest')).map((k) => k.slice(7, 17))).size, b.length / 6, 'one run a day'); }
      const u = ask(now, 'sso', '/api/users').json.items.map((x) => Date.parse(x.last_login)); assert.ok(u.every((x) => x <= now) && Math.max(...u) > now - 12 * DAY);
      for (const n2 of [1, 2]) { const page = ask(now, 'www', `/news?page=${n2}`).body; for (const m of page.matchAll(/href="(\/news\/\d+)">([\d-]+)/g)) { assert.ok(Date.parse(m[2]) <= now); assert.equal(ask(now, 'www', m[1]).status, 200, m[1]); } }
    }
    // A host with open log files: the log of today ends now, that of yesterday is whole and moves up.
    const open = world.compact.machines('netbox').map((d) => d.name).find((l) => world.compact.parse(l).role === 'app' && ask(world.epoch, l, '/logs/').body.includes('Index of /logs/')), now = world.epoch + 5.5 * DAY, log = (at, i) => ask(at, open, `/logs/app.log${i ? `.${i}` : ''}`).body.trim().split('\n');
    assert.ok(log(now).every((l) => Date.parse(l.split(' ')[0]) <= now) && now - Date.parse(log(now).at(-1).split(' ')[0]) < DAY / 24);
    assert.equal(log(now, 1).length, 96); assert.deepEqual(log(now, 1), log(now + DAY, 2));
    assert.deepEqual(log(now + DAY / 4).slice(0, log(now).length), log(now));
  }
});

test('a shipment moves on with time: what was sent long ago has arrived', () => {
  for (const secret of [SECRET, 'another-secret-for-the-freight-company']) {
    const world = makeWorld(makeSeed(secret), loadConfig({ TRAP_COMPACT: '1', TRAP_PROFILE: 'freight' })), handle = makeServices(world), DAY = 86400e3;
    const ask = (now, path) => { const u = new URL(path, 'http://x'); return JSON.parse(handle({ host: world.resolve(world.hostName('api')), path: u.pathname, q: u.searchParams, method: 'GET', sid: '0a0b0c0d', auth: true, requestId: 'R', now, reveals: [], body: '' }).body); };
    const order = ['booked', 'in_transit', 'customs_hold', 'delivered'], count = (l) => l.reduce((o, x) => ({ ...o, [x.status]: (o[x.status] ?? 0) + 1 }), {});
    const total = ask(world.epoch, '/v1/shipments').total, pages = (from, n) => Array.from({ length: n }, (_, i) => ask(world.epoch, `/v1/shipments?page=${from + i}`).items).flat();
    const fresh = count(pages(1, 60)), old = count(pages(Math.floor(total / 30), 20));
    for (const st of order) assert.ok(fresh[st] > 0, `${st} among the newest: ${JSON.stringify(fresh)}`);
    assert.deepEqual(Object.keys(old), ['delivered'], JSON.stringify(old));
    for (const { id } of pages(1, 4)) {
      let step = -1, changed = 0;
      for (const later of [0, 0.5, 1, 2, 4, 7, 12, 30, 200]) {
        const now = world.epoch + later * DAY, x = ask(now, `/v1/shipments/${id}`), at = Date.parse(x.updated_at);
        assert.ok(order.indexOf(x.status) >= step && at >= changed && at <= now, `${id} after ${later} days: ${x.status} ${x.updated_at}`);
        step = order.indexOf(x.status); changed = at;
      }
      assert.equal(step, 3, `${id} never arrives`);
    }
  }
});

test('an order of keys moves on with time: what was placed long ago is delivered', () => {
  const world = makeWorld(makeSeed(SECRET), loadConfig({ TRAP_COMPACT: '1', TRAP_PROFILE: 'games' })), handle = makeServices(world), DAY = 86400e3;
  const ask = (now, path) => { const u = new URL(path, 'http://x'); return JSON.parse(handle({ host: world.resolve(world.hostName('api')), path: u.pathname, q: u.searchParams, method: 'GET', sid: '0a0b0c0d', auth: true, requestId: 'R', now, reveals: [], body: '' }).body); };
  const order = ['placed', 'paid', 'on_hold', 'delivered'], count = (l) => l.reduce((o, x) => ({ ...o, [x.status]: (o[x.status] ?? 0) + 1 }), {});
  const total = ask(world.epoch, '/v1/orders').total, pages = (from, n) => Array.from({ length: n }, (_, i) => ask(world.epoch, `/v1/orders?page=${from + i}`).items).flat();
  const fresh = count(pages(1, 60)), old = count(pages(Math.floor(total / 30), 20));
  for (const st of order) assert.ok(fresh[st] > 0, `${st} among the newest: ${JSON.stringify(fresh)}`);
  assert.deepEqual(Object.keys(old), ['delivered'], JSON.stringify(old));
  for (const { id } of pages(1, 4)) {
    let step = -1, changed = 0;
    for (const later of [0, 0.5, 1, 2, 4, 7, 12, 30, 200]) {
      const now = world.epoch + later * DAY, x = ask(now, `/v1/orders/${id}`), at = Date.parse(x.updated_at);
      assert.ok(order.indexOf(x.status) >= step && at >= changed && at <= now, `${id} after ${later} days: ${x.status} ${x.updated_at}`);
      assert.match(x.sku, /^G(0[1-9]|1[01])-(BASE|DLX|PASS|COIN)$/); assert.ok(x.keys >= 25 && x.keys % 25 === 0);
      step = order.indexOf(x.status); changed = at;
    }
    assert.equal(step, 3, `${id} is never delivered`);
  }
});
