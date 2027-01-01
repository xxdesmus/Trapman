// What a careful visitor compared, and must not find again. Mostly TRAP_COMPACT=1.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { createPublicKey } from 'node:crypto';
import { chmod, mkdtemp, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadConfig } from '../src/config.js';
import { startApp } from '../src/app.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { makeServices } from '../src/services.js';
import { techniquesOf } from '../src/learn.js';
import { Telemetry } from '../src/telemetry.js';
import { Firewall } from '../src/firewall.js';
import { Origins } from '../src/origin.js';

const SECRET = 'test-secret-test-secret-test-secret', DAY = 86400e3, IP = '10.2.0.1';
let app, port, w, handle;
before(async () => {
  const s = net.createServer().listen(0, '127.0.0.1'); await new Promise((r) => s.once('listening', r)); port = s.address().port; await new Promise((r) => s.close(r));
  app = await startApp(loadConfig({ TRAP_COMPACT: '1', TRAP_PROFILE: 'payments', TRAP_PORTAL: 'app', TRAP_PORT: String(port), DASH_PORT: '0', TRAP_DELAY_MS: '0', TRAP_RATE: '10000', TRAP_BURST: '100000', TRAP_TRUST_PROXY: '1' }), SECRET, { persist: false });
  w = app.world; handle = makeServices(w);
});
after(() => app.close());
const sidOf = (ip) => w.hex(8, 'sid', ip);
function send(label, path, { method = 'GET', ip = IP, token = w.cred(label, sidOf(ip)), headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method, path, agent: false, headers: { host: `${w.hostName(label)}:${port}`, 'x-forwarded-for': ip, ...(token ? { authorization: `Bearer ${token}` } : {}), ...headers } }, (res) => {
      let text = ''; res.on('data', (c) => { text += c; }); res.on('end', () => { let json = null; try { json = JSON.parse(text); } catch { /* a page */ } resolve({ status: res.statusCode, headers: res.headers, text, json }); });
    });
    req.on('error', reject); req.end(body);
  });
}
const ask = (label, path, now = w.epoch) => { const u = new URL(path, 'http://x'), ctx = { host: w.resolve(w.hostName(label)), path: u.pathname, q: u.searchParams, method: 'GET', sid: '0a0b0c0d', auth: true, requestId: 'R', now, reveals: [], body: '' }, out = handle(ctx); return { ...out, json: /json/.test(out.type) ? JSON.parse(out.body) : null }; };

test('no text can keep the pattern check busy', () => {
  for (const body of ['{{'.repeat(8000) + '('.repeat(16000), `<img ${'on'.repeat(20000)}`, '<!DOCTYPE '.repeat(5000), `#{${'#{'.repeat(20000)}`, '${ 1 '.repeat(10000), "' or ".repeat(9000), ' '.repeat(60000), `a=${'1'.repeat(60000)}`]) {
    const t = process.hrtime.bigint(); techniquesOf({ method: 'POST', path: '/', query: `?q=${body}`, body, ua: '' });
    assert.ok(Number(process.hrtime.bigint() - t) / 1e6 < 250, body.slice(0, 20));
  }
  const of = (body) => techniquesOf({ method: 'POST', path: '/', query: '', body, ua: '' });
  assert.ok([...of('{{7*7}}')].includes('Template injection') && [...of('<img src=x onerror=alert(1)>')].includes('Cross-site scripting') && [...of('<!DOCTYPE a SYSTEM "b">')].includes('XML entity injection'));
});

test('a bad address does not end the dashboard', async () => {
  const at = app.dashPort;
  const answer = await new Promise((resolve) => { let t = ''; const c = net.connect(at, '127.0.0.1', () => c.write(`GET //[ HTTP/1.1\r\nHost: localhost:${at}\r\nConnection: close\r\n\r\n`)); c.on('data', (d) => { t += d; }); c.on('close', () => resolve(t)); c.on('error', () => resolve(t)); });
  assert.match(answer, /^HTTP\/1\.1 400/);
});

test('many visitors cannot fill the memory', () => {
  const t = new Telemetry({ dir: null, origins: new Origins() });
  let n = 0;
  for (let s = 0; s < 1500; s++) t.record({ ts: w.epoch + s, sid: s.toString(16).padStart(8, '0'), ip: String(s), ua: '', method: 'GET', host: 'netbox', path: '/api/devices', status: 200, bytes: 1, auth: false, reveals: Array.from({ length: 100 }, () => `x-${n++}`) });
  let held = 0; for (const s of t.sessions.values()) held += s.hosts.size;
  assert.ok(held <= 60000 && held > 30000, `${held} hosts`);
});

test('there is no page 0, and nothing is dated ahead', () => {
  for (const [l, path] of [['www', '/news'], ['api', '/v1/transfers'], ['metrics', '/api/annotations'], ['config', '/v1/kv/'], ['vault-gdn-01', '/v1/audit']]) assert.equal(ask(l, `${path}?page=0`).body, ask(l, `${path}?page=1`).body, l);
});

test('ids of neighbours have nothing in common', () => {
  const repo = /href="(\/[a-z]+\/[a-z-]+)"/.exec(ask('git', '/explore').body)[1], ids = [...ask('git', `${repo}/commits`).body.matchAll(/commit\/([0-9a-f]{40})/g)].map((m) => m[1]);
  assert.equal(new Set(ids.map((i) => i.slice(0, 2))).size > 12, true, ids.map((i) => i.slice(0, 6)).join(' '));
  for (let n = 0; n < 3000; n += 7) assert.equal(w.openId(w.sealId(n, 'a', 'b'), 'a', 'b'), n);
  assert.equal(w.openId('0'.repeat(40), 'a', 'b'), null);
});

test('the repository that the website names is there', async () => {
  const cfg = (await send('www', '/.git/config', { token: null })).text, [, token] = /deploy:([^@]+)@/.exec(cfg), basic = { authorization: `Basic ${Buffer.from(`deploy:${token}`).toString('base64')}` };
  const refs = '/web/portal.git/info/refs?service=git-upload-pack', first = await send('git', refs, { token: null });
  assert.equal(first.status, 401); assert.match(first.headers['www-authenticate'], /^Basic /);
  assert.equal((await send('git', refs, { token: null, headers: basic })).status, 403);
  assert.equal((await send('git', '/web/nothing.git/info/refs', { token: null, headers: basic })).status, 404);
  assert.match((await send('git', '/explore', { token: null, headers: basic })).text, /web\/portal/);
  assert.equal((await send('git', '/web/portal/raw/README.md', { token: null, headers: basic })).status, 200);
});

test('a group and its members agree, on every directory of a part', () => {
  const { items } = ask('sso', '/api/groups').json;
  for (const g of items) {
    const list = []; for (let next = g.href; next;) { const { json } = ask('sso', next); list.push(...json.members.map((m) => m.id)); next = json.next; }
    assert.equal(list.length, g.members, g.name);
    for (const id of list.slice(0, 12)) assert.ok(ask('sso', `/api/users/${id}`).json.groups.includes(g.name), `${g.name} ${id}`);
    assert.equal(ask('idp-gdn-01', g.href).json.total, g.members); assert.equal(ask('idp-ham-01', g.href).json.total, g.members);
  }
  assert.ok(items.find((g) => g.name === 'domain-admins').members < 30);
  const { mailbox, ...a } = ask('sso', '/api/users/17').json; assert.deepEqual(ask('idp-ham-01', '/api/users/17').json, { ...a, mailbox });
});

test('machines that do the same work show the same', () => {
  const same = [['api', 'api-gdn-01', '/v1/transfers/150000'], ['api', 'api-ham-01', '/v1/transfers/284000'], ['netbox', 'net-gdn-01', '/api/devices/12'], ['pay', 'pay-gdn-01', '/v1/payouts/50'], ['mail', 'mail-gdn-01', '/api/mailboxes/7']];
  for (const [a, b, path] of same) assert.deepEqual(ask(a, path).json, ask(b, path).json, `${a} ${b}`);
  for (let id = 280000; id < 280400; id++) { const t = ask('api', `/v1/transfers/${id}`).json; assert.ok(t.status !== 'pending' || t.confirmations === 0); assert.ok(t.status !== 'settled' || t.confirmations === ({ BTC: 3, ETH: 32 }[t.asset] ?? 20)); }
  assert.ok(ask('api', '/v1/transfers/150000').json.status === 'settled');
});

test('an old text says the same on every page and every day', () => {
  const find = (now) => { const out = new Map(); for (let p = 1; p < 40; p++) for (const x of ask('metrics', `/api/annotations?page=${p}`, now).json.items) out.set(x.time, x.text); return out; };
  const a = find(w.epoch), b = find(w.epoch + 3.3 * DAY); let n = 0, leads = 0;
  for (const [t, text] of a) if (b.has(t)) { n++; assert.equal(b.get(t), text); if (/https?:/.test(text)) leads++; }
  assert.ok(n > 300 && leads > 10, `${n} ${leads}`);
});

test('robots, methods and refusals are not the same everywhere', async () => {
  const hosts = ['www', 'api', 'git', 'ci', 'metrics', 'config', 'sso', 'mail', 'pay', 'vpn', 'db', 'vault-gdn-01', 'app-gdn-01', 'db-nordavik-01'], seen = { robots: new Set(), put: new Set(), options: new Set(), post: new Set() };
  for (const l of hosts) {
    const strip = (r) => `${r.status} ${r.headers.allow} ${r.text.replace(/[0-9a-f-]{36}/g, 'ID').replaceAll(l, 'HOST')}`;
    seen.robots.add(strip(await send(l, '/robots.txt', { token: null }))); seen.put.add(strip(await send(l, '/', { method: 'PUT', token: null }))); seen.options.add(strip(await send(l, '/', { method: 'OPTIONS', token: null }))); seen.post.add(strip(await send(l, '/', { method: 'POST', token: null })));
  }
  for (const [k, s] of Object.entries(seen)) assert.ok(s.size >= 4, `${k}: ${[...s].join(' | ')}`);
  const site = await send('www', '/', { method: 'PUT', token: null }); assert.equal(site.status, 405); assert.match(site.headers['content-type'], /html/);
  assert.equal((await send('db', '/api/databases', { method: 'DELETE', token: null })).status, 401);
  assert.equal((await send('db', '/api/databases', { method: 'DELETE' })).status, 405);
  assert.equal((await send('sw-gdn-01', '/', { method: 'OPTIONS', token: null })).status, 403);
  // The website invites crawlers in and names its sitemap; the systems behind it keep them out.
  assert.match((await send('www', '/robots.txt', { token: null })).text, /Allow: \//);
  assert.match((await send('www', '/robots.txt', { token: null })).text, /Sitemap: /);
  for (const l of ['api', 'git', 'ci', 'metrics', 'config', 'sso', 'mail', 'pay', 'vpn', 'db']) {
    const r = await send(l, '/robots.txt', { token: null });
    if (r.status === 200) assert.match(r.text, /Disallow: \//, l);
  }
});

test('a system has one version, wherever it says it', () => {
  let n = 0;
  for (const m of w.compact.machines('netbox').filter((d) => !['sw', 'ap', 'prn'].includes(d.role))) {
    const said = new Set(), of = (path, pick) => { const r = ask(m.name, path); if (r.status === 200 && r.json) said.add(pick(r.json)); };
    of('/version', (j) => j.version); of('/info', (j) => j.build?.version); of('/package.json', (j) => j.version);
    if (m.role === 'api') of('/v1/status', (j) => j.version); if (m.role === 'git') of('/api/v4/version', (j) => j.version); if (m.role === 'metrics') of('/api/health', (j) => j.version); if (m.role === 'app') of('/api/status', (j) => j.version);
    assert.ok(said.size <= 1, `${m.name}: ${[...said]}`); n += said.size;
    if (m.role === 'api') assert.equal(ask(m.name, '/actuator/env').status === 200, !w.tokens.node(m.name));
  }
  assert.ok(n > 50);
});

test('what is called a database is one', () => {
  for (const b of ask('db', '/api/databases').json.items) assert.match(ask('db', b.href).json.primary, /^db-/);
  const l = w.compact.machines('netbox').map((d) => d.name).find((x) => ask(x, '/health').status === 200);
  assert.match(ask(l, '/health').json.checks.find((c) => c.name === 'database').host, /^db-/);
});

test('customers do not have the mailboxes of the staff', () => {
  assert.ok(!ask('www', '/invoices/48213').body.includes(`@${w.base}`));
  const rows = []; for (const l of ['db', 'db-gdn-01', 'db-ham-01', 'db-rtm-01']) for (const b of ask(l, '/api/databases').json.items) for (const t of ask(l, b.href).json.tables) if (t.name === 'customers') rows.push(...ask(l, t.href).json.items);
  assert.ok(rows.length > 20 && rows.every((r) => !r.email.includes(w.base)));
});

test('a guest token ends when it says, and others do not', () => {
  const sid = sidOf(IP), t0 = w.epoch + 5 * DAY, t = w.tokens.guest('api', sid, t0);
  assert.equal(w.checkCred('api', t, t0 + 60e3), sid); assert.equal(w.checkCred('api', t, t0 + 0.95 * DAY), sid); assert.equal(w.checkCred('api', t, t0 + 1.1 * DAY), null);
  assert.notEqual(t, w.tokens.guest('api', sid, t0 + DAY / 2));
  for (let i = 0; i < 300; i++) assert.equal(w.checkCred('api', w.cred('api', sid, i), t0 + 90 * DAY), sid);
  // Long past: the count of quarters comes round after 0x8000 of them, and must not wake it up.
  const ROUND = 0x8000 * 900000;
  for (const d of [ROUND, ROUND + 60e3, ROUND + 0.5 * DAY, 2 * ROUND + 60e3, 700 * DAY]) assert.equal(w.checkCred('api', t, t0 + d), null, `${d / DAY} days`);
  // Made in the last quarter before the count comes round, it still holds across it.
  const late = (Math.ceil(t0 / ROUND) * ROUND) - 900000, g = w.tokens.guest('api', sid, late);
  assert.equal(w.checkCred('api', g, late + 0.5 * DAY), sid); assert.equal(w.checkCred('api', g, late + 1.1 * DAY), null);
});

test('GraphQL is asked by POST, and tells its type without its schema', async () => {
  const post = (query) => send('www', '/graphql', { method: 'POST', token: null, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ query }) });
  assert.equal((await post('{__typename}')).text.includes('__schema'), false); assert.equal((await post('{__typename}')).json.data.__typename, 'Query');
  assert.ok((await post('{__schema{types{name}}}')).json.data.__schema); assert.equal((await post('{me{id}}')).json.errors[0].message, 'Not signed in');
});

test('a token on the wrong host, or sent another way, still names its visitor', async () => {
  const owner = sidOf('10.2.0.8'), other = '10.2.0.9', token = w.cred('git', owner);
  await send('git', '/', { ip: '10.2.0.8' });
  assert.equal((await send('db', '/api/databases', { ip: other, token })).status, 401);
  assert.ok(app.telemetry.detail(sidOf(other)).linked.some((s) => s.sid === owner));
  assert.equal((await send('git', '/explore', { ip: other, token: null, headers: { authorization: token } })).status, 200);
  assert.equal((await send('git', `/explore?access_token=${token}`, { ip: other, token: null })).status, 200);
});

test('builds of different jobs come at different times, and packages hardly change', () => {
  const jobs = ask('ci', '/api/json').json.jobs.map((j) => j.name), last = (now) => Object.fromEntries(ask('ci', '/api/json', now).json.jobs.map((j) => [j.name, j.lastBuild])), steps = new Set();
  for (let h = 1, was = last(w.epoch); h <= 960; h++) /* the first days are holidays */ { const now = last(w.epoch + h * DAY / 24); for (const j of jobs) if (now[j] !== was[j]) { steps.add(h % 24); const at = Date.parse(ask('ci', `/job/${j}/${now[j]}/api/json`, w.epoch + h * DAY / 24).json.timestamp); assert.ok(w.epoch + h * DAY / 24 - at <= DAY / 24, j); } was = now; }
  assert.ok(steps.size > 6, [...steps].join());
  const n = last(w.epoch)[jobs[0]], packs = new Set(Array.from({ length: Math.min(12, n) }, (_, i) => ask('ci', `/job/${jobs[0]}/${n - i}/consoleText`).body.split('\n').slice(4, 6).map((l) => l.replace(/^\[[\d:]+\] /, '')).join()));
  assert.equal(packs.size, 1);
});

test('two slashes are not the home page, and the directory describes itself', async () => {
  assert.equal((await send('www', '//nothing/here', { token: null })).status, 404);
  const d = ask('sso', '/.well-known/openid-configuration').json; assert.ok(d.response_types_supported.length);
  const { keys } = ask('sso', new URL(d.jwks_uri).pathname).json; assert.equal(createPublicKey({ key: keys[0], format: 'jwk' }).asymmetricKeyType, 'ed25519');
  assert.equal(ask('www', '/assets/vendor/jquery-1.12.4.min.js').status, 404); assert.ok(!ask('www', '/assets/').body.includes('vendor'));
});

test('an attack that was blocked is blocked again', () => {
  const f = new Firewall({ world: w, on: true }), at = (ts, techniques) => f.blocks({ sid: 'a', label: 'db', techniques, ts });
  assert.ok(at(1e6, ['SQL injection'])); assert.ok(at(1e6 + 130e3, ['SQL injection'])); assert.ok(!at(1e6 + 130e3, [])); assert.ok(!at(1e6 + 130e3, ['Path traversal']));
});

// ---- the second audit
test('a flood is counted, not written down, and one address leaves room for others', async () => {
  const s = net.createServer().listen(0, '127.0.0.1'); await new Promise((r) => s.once('listening', r)); const p = s.address().port; await new Promise((r) => s.close(r));
  const { mkdtemp, readdir, readFile } = await import('node:fs/promises'), { tmpdir } = await import('node:os'), dir = await mkdtemp(`${tmpdir()}/trapman-flood-`);
  const a = await startApp(loadConfig({ TRAP_COMPACT: '1', TRAP_CAPTURE: '1', TRAP_DATA_DIR: dir, TRAP_PORT: String(p), DASH_PORT: '0', TRAP_DELAY_MS: '250', TRAP_RATE: '1', TRAP_BURST: '10', TRAP_TRUST_PROXY: '1', TRAP_MAX_ACTIVE: '50' }), SECRET);
  const ask = (ip, body) => new Promise((resolve) => { const r = http.request({ host: '127.0.0.1', port: p, method: 'POST', path: '/login', agent: false, headers: { host: a.world.hostName('www'), 'x-forwarded-for': ip } }, (res) => { res.resume(); res.on('end', () => resolve(res.statusCode)); }); r.on('error', (e) => resolve(e.code)); r.end(body); });
  const start = performance.now(), flood = Promise.all(Array.from({ length: 110 }, () => ask('10.3.0.1', '\0'.repeat(8192)))), other = await ask('10.3.0.2', 'x=1'), codes = await flood;
  for (let i = 0; i < 40; i++) await ask('10.3.0.1', '');
  // One more is let through for every second this takes, so a slow machine gets a higher limit.
  const late = Math.floor((performance.now() - start) / 1000);
  await a.close();
  assert.equal(other, 401); assert.ok(codes.filter((c) => c === 429).length > 80 - late);
  const lines = async (f) => (await readFile(f, 'utf8')).trim().split('\n'), events = (await lines(`${dir}/events.jsonl`)).filter((l) => l.includes('10.3.0.1')), days = await readdir(`${dir}/capture`), full = (await Promise.all(days.map((d) => lines(`${dir}/capture/${d}`)))).flat().filter((l) => l.includes('"sid"'));
  assert.ok(events.length < 45 + late, `${events.length} lines in ${late} s`); assert.ok(full.length < 16 + late && full.every((l) => l.length < 12000), `${full.length} full lines in ${late} s`);
});

test('words that visitors choose cannot fill the memory', () => {
  const t = new Telemetry({ dir: null, origins: new Origins() }); let n = 0;
  for (let s = 0; s < 2500; s++) for (let q = 0; q < 12; q++) t.record({ ts: w.epoch + s * 100 + q, sid: s.toString(16).padStart(8, '0'), ip: String(s), ua: '', method: 'GET', host: 'www', path: `/word${(n++).toString(36).replace(/\d/g, 'q')}/x${n.toString(36).replace(/\d/g, 'z')}`, status: 404, bytes: 1, auth: false, fp: `f${n}` });
  let kept = 0; for (const s of t.sessions.values()) kept += s.marks.size + s.traits.size + s.traces.size + s.prints.size;
  assert.ok(kept <= 100000 && kept > 5000, `${kept}`);
});

test('a repository is a program of its own, and each commit fits its title and its file', () => {
  const repos = [...ask('git', '/explore').body.matchAll(/href="(\/[a-z]+\/[a-z-]+)"/g)].map((m) => m[1]), kinds = new Set(), sources = new Set(); let checked = 0;
  for (const repo of repos) {
    const raw = (f) => ask('git', `${repo}/raw/${f}`), files = [...ask('git', repo).body.matchAll(/raw\/([^"]+)"/g)].map((m) => m[1]);
    kinds.add(files.filter((f) => !f.includes(repo.split('/')[2])).join()); for (const f of files) assert.equal(raw(f).status, 200, `${repo} ${f}`);
    for (const f of files) for (const [, to] of raw(f).body.matchAll(/from '\.\/([\w.]+)'/g)) assert.ok(files.some((x) => x.replace(/^.*\//, '').replace(/\.\w+$/, '') === to.replace(/\.js$/, '')), `${repo} ${f} needs ${to}`);
    assert.ok(files.includes('deploy/push.sh')); sources.add(files.filter((f) => /\.(js|py|go|ts|sh|tf)$/.test(f) && f !== 'deploy/push.sh').map((f) => raw(f).body).join(''));
    // Taken back one by one, from the files of today, the changes end at the first commit.
    const now = new Map(files.map((f) => [f, raw(f).body.split('\n')])), taken = [], authors = new Set(), all = [];
    for (let page = 1, more = true; more; page++) { const { body } = ask('git', `${repo}/commits?page=${page}`); all.push(...body.matchAll(/commit\/([0-9a-f]{40})">([^<]+)<\/a> ([\w.-]+) ([\d-]{10})/g)); more = body.includes(`page=${page + 1}`); }
    for (const [i, [, id, title, who]] of all.entries()) {
      const c = ask('git', `${repo}/commit/${id}`).body.replace(/&#(\d+);/g, (_, n) => String.fromCharCode(n)); authors.add(who); checked++;
      if (i === all.length - 1) { assert.equal(title, 'Initial commit'); const listed = new Map([...c.matchAll(/^ (\S+) +\| +(\d+) /gm)].map((m) => [m[1], Number(m[2])])); assert.deepEqual([...listed.keys()].sort(), [...files, ...taken].sort(), repo); for (const f of files) if (!/README|pipeline|env.example/.test(f)) assert.equal(now.get(f).length - 1, listed.get(f), `${repo} ${f}`); break; }
      const gone = /^--- a\/(.+)\n\+\+\+ \/dev\/null/m.exec(c)?.[1]; if (gone) { assert.ok(!taken.includes(gone) && !files.includes(gone), gone); taken.push(gone); continue; }
      const path = /\+\+\+ b\/(.+)/.exec(c)[1], [, x, xn, y, yn] = /^@@ -(\d+),(\d+) \+(\d+),(\d+) @@/m.exec(c).map(Number), lines = c.split(/^@@.*\n/m)[1].split('\n').slice(0, 60), hunk = []; let left = xn, right = yn;
      for (const l of lines) { if (!left && !right) break; hunk.push(l); if (l[0] !== '+') left--; if (l[0] !== '-') right--; }
      assert.equal(x, y); const text = now.get(path), is = hunk.filter((l) => l[0] !== '-').map((l) => l.slice(1)), was = hunk.filter((l) => l[0] !== '+').map((l) => l.slice(1));
      assert.deepEqual(text.slice(y - 1, y - 1 + yn), is, `${repo} ${path} ${title}`); text.splice(y - 1, yn, ...was);
      const number = /(?:to|->) (\d+)$/.exec(title.replace('&#62;', '>'))?.[1]; if (number) assert.ok(is.some((l) => l.includes(number)), title);
    }
    assert.ok(authors.size <= 8, `${repo}: ${authors.size} authors`);
  }
  assert.ok(kinds.size >= 4, `${kinds.size} kinds`); assert.equal(sources.size, repos.length); assert.ok(checked > 50);
});

test('names, salaries and payslips belong to people', () => {
  const first = Array.from({ length: 400 }, (_, i) => w.vary.member('sso', i + 1).name.split(' ')[0]); let same = 0;
  for (let i = 0; i < 340; i++) if (first[i] === first[i + 60]) same++;
  assert.ok(same < 30, `${same}`);
  const pay = new Set(); for (const m of w.compact.machines('db').filter((d) => d.role === 'db')) for (const b of ask(m.name, '/api/databases').json.items) for (const t of ask(m.name, b.href).json.tables) if (t.name === 'employees') pay.add(ask(m.name, t.href).json.items[16].salary_eur);
  assert.equal(pay.size, 1);
  const vault = w.compact.machines('db').map((d) => d.name).find((l) => l.startsWith('vault-') && w.theme(l) === 'payroll'), heads = w.heads(vault), a = ask(vault, '/v1/payslips/17').json, b = Array.from({ length: heads - 16 }, (_, i) => ask(vault, `/v1/payslips/${18 + i}`).json).find((x) => x.account === a.account && x.employee === a.employee);
  assert.ok(a.employee === b.employee && a.account === b.account && a.period < b.period && Math.abs(a.gross_eur - b.gross_eur) < 500);
});

test('storage: sizes are right, runs count up, and an export knows nothing newer', () => {
  const bucket = /<Name>([^<]+)/.exec(ask('store', '/').body)[1], items = [...ask('store', `/${bucket}`).body.matchAll(/<Key>([^<]+)<\/Key><Size>(\d+)/g)]; let runs = [], n = 0;
  for (const [, key, size] of items) {
    const f = ask('store', `/${bucket}/${key}`); if (f.status !== 200) continue;
    assert.equal(Buffer.byteLength(f.body), Number(size), key); n++;
    if (key.endsWith('manifest.json')) runs.push(f.json.run);
    if (key.endsWith('export.csv')) for (const [, id] of f.body.matchAll(/PX(\d{6})/g)) assert.ok(ask('api', `/v1/transfers/${id}`).json.updated_at.slice(0, 10) <= new Date(Date.parse(key.slice(7, 17)) + 6 * DAY).toISOString().slice(0, 10), `${key} ${id}`);
  }
  assert.ok(n > 10); assert.deepEqual(runs, runs.map((_, i) => runs[0] + i)); assert.ok(runs[0] > 0);
});

test('a primary has its database, and shows what the copies show', () => {
  for (const l of ['db', 'db-gdn-01', 'db-ham-01', 'db-nordavik-01']) for (const b of ask(l, '/api/databases').json.items) {
    const d = ask(l, b.href).json, p = ask(d.primary.split('.')[0], b.href); assert.equal(p.status, 200); assert.deepEqual(p.json, d);
    assert.deepEqual(ask(l, d.tables[0].href).json, ask(d.primary.split('.')[0], d.tables[0].href).json);
  }
});

test('mail: a message leads back to one of the same sender, in working hours', () => {
  let n = 0, night = 0, all = 0; const towns = new Map();
  for (let box = 1; box < 25; box++) for (const m of ask('mail', `/api/mailboxes/${box}`).json.items) {
    const d = new Date(m.date); all++; if (d.getUTCHours() < 5 || [0, 6].includes(d.getUTCDay())) night++;
    const { body, from } = ask('mail', m.href).json, back = /(?:message of|sent on|mail of) (\d+ [A-Z][a-z]+)/.exec(body)?.[1]; towns.set(from, new Set([...towns.get(from) ?? [], body.trim().split(', ').at(-1)]));
    if (back) { n++; let o = ask('mail', ask('mail', m.href).json.thread).json; o = ask('mail', o.thread).json; assert.equal(o.from, from); assert.ok(o.date < m.date); const at = new Date(o.date); assert.equal(back, `${at.getUTCDate()} ${at.toLocaleString('en', { month: 'long', timeZone: 'UTC' })}`); }
  }
  assert.ok(n > 10 && night < all * 0.12, `${n} ${night} of ${all}`); for (const t of towns.values()) assert.equal(t.size, 1);
});

test('a build log fits the record of the build', () => {
  const { jobs } = ask('ci', '/api/json').json, ends = new Set();
  for (const j of jobs.slice(0, 5)) for (let k = 0; k < 8; k++) {
    const b = ask('ci', `/job/${j.name}/${j.lastBuild - k}/api/json`).json, log = [...ask('ci', `/job/${j.name}/${j.lastBuild - k}/consoleText`).body.matchAll(/\[(\d\d):(\d\d):(\d\d)\]/g)].map((m) => m[1] * 3600 + m[2] * 60 + Number(m[3])), start = (Date.parse(b.timestamp) / 1000) % 86400;
    for (const t of log) assert.ok((t - start + 86400) % 86400 <= b.duration / 1000 + 1); ends.add(log[0] % 60);
  }
  assert.ok(ends.size > 15);
});

test('payouts, searches and lists go on to their end', async () => {
  const now = w.epoch + 60 * DAY, list = ask('pay', '/v1/payouts?page=600', now).json.items; assert.ok(list.filter((p) => p.state === 'paid').length > 15);
  const paid = list.find((p) => p.state === 'paid'); assert.equal((await send('pay', `/v1/payouts/${paid.id}/approve`, { method: 'POST' })).json.error, 'already_paid');
  assert.ok(Date.parse(ask('mail', '/api/search?q=invoice', now).json.items[0].date) > now - 20 * DAY);
  const t = ask('api', '/v1/transfers').json, last = Math.ceil(t.total / 15); assert.ok(ask('api', `/v1/transfers?page=${last - 1}`).json.next); const end = ask('api', `/v1/transfers?page=${last}`).json; assert.ok(!end.next && end.items.at(-1).id === 100000);
});

test('guessed paths: no strings of words, and no file of all companies', () => {
  const words = ['account', 'backup', 'admin', 'users', 'files']; for (const a of words) for (const b of words) for (const l of ['git', 'ci', 'db', 'git-gdn-01']) assert.notEqual(ask(l, `/${a}/${b}`).status, 301);
  assert.equal(w.compact.machines('db-nordavik-01').some((m) => ask(m.name, '/handover/banking.csv').status === 200), false);
});

test('a token in any place names its visitor, also on a host that is not there', async () => {
  const cases = [['10.2.1.1', 'nowhere', '/', (t) => ({ authorization: `Bearer ${t}` })], ['10.2.1.2', 'www', '/robots.txt', (t) => ({ 'x-anything': `"${t}"` })], ['10.2.1.3', 'db', '/', (t) => ({ apikey: t, 'x-api-key': 'junk' })], ['10.2.1.4', 'db', '/', (t) => ({ authorization: `AWS4-HMAC-SHA256 Credential=${t}/20270101/eu/s3` })]];
  const owner = sidOf('10.2.1.9'); await send('www', '/', { ip: '10.2.1.9', token: null });
  for (const [ip, label, path, headers] of cases) for (const from of ['git', 'sso', 'vault-gdn-01', 'pay']) { await send(label, path, { ip, token: null, headers: headers(w.cred(from, owner)) }); assert.ok(app.telemetry.detail(sidOf(ip)).linked.some((s) => s.sid === owner), `${ip} ${from}`); app.telemetry.sessions.get(sidOf(ip)).links.clear(); }
});

test('GraphQL reads the question', () => {
  const q = (s) => ask('www', `/graphql?query=${encodeURIComponent(s)}`);
  assert.equal(q('{__type(name:"Nope"){name}}').json.data.__type, null); assert.equal(q('{__type(name:"Invoice"){name}}').json.data.__type.name, 'Invoice'); assert.match(q('{{{{').json.errors[0].message, /^Syntax Error/); assert.equal(q('{me{id}}').json.errors[0].message, 'Not signed in');
});

test('the log is readable by its owner only, also one from an older version', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'traphouse-')), file = join(dir, 'events.jsonl'), mode = async () => (await stat(file)).mode & 0o777, posix = process.platform !== 'win32';
  const t = new Telemetry({ dir, maxLogBytes: 1e6, origins: new Origins() }), line = { ts: 1, sid: 'a', ip: '10.2.3.1', ua: '', method: 'GET', host: 'www', path: '/', status: 200, bytes: 1 };
  await t.load(); t.record(line); await t.writing;
  if (posix) assert.equal(await mode(), 0o600);
  await chmod(file, 0o644);
  const next = new Telemetry({ dir, maxLogBytes: 1e6, origins: new Origins() });
  await next.load(); next.record(line); await next.writing;
  if (posix) assert.equal(await mode(), 0o600);
  assert.equal(next.sessions.size, 1);
});
