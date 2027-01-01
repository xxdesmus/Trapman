// The third audit: the settings of a live server, all together, and what two readers found.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { loadConfig } from '../src/config.js';
import { startApp } from '../src/app.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { makeServices } from '../src/services.js';
import { Adapt } from '../src/adapt.js';
import { Telemetry } from '../src/telemetry.js';
import { Origins } from '../src/origin.js';
import { AFFAIRS } from '../src/letters.js';

const DAY = 86400e3, LIVE = { TRAP_COMPACT: '1', TRAP_ADAPT: '1', TRAP_FIREWALL: '1', TRAP_PROFILE: 'payments', TRAP_PORTAL: 'app', TRAP_COMPANY: 'Larkmoor Pay' };
const START = { www: '/', api: '/v1/transfers', git: '/explore', ci: '/api/json', store: '/', metrics: '/api/annotations', config: '/v1/kv/', vault: '/v1/audit', net: '/api/devices', netbox: '/api/devices', sso: '/api/service-accounts', idp: '/api/service-accounts', mail: '/api/mailboxes/1', pay: '/v1/payouts', vpn: '/api/profiles', db: '/api/databases', app: '/api/upstreams' };
function make(secret = 'review-review-review-review-review-1', pins = false) {
  const w = makeWorld(makeSeed(secret), loadConfig(LIVE)), adapt = new Adapt({ world: w, on: pins }), handle = makeServices(w, adapt);
  const ask = (label, path, now = w.epoch) => { const u = new URL(path, 'http://x'), ctx = { host: w.resolve(w.hostName(label)), path: u.pathname, q: u.searchParams, method: 'GET', sid: '0a0b0c0d', auth: true, requestId: 'x', now, reveals: [] }; adapt.enter(label, now, false); const out = adapt.during(now, () => handle(ctx)); let json = null; try { json = JSON.parse(out.body); } catch { /* a page */ } return { ...out, json, reveals: ctx.reveals }; };
  return { w, adapt, ask };
}
const { w, ask } = make();
let app, port;
before(async () => {
  const s = net.createServer().listen(0, '127.0.0.1'); await new Promise((r) => s.once('listening', r)); port = s.address().port; await new Promise((r) => s.close(r));
  app = await startApp(loadConfig({ ...LIVE, TRAP_PORT: String(port), DASH_PORT: '0', TRAP_DELAY_MS: '0', TRAP_RATE: '1', TRAP_BURST: '200', TRAP_TRUST_PROXY: '1' }), 'review-review-review-review-review-1', { persist: false });
});
after(() => app.close());
const sidOf = (ip) => app.world.hex(8, 'sid', ip);
const send = (label, path, { method = 'GET', ip, headers = {}, body } = {}) => new Promise((resolve, reject) => { const req = http.request({ host: '127.0.0.1', port, method, path, agent: false, headers: { host: `${app.world.hostName(label)}:${port}`, 'x-forwarded-for': ip, ...headers } }, (res) => { res.resume(); res.on('end', () => resolve(res.statusCode)); }); req.on('error', reject); req.end(body); });

test('whatever visitors go after, each host that is named is there and answers', () => {
  for (const role of ['www', 'portal', 'sso', 'netbox', 'api', 'vault', 'db', 'pay', 'nonsense', null]) for (const theme of ['cards', null]) {
    const m = make('review-review-review-review-review-2'), queue = ['git', 'ci', 'mail', 'db', 'store', 'sso', 'config', 'www'], seen = new Set(queue);
    m.adapt.lean = () => ({ role, theme }); m.w.hooks.lean = () => ({ role, theme });
    for (let i = 0; i < queue.length && i < 45; i++) {
      const label = queue[i], host = m.w.resolve(m.w.hostName(label)); assert.ok(host, `${role}: ${label}`);
      const out = m.ask(label, START[host.role === 'portal' ? 'www' : host.role] ?? '/'); assert.ok(out.status < 500, `${role}: ${label} ${out.status}`);
      for (const r of out.reveals) { assert.doesNotMatch(r.label, /NaN|undefined|null/); if (!seen.has(r.label)) { seen.add(r.label); queue.push(r.label); } }
    }
    assert.ok(m.w.resolve(m.w.hostName(m.w.freshHost(3, { role, theme }))));
  }
});

test('a page that was read stays as it was, whoever comes later', () => {
  const m = make('review-review-review-review-review-3', true), written = []; m.adapt.write = (l) => written.push(l);
  const pages = [['idp-gdn-01', '/api/service-accounts'], ['net-gdn-01', '/api/segments'], ['pay-gdn-01', '/v1/payouts/3'], ['pay-gdn-01', '/v1/payouts/4'], ['pay-gdn-01', '/v1/payouts/5'], ['mail-gdn-01', '/api/messages/2-20']];
  for (const l of m.w.compact.machines('db').filter((d) => d.role === 'db').slice(0, 4)) for (const b of m.ask(l.name, '/api/databases').json.items.slice(0, 3)) pages.push([l.name, b.href]);
  const old = pages.map(([l, p]) => m.ask(l, p).body);
  m.adapt.lean = () => ({ role: 'vault', theme: 'cards' });
  for (const l of ['sso', 'netbox', 'pay', 'mail', 'db', ...m.w.compact.machines('db').map((d) => d.name)]) m.adapt.enter(l, m.w.epoch + 1000);
  assert.deepEqual(pages.map(([l, p]) => m.ask(l, p).body), old);
  // The same after a restart, from the lines of the log.
  const again = make('review-review-review-review-review-3', true); for (const l of written) again.adapt.restore(JSON.parse(JSON.stringify(l)));
  assert.deepEqual(pages.map(([l, p]) => again.ask(l, p).body), old);
});

test('no question can keep the server busy', () => {
  const many = (s, n = 60000) => s.repeat(Math.ceil(n / s.length)).slice(0, n);
  const asks = [`query${many(' ')}`, `query${many('a')}`, `query a${many(' ')}`, `${many(' ')}{`, many('{ '), many('__type ( '), `{__type(name:${many(' ')}`, many('"'), `{ ${many(' ')}`, many('query ')];
  for (const s of asks) for (const [label, path, type] of [['www', '/graphql', 'application/json'], ['www', '/graphql', 'application/graphql'], ['www', '/login', 'application/x-www-form-urlencoded'], ['api', '/v1/access-requests', 'application/json']]) {
    const body = type === 'application/json' ? JSON.stringify({ query: s, email: s }) : s, u = new URLSearchParams({ query: s, q: s, email: s, token: s, id: s }), t = process.hrtime.bigint();
    makeServicesOnce({ host: w.resolve(w.hostName(label)), path, q: type === 'application/json' ? new URLSearchParams() : u, method: 'POST', sid: '0a0b0c0d', auth: true, requestId: 'x', now: w.epoch, reveals: [], body, type });
    assert.ok(Number(process.hrtime.bigint() - t) / 1e6 < 150, `${path} ${type} ${s.slice(0, 12)}`);
  }
});
const makeServicesOnce = makeServices(w);

test('visitors who open thousands of hosts do not blind the statistics', () => {
  const t = new Telemetry({ dir: null, origins: new Origins() }), hit = (sid, host, ts, more) => t.record({ ts, sid, ip: sid, ua: '', method: 'GET', host, path: '/', status: 200, bytes: 1, auth: false, ...more });
  for (let s = 0; s < 22; s++) for (let i = 0; i < 3000; i++) hit(s.toString(16).padStart(8, '0'), `app-gdn-${s * 3000 + i}`, w.epoch + s * 3000 + i);
  for (let i = 0; i < 3; i++) hit('ffffffff', `db-gdn-${i}`, w.epoch + 1e6 + i, { auth: true, canary_action: 'used', canary_valid: true });
  const of = (sid) => t.overview().sessions.find((s) => s.sid === sid);
  assert.equal(of('ffffffff').visited, 3); assert.equal(of('ffffffff').taken, 3); assert.equal(of('ffffffff').opened, 3); assert.equal(of('00000000').visited, 3000);
});

test('a token of somebody else is found next to one of your own, and in every place', async () => {
  const owner = sidOf('10.9.0.1'), theirs = app.world.cred('git', owner); await send('www', '/', { ip: '10.9.0.1' });
  const cases = [(own) => ['www', '/graphql', { method: 'POST', body: `${own} ${theirs}` }], (own) => ['git', `/explore?x=${theirs}`, { headers: { authorization: `Bearer ${own}` } }], () => ['www', `/${theirs}`, {}], () => ['www', '/', { headers: { cookie: `a=${theirs}` } }], () => ['www', '/graphql', { method: 'POST', body: `${'x '.repeat(9000)}${theirs}` }]];
  for (const [i, make] of cases.entries()) { const ip = `10.9.1.${i + 1}`, [label, path, more] = make(app.world.cred('git', sidOf(ip))); await send(label, path, { ip, ...more }); assert.ok(app.telemetry.detail(sidOf(ip)).linked.some((s) => s.sid === owner), `case ${i}`); assert.ok(!app.telemetry.sessions.get(sidOf(ip)).links.has(sidOf(ip))); }
});

test('of a flood each request is counted, also when the visitor leaves', async () => {
  const ip = '10.9.2.1'; for (let k = 0; k < 20; k++) await Promise.all(Array.from({ length: 20 }, () => send('www', '/', { ip })));
  app.flush(); const s = app.telemetry.sessions.get(sidOf(ip)); assert.equal(s.requests, 400); assert.ok(s.limited > 150);
});

test('a search in the mail stays quick, and each hit has the word', () => {
  for (const day of [0, 400]) for (const word of ['invoice', 'server', 'contract', 'token']) {
    const t = process.cpuUsage(), items = []; for (let p = `/api/search?q=${word}`; p;) { const { json } = ask('mail', p, w.epoch + day * DAY); items.push(...json.items); p = json.next; }
    const { user, system } = process.cpuUsage(t); assert.ok((user + system) / 1000 < 1500, `${(user + system) / 1000} ms`); assert.ok(items.length > 5, `${word} ${items.length}`); assert.equal(new Set(items.map((m) => m.id)).size, items.length); assert.deepEqual(items.map((m) => m.date), items.map((m) => m.date).sort().reverse());
    for (const m of items) { const { json } = ask('mail', m.href, w.epoch + day * DAY); assert.ok(`${json.subject}\n${json.body}`.toLowerCase().includes(word), m.id); }
  }
  assert.equal(ask('mail', '/api/search?q=xyzzy').json.total, 0);
});

test('a message is in both mailboxes, fits its subject, and answers go back and forth', () => {
  const owners = new Map(); for (let p = '/api/mailboxes'; p;) { const { json } = ask('mail', p); for (const x of json.items) owners.set(x.owner, x); p = json.next; }
  const all = (id) => { const l = []; for (let p = `/api/mailboxes/${id}`; p;) { const { json } = ask('mail', p); l.push(...json.items); p = json.next; } return l; };
  const items = all(3), me = [...owners.values()][2].owner; let own = 0, others = 0;
  assert.equal(items.length, owners.get(me).messages); assert.deepEqual(items.map((m) => m.date), items.map((m) => m.date).sort().reverse());
  for (const m of items) {
    assert.ok([m.from, m.to].includes(me)); if (m.from === me) own++; const { json } = ask('mail', m.href); assert.ok(!/undefined|\{\w+\}|on on |message \d/.test(json.body), json.body);
    if (json.thread) { const up = ask('mail', json.thread).json; assert.equal(up.subject.replace('Re: ', ''), json.subject.replace('Re: ', '')); assert.ok(up.date < json.date && up.from === json.to); } else assert.ok(!json.subject.startsWith('Re: '));
  }
  for (const m of items.slice(0, 25)) { const there = all(owners.get(m.from === me ? m.to : m.from).id).find((x) => x.date === m.date && x.from === m.from && x.subject === m.subject); assert.ok(there, m.id); others++; assert.equal(ask('mail', there.href).json.body, ask('mail', m.href).json.body); }
  assert.ok(others === 25 && own > items.length / 5 && own < items.length * 0.8, `${own} of ${items.length}`);
  const later = w.epoch + 100 * DAY; for (const m of items.slice(0, 5)) assert.deepEqual(ask('mail', m.href, later).json, ask('mail', m.href).json);
});

test('what was the last time stays so when it is read later', () => {
  for (const [label, path, key] of [['sso', '/api/users?page=2', 'last_login'], ['netbox', '/api/devices?page=1', 'patched_at'], ['vpn', '/api/profiles?page=1', 'last_used']]) {
    let was = null; for (let day = 0; day < 40; day += 2.3) { const now = w.epoch + day * DAY, items = ask(label, path, now).json.items; items.forEach((x, i) => { assert.ok(!x[key] || Date.parse(x[key]) <= now); if (was && x[key] !== was.items[i][key]) assert.ok(Date.parse(x[key]) > was.now, `${path} ${i}: ${was.items[i][key]} ${x[key]}`); }); was = { now, items }; }
  }
});

test('payouts: no two days alike, quiet holidays, and whoever is paid keeps the account', () => {
  const now = w.epoch + 10 * DAY, days = new Map(), accounts = new Map(), times = new Map(); for (let p = 1; p < 230; p++) for (const x of ask('pay', `/v1/payouts?page=${p}`, now).json.items) { const d = x.created_at.slice(0, 10); days.set(d, (days.get(d) || 0) + 1); times.set(x.beneficiary, (times.get(x.beneficiary) || 0) + 1); if (!accounts.has(x.beneficiary)) accounts.set(x.beneficiary, x.account); assert.equal(accounts.get(x.beneficiary), x.account); }
  const full = [...days].slice(1, -1), work = full.filter(([d]) => ![0, 6].includes(new Date(d).getUTCDay()) && !['2026-12-25', '2027-01-01'].includes(d)).map(([, n]) => n), mean = work.reduce((a, b) => a + b) / work.length;
  assert.ok(new Set(work).size > work.length / 2 && Math.max(...work) > 1.5 * Math.min(...work), work.join()); for (const d of ['2026-12-25', '2027-01-01']) assert.ok((days.get(d) || 0) < mean / 3, `${d} ${days.get(d)}`);
  const most = [...times.values()].sort((a, b) => b - a); assert.ok(most[0] > 8 * most[Math.floor(most.length / 2)], most.slice(0, 9).join());
  const first = (day) => { let low = 100000, high = 1e6; const t = w.epoch - day * DAY; while (low < high) { const mid = Math.ceil((low + high) / 2), x = ask('api', `/v1/transfers/${mid}`); if (x.status === 200 && Date.parse(x.json.updated_at) <= t) low = mid; else high = mid - 1; } return low; };
  assert.ok((first(0) - first(300)) > 1.15 * (first(1200) - first(1500)));
});

test('people come and go, and the list says so', () => {
  const users = (day) => { const l = []; for (let p = '/api/users'; p;) { const { json } = ask('sso', p, w.epoch + day * DAY); l.push(...json.items); p = json.next; } return l; }, a = users(0), b = users(365), off = (l) => l.filter((u) => u.status === 'disabled').length;
  assert.ok(b.length > a.length * 1.05 && b.length < a.length * 1.2, `${a.length} ${b.length}`); assert.ok(off(a) > 5 && off(b) > off(a)); assert.equal(new Set(b.map((u) => u.email)).size, b.length);
  a.forEach((u, i) => assert.equal(u.login, b[i].login)); const last = b.at(-1), now = w.epoch + 365 * DAY; assert.equal(ask('sso', last.href).status, 404); assert.ok(Date.parse(last.last_login) > w.epoch);
  assert.equal(ask('api', `/v1/users/${last.id}`, now).json.email, last.email); assert.equal(ask('mail', `/api/mailboxes/${last.id}`, now).status, 200); assert.equal(ask('mail', `/api/mailboxes/${last.id}`).status, 404);
  const gone = b.find((u, i) => u.status === 'disabled' && a[i]?.status === 'active'); assert.equal(ask('sso', gone.href, now).json.last_login, ask('sso', gone.href, now + 60 * DAY).json.last_login);
});

test('news says something under each headline', () => {
  const texts = new Set(); let n = 0; for (let i = 60; i < 130; i++) { const { body } = ask('www', `/news/${i}`), [, text] = /<\/p><p>(.*?)<\/p>/.exec(body); assert.doesNotMatch(text, /undefined|\{/); texts.add(text.replace(/[A-Z][a-z]+|[\d-]{10}/g, '')); n++; } assert.ok(texts.size > 20, `${texts.size}`);
});

test('dates: buckets before their files, builds after their commits, papers after their payments', () => {
  for (const { name } of w.compact.machines('db').filter((d) => d.role === 'store')) for (const [, b, made] of ask(name, '/').body.matchAll(/<Name>([^<]+)<\/Name><CreationDate>([^<]+)/g)) { const first = /<Key>\d+-([\d-]{10})/.exec(ask(name, `/${b}`).body)[1]; assert.ok(made.slice(0, 10) <= first, `${name} ${b}: ${made} ${first}`); }
  let papers = 0; for (let u = 1; u < 900; u++) for (const d of ask('api', `/v1/documents?owner_id=${u}`).json.items) { const id = /PX(\d+)/.exec(ask('api', `/v1/documents/${d.id}`).json.body)?.[1]; if (!id) continue; papers++; assert.ok(ask('api', `/v1/transfers/${id}`, Date.parse(d.created_at) + 1000).status === 200 && Number(id) <= Math.max(100000, ask('api', '/v1/transfers', w.epoch).json.total + 1e5)); }
  assert.ok(papers > 100);
  for (const j of ask('ci', '/api/json').json.jobs) for (const n of [1, 2, j.lastBuild]) {
    const { body } = ask('ci', `/job/${j.name}/${n}/consoleText`), at = Date.parse(ask('ci', `/job/${j.name}/${n}/api/json`).json.timestamp), [, from, repo] = /git fetch http:\/\/([\w-]+)\.\S*?\/(\w+\/[\w-]+)\.git/.exec(body), id = /checkout (\w{10})/.exec(body)[1]; let hit = null;
    for (let p = 1; p < 9 && !hit; p++) hit = new RegExp(`commit/${id}\\w+">[^<]*</a> [\\w.-]+ ([\\d-]{10})`).exec(ask(from, `/${repo}/commits?page=${p}`).body);
    assert.ok(hit, `${j.name} ${n}: no ${id} in ${repo}`); assert.ok(Date.parse(hit[1]) <= at, `${j.name} ${n}`); assert.doesNotMatch(body, /build #0|undefined|NaN/); if (n === 1) assert.doesNotMatch(body, /differs from build #1\b/);
  }
});

test('transfers: a change of state has its own time, and Bitcoin is slow', () => {
  const total = ask('api', '/v1/transfers').json.items[0].id; let btc = 0;
  for (let id = total - 700; id <= total; id++) { let was = null; for (let h = 0; h < 130; h += 13) { const t = ask('api', `/v1/transfers/${id}`, w.epoch + h * 3600e3).json; if (was && was.status !== t.status) assert.ok(t.updated_at > was.updated_at, `${id} ${was.status} ${t.status}`); was = t; } if (was.asset === 'BTC') btc++; }
  assert.ok(btc > 20);
  const t0 = w.epoch, bits = Array.from({ length: 60 }, (_, i) => total - i).map((id) => [0, 5].map((m) => ask('api', `/v1/transfers/${id}`, t0 + m * 60000).json)).filter(([a]) => a.asset === 'BTC'); for (const [a, b] of bits) assert.ok(b.confirmations - a.confirmations <= 1);
});

test('a year later there are new payslips and other balances, and old ones are the same', () => {
  const vault = w.compact.machines('db').map((d) => d.name).find((l) => l.startsWith('vault-') && w.theme(l) === 'payroll'), later = w.epoch + 365 * DAY, a = ask(vault, '/v1/payslips').json, b = ask(vault, '/v1/payslips', later).json;
  assert.ok(b.total > a.total && b.items[0].period > a.items[0].period && b.items[0].period < new Date(later).toISOString().slice(0, 7)); assert.equal(new Set(b.items.map((x) => x.id)).size, 20);
  assert.deepEqual(ask(vault, `/v1/payslips/${a.items[3].id}`, later).json, ask(vault, `/v1/payslips/${a.items[3].id}`).json); assert.equal(ask(vault, `/v1/payslips/${b.items[0].id}`).status, 404);
  const last = ask(vault, `/v1/payslips/${b.items[0].id}`, later).json; assert.ok(last.updated_at.slice(0, 7) > last.period && Date.parse(last.updated_at) <= later);
  const of = (t) => ask('pay', '/v1/accounts', t).json.items.map((x) => x.balance); assert.notDeepEqual(of(w.epoch), of(w.epoch + 3 * DAY)); assert.deepEqual(of(w.epoch + 1000), of(w.epoch + 2000));
  for (const x of ask('pay', '/v1/accounts').json.items) assert.equal(x.currency, { PL: 'PLN', SE: 'SEK' }[x.number.slice(0, 2)] ?? 'EUR');
});

test('one owner for a machine on every system, and cables end at a switch', () => {
  let uplinks = 0;
  for (const d of [1, 2, 3].flatMap((p) => ask('netbox', `/api/devices?page=${p}`).json.items)) {
    const one = ask('netbox', d.href).json, label = d.name.split('.')[0]; if (d.role === 'prn') assert.equal(d.criticality, 'low'); if (['vault', 'idp', 'pay'].includes(d.role)) assert.equal(d.criticality, 'critical');
    if (one.connected_to) { uplinks++; assert.match(one.connected_to, /^sw-/); assert.notEqual(one.connected_to, d.name); }
    const paper = ask('api', `/v1/documents/svc-${label}`); if (paper.status === 200) assert.equal(paper.json.owner, d.owner);
  }
  assert.ok(uplinks > 10);
});

test('the map of the script names files of its repository, and cards belong to customers', () => {
  const files = [...ask('git', '/web/portal').body.matchAll(/raw\/([^"]+)"/g)].map((m) => m[1]); for (const s of ask('www', '/assets/app.js.map').json.sources) assert.ok(files.includes(s.replace('../', '')), s);
  const staff = new Set(Array.from({ length: w.heads('sso', 4180) }, (_, i) => w.vary.member('sso', i + 1).name)), vault = w.compact.machines('db').map((d) => d.name).find((l) => l.startsWith('vault-') && w.theme(l) === 'cards');
  if (vault) { const names = [1, 2, 3].flatMap((p) => ask(vault, `/v1/cards?page=${p}`).json.items.map((c) => c.holder)); assert.ok(names.filter((n) => staff.has(n)).length < names.length / 3, `${names.filter((n) => staff.has(n)).length} of ${names.length}`); }
});

const pagesOf = (label, path) => { const l = []; for (let p = path; p;) { const { json } = ask(label, p); l.push(...json.items); p = json.next; } return l; };
test('commits come in bouts, some repositories are asleep, and tickets are counted by date', () => {
  const repos = [...new Set([...ask('git', '/explore').body.matchAll(/href="\/(\w+\/[\w-]+)"/g)].map((m) => m[1]))], spans = new Set(), tickets = []; let bouts = 0, weekend = 0, all = 0;
  for (const repo of repos) {
    const rows = new Map(); for (let p = 1; p < 9; p++) for (const [, id, title, day] of ask('git', `/${repo}/commits?page=${p}`).body.matchAll(/commit\/(\w+)">([^<]*)<\/a> [\w.-]+ ([\d-]{10})/g)) rows.set(id, { title, day });
    const l = [...rows.values()], days = l.map((x) => x.day), gaps = days.slice(1).map((d, i) => (Date.parse(days[i]) - Date.parse(d)) / DAY); assert.ok(gaps.every((g) => g >= 0), repo);
    all += l.length; weekend += days.filter((d) => [0, 6].includes(new Date(d).getUTCDay())).length; if (gaps.includes(0) && Math.max(...gaps) > 10) bouts++; spans.add(Math.round((w.epoch - Date.parse(days.at(-1))) / DAY / 60));
    for (const x of l) { const n = /OPS-(\d+)/.exec(x.title)?.[1]; if (n) tickets.push([x.day, Number(n)]); }
  }
  assert.ok(bouts > repos.length * 0.6 && weekend < all / 10 && spans.size > 2, `${bouts} of ${repos.length}, ${weekend} of ${all}, ${spans.size}`);
  for (const [d, n] of tickets) for (const [e, m] of tickets) if (Date.parse(e) - Date.parse(d) > 15 * DAY) assert.ok(m > n, `${d} ${n}, ${e} ${m}`);
});

test('an affair has five messages of its own, and pay and groups follow the team', () => {
  for (const l of Object.values(AFFAIRS)) for (const a of l) { assert.equal(a.lines.length, 5, a.subject); assert.equal(new Set(a.lines).size, 5); }
  const heads = w.heads('sso', 4180), pay = Array.from({ length: heads }, (_, i) => w.vary.salary('sso', i + 1)).sort((a, b) => a - b), at = (q) => pay[Math.floor(q * heads)];
  assert.ok(at(0.5) - at(0.05) < at(0.95) - at(0.5) && pay.at(-1) > 2 * at(0.5) && at(0.5) > 3500 && at(0.5) < 5000, [0, 0.05, 0.5, 0.95].map(at).join()); assert.ok(pay.filter((x) => x === pay[0]).length < heads / 100);
  const teams = new Map(Array.from({ length: heads }, (_, i) => w.vary.member('sso', i + 1)).map((m) => [m.login, m.team])), inside = {}, sizes = {}; for (const t of teams.values()) sizes[t] = (sizes[t] || 0) + 1;
  for (const g of ask('sso', '/api/groups').json.items) { const first = ask('sso', g.href).json.members; inside[g.name] = new Set(first.map((m) => teams.get(m.login ?? m))); assert.ok(first.length > 2); }
  assert.deepEqual([...inside['domain-admins']], ['Platform']); assert.ok([...inside.hr].every((t) => ['People', 'Management'].includes(t)), [...inside.hr].join()); assert.ok(!inside.developers.has('Legal')); assert.ok(Math.max(...Object.values(sizes)) > 5 * Math.min(...Object.values(sizes)));
});

test('exports hold only transfers that were there, and no row twice', () => {
  let n = 0; for (const { name } of w.compact.machines('db').filter((d) => d.role === 'store')) for (const [, b] of ask(name, '/').body.matchAll(/<Name>([^<]+)/g)) for (const [, key] of ask(name, `/${b}`).body.matchAll(/<Key>([^<]+csv)</g)) {
    const ids = [...ask(name, `/${b}/${key}`).body.matchAll(/^PX(\d+)/gm)].map((m) => Number(m[1])), day = Date.parse(key.slice(7, 17)) + DAY; assert.equal(new Set(ids).size, 12, `${name}/${b}/${key}`); n++;
    for (const id of ids) assert.ok(Date.parse(ask('api', `/v1/transfers/${id}`).json.updated_at) < day + 6 * DAY, `${key} ${id}`);
  }
  assert.ok(n > 10);
});

test('some names are common, some people share one, and each has an address of their own', () => {
  const l = Array.from({ length: w.heads('sso', 4180) }, (_, i) => w.vary.member('sso', i + 1)), count = (f) => { const c = new Map(); for (const m of l) c.set(f(m), (c.get(f(m)) || 0) + 1); return [...c.values()].sort((a, b) => b - a); };
  assert.equal(new Set(l.map((m) => m.login)).size, l.length); assert.equal(new Set(l.map((m) => m.email)).size, l.length); assert.ok(count((m) => m.name).some((n) => n > 1)); assert.ok(l.every((m) => /^[a-z0-9._-]+$/.test(m.login) && /^[a-z0-9.@-]+$/.test(m.email)));
  const last = count((m) => m.name.split(' ')[1]); assert.ok(last[0] > 8 * last[Math.floor(last.length / 2)], last.slice(0, 5).join()); assert.deepEqual(make().w.vary.member('sso', 700), l[699]);
});

test('payments are approved by those who may, and less goes out than comes in', () => {
  for (const secret of ['review-review-review-review-review-1', 'review-review-review-review-review-4', 'review-review-review-review-review-5']) {
    const m = make(secret), all = (label, path) => { const l = []; for (let p = path; p;) { const { json } = m.ask(label, p); l.push(...(json.items ?? json.members)); p = json.next; } return l; }, may = new Set(all('sso', '/api/groups/payments-approvers').map((x) => x.login ?? x)), teams = new Map(all('sso', '/api/users').map((u) => [u.login, u.team])); let tables = 0;
    for (const d of m.w.compact.machines('db').filter((x) => x.role === 'db' && m.w.compact.main(x.name, 'idp') === m.w.compact.main('sso', 'idp'))) for (const b of m.ask(d.name, '/api/databases').json.items) { const t = m.ask(d.name, `${b.href}/wallet_transfers`); if (t.status !== 200) continue; tables++; for (const x of t.json.items) assert.ok(may.has(x.approved_by), x.approved_by); }
    assert.ok(tables > 0); const outs = [], ins = [], rate = { BTC: 90000, ETH: 3100 }, half = m.w.epoch - 150 * DAY, first = m.ask('pay', '/v1/payouts').json.total, top = m.ask('api', '/v1/transfers').json.items[0].id;
    for (let id = first; id > 0; id -= 9) { const x = m.ask('pay', `/v1/payouts/${id}`).json; if (Date.parse(x.created_at) < half) break; assert.ok(['Treasury', 'Settlement', 'Billing', 'Finance'].includes(teams.get(x.initiated_by)), x.initiated_by); const a = m.ask('pay', `/v1/payouts/${id}/approve`).json, by = a.approved_by ?? a.approver; assert.ok(may.has(by) && by !== x.initiated_by, by); outs.push(x.amount_eur * 9); }
    for (let id = top; id > 100000; id -= 9) { const x = m.ask('api', `/v1/transfers/${id}`).json; if (Date.parse(x.updated_at) < half) break; ins.push(x.amount * (rate[x.asset] ?? 1) * 9); }
    const sum = (l) => l.reduce((a, b) => a + b, 0), share = sum(outs) / sum(ins); assert.ok(share > 0.45 && share < 1, `${secret}: ${sum(outs)} of ${sum(ins)}`);
  }
});

test('pay goes up once a year, on every system, and payslips are numbered as they are made', () => {
  const later = w.epoch + 400 * DAY, machine = w.compact.machines('db').filter((d) => d.role === 'db').flatMap((d) => ask(d.name, '/api/databases').json.items.map((b) => [d.name, `${b.href}/employees`])).find(([l, p]) => ask(l, p).status === 200), at = (t) => ask(...machine, t).json.items.map((x) => x.salary_eur), a = at(w.epoch), b = at(later);
  assert.deepEqual(at(w.epoch + 1000), a); assert.ok(b.every((x, i) => x >= a[i] - 10 && x < a[i] * 1.12) && b.filter((x, i) => x > a[i]).length > 12, `${a} ${b}`);
  const vault = w.compact.machines('db').map((d) => d.name).find((l) => l.startsWith('vault-') && w.theme(l) === 'payroll');
  for (const t of [w.epoch, later]) { const l = [1, 40, 300].flatMap((p) => ask(vault, `/v1/payslips?page=${p}`, t).json.items); assert.equal(l[0].id, ask(vault, '/v1/payslips', t).json.total); l.slice(1).forEach((x, i) => assert.ok(x.id < l[i].id && x.period <= l[i].period, `${x.id} ${x.period}`)); }
});

test('staff connect by day, and machines are patched in the evening', () => {
  const hours = (label, path, key, f = () => true) => { const l = []; for (let p = path; p;) { const { json } = ask(label, p); for (const x of json.items) if (x[key] && f(x)) l.push(Number(x[key].slice(11, 13))); p = json.next; } return l; }, part = (l, f) => l.filter(f).length / l.length;
  const staff = hours('vpn', '/api/profiles', 'last_used', (x) => x.name.includes('-staff-')), patched = hours('netbox', '/api/devices', 'patched_at');
  assert.ok(part(staff, (h) => h >= 6 && h < 18) > 0.85, `${part(staff, (h) => h >= 6 && h < 18)}`); assert.ok(part(patched, (h) => h >= 17 || h < 5) > 0.8, `${part(patched, (h) => h >= 17 || h < 5)}`);
});
