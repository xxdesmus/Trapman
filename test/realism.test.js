import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:net';
import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadConfig } from '../src/config.js';
import { startApp } from '../src/app.js';
import { request } from '../scripts/client.js';
import { makeCensor } from '../src/capture.js';

const SECRET = 'test-secret-test-secret-test-secret', D = 'tarnwick.localhost', DAY = 86400e3;
const freePort = () => new Promise((r) => { const s = createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => r(port)); }); });
let app, port;
const from = (ip) => ({ 'x-forwarded-for': ip });
const get = (host, path, headers = {}, opt = {}) => request(`http://${host ? `${host}.` : ''}${D}:${port}${path}`, { port, headers: { ...from('10.7.0.1'), ...headers }, ...opt });
const sidOf = (ip) => app.world.hex(8, 'sid', ip);

before(async () => {
  port = await freePort();
  app = await startApp(loadConfig({ TRAP_PORT: String(port), DASH_PORT: '0', TRAP_DATA_DIR: await mkdtemp(join(tmpdir(), 'traphouse-')), TRAP_DELAY_MS: '0', TRAP_RATE: '10000', TRAP_BURST: '100000', TRAP_TRUST_PROXY: '1' }), SECRET, { persist: false });
});
after(() => app.close());

test('systems of different kinds answer with headers of different frameworks', async () => {
  const shape = (r) => Object.keys(r.headers).filter((k) => !['date', 'connection', 'keep-alive', 'content-length', 'content-type', 'set-cookie', 'x-request-id', 'x-runtime', 'x-amz-request-id', 'x-correlation-id', 'server', 'x-robots-tag'].includes(k)).sort().join(' ');
  const seen = new Set();
  for (const l of ['www', 'git', 'store', 'mail', 'ci', 'metrics']) seen.add(`${shape(await get(l === 'www' ? '' : l, '/'))} ${(await get(l === 'www' ? '' : l, '/')).headers['cache-control']}`);
  assert.ok(seen.size >= 4, [...seen].join('\n'));
  assert.equal((await get('git', '/')).headers['x-powered-by'], undefined, 'no Node banner on the Rails side');
});

test('robots.txt is the website’s, and a name nobody has is not found', async () => {
  assert.equal((await get('', '/robots.txt')).status, 200);
  assert.equal((await get('zzq-nonexistent', '/robots.txt')).status, 404);
  assert.equal((await get('api', '/robots.txt')).status, 404);
});

test('a crawler gets the status anyone else gets', async () => {
  for (const [h, p] of [['', '/'], ['api', '/openapi.json']]) assert.equal((await get(h, p, { 'user-agent': 'Googlebot/2.1' })).status, (await get(h, p, { 'user-agent': 'curl/8.5.0' })).status);
});

test('a cookie comes with a page, not with an error, and by the name of the framework', async () => {
  assert.match((await get('', '/')).headers['set-cookie']?.[0] ?? '', /^tw_sid=/);
  for (const [h, p, m] of [['', '/nothing-here'], ['', '/robots.txt'], ['api', '/', 'OPTIONS'], ['zzq-nonexistent', '/']]) assert.equal((await get(h, p, {}, m ? { method: m } : {})).headers['set-cookie'], undefined, `${h} ${p}`);
  const c = (await get('git', '/', { 'x-forwarded-for': '10.7.0.2' })).headers['set-cookie']?.[0] ?? '';
  assert.match(c, /^(_git_session|session_id)=/);
  // The name it was given under is read back: the session is kept, no new cookie comes, and it ties another address to it.
  assert.equal((await get('git', '/', { 'x-forwarded-for': '10.7.0.2', cookie: c.split(';')[0] })).headers['set-cookie'], undefined);
  await get('git', '/', { 'x-forwarded-for': '10.7.0.3', cookie: c.split(';')[0] });
  assert.deepEqual(app.telemetry.detail(sidOf('10.7.0.3')).links, [sidOf('10.7.0.2')]);
});

test('files on disk carry a version and a conditional request gets 304', async () => {
  const css = await get('', '/assets/site.css');
  assert.equal(css.status, 200);
  assert.match(css.headers['cache-control'], /max-age/);
  assert.ok(css.headers.etag);
  // No date of a last change: one fixed at the epoch would outlive a deploy.
  assert.equal(css.headers['last-modified'], undefined);
  const seen = [], keep = app.telemetry.record;
  app.telemetry.record = (ev) => { seen.push(ev); return keep.call(app.telemetry, ev); };
  let again;
  try { again = await get('', '/assets/site.css', { 'if-none-match': css.headers.etag }); } finally { app.telemetry.record = keep; }
  assert.equal(again.status, 304); assert.equal(again.text, '');
  // What is written down is what went out, not the 200 it would have been.
  assert.equal(seen.at(-1).status, 304); assert.equal(seen.at(-1).bytes, 0); assert.equal(seen.at(-1).delivered, false);
  // Only a read is answered so: a POST gets its answer.
  assert.notEqual((await get('', '/assets/site.css', { 'if-none-match': css.headers.etag }, { method: 'POST' })).status, 304);
  // A date alone says nothing about the content: the file is sent again.
  assert.equal((await get('', '/assets/site.css', { 'if-modified-since': new Date().toUTCString() })).status, 200);
  assert.equal((await get('', '/assets/site.css', { 'if-none-match': '"other"' })).status, 200);
  const home = await get('', '/');
  assert.equal(home.headers.etag, undefined, 'a page made for the visitor has no version');
});

test('a page that links the stylesheet finds it', async () => {
  for (const [l, p] of [['api', '/docs'], ['config', '/ui'], ['git', '/'], ['ci', '/login']]) {
    const page = await get(l, p);
    assert.match(page.text, /href="\/assets\/site\.css/, `${l}${p}`);
    assert.equal((await get(l, '/assets/site.css')).status, 200, l);
  }
});

test('a stranger’s cookie is kept out of the capture, ours is kept as it is', async () => {
  const censor = makeCensor(app.world);
  for (const l of ['', 'ci', 'git']) {
    const c = (await get(l, '/', { 'x-forwarded-for': '10.7.0.41' })).headers['set-cookie']?.[0].split(';')[0];
    if (!c) { assert.notEqual(l, '', 'the website sets a cookie'); continue; }
    // a foreign value under a name of ours, even one shaped like ours, is hidden
    const fake = `${c.split('=')[0]}=${'ab'.repeat(20)}`, out = censor.header('cookie', `JSESSIONID=secretvalue0123456789; ${fake}; ${c}`);
    assert.doesNotMatch(out, /secretvalue|abababab/, out);
    assert.ok(out.includes(c), out);
  }
});

test('credentials already handed out still hold, and a guest token ends after its day', () => {
  // made by the code before guest tokens existed, for this secret and 10.7.0.9: frozen here
  const w = app.world, sid = sidOf('10.7.0.9'), old = 'twk_295c33c1ff56d44d6fadb1be39cfacd6a5e7', t0 = w.epoch + 3 * DAY;
  assert.equal(sid, '295c33c1');
  assert.equal(w.checkCred('api', old, t0 + 400 * DAY), sid, 'a leaked credential does not expire');
  const g = w.guest('api', sid, t0);
  assert.match(g, /^twk_[0-9a-f]{36}$/, 'same form as before');
  assert.ok(w.isToken(g));
  assert.equal(w.checkCred('api', g, t0 + DAY - 900000), sid);
  assert.equal(w.checkCred('api', g, t0 + DAY + 1800000), null);
  // t0 is on a quarter: the token ends exactly a day later, not a moment after.
  assert.equal(w.checkCred('api', g, t0 + DAY - 1), sid);
  assert.equal(w.checkCred('api', g, t0 + DAY), null);
  // long past: the count of quarters must not come round and wake it up
  for (const d of [683, 700, 1366, 5000]) assert.equal(w.checkCred('api', g, t0 + d * DAY + 60000), null, `${d} days`);
  assert.equal(w.checkCred('git', g, t0), null, 'only for its host');
  assert.equal(w.checkCred('api', g.slice(0, -1) + (g.endsWith('0') ? '1' : '0'), t0), null);
});
