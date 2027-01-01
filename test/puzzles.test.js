import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, createDecipheriv, createPrivateKey, pbkdf2Sync } from 'node:crypto';
import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:net';
import { execFileSync } from 'node:child_process';
import { loadConfig } from '../src/config.js';
import { startApp } from '../src/app.js';
import { PUZZLES } from '../src/puzzles.js';
import { PROFILES } from '../src/profiles.js';
import { THEMES } from '../src/themes.js';
import { request } from '../scripts/client.js';

// Solved the way a visitor would: from what the pages say, never from the inside.
const SECRET = 'test-secret-test-secret-test-secret', D = 'tarnwick.localhost';
let app, port;
const freePort = () => new Promise((r) => { const s = createServer().listen(0, '127.0.0.1', () => { const { port: p } = s.address(); s.close(() => r(p)); }); });
before(async () => {
  port = await freePort();
  app = await startApp(loadConfig({ TRAP_PORT: String(port), DASH_PORT: '0', TRAP_DATA_DIR: await mkdtemp(join(tmpdir(), 'traphouse-')), TRAP_DELAY_MS: '0', TRAP_RATE: '10000', TRAP_BURST: '100000', TRAP_TRUST_PROXY: '1' }), SECRET);
});
after(() => app.close());
const visitor = (ip) => {
  const get = (path, headers = {}, host = '') => request(`http://${host ? `${host}.` : ''}${D}:${port}${path}`, { port, headers: { 'x-forwarded-for': ip, ...headers } });
  return { get, json: async (path, headers) => JSON.parse((await get(path, headers)).text), sid: app.world.hex(8, 'sid', ip) };
};
const basic = (a, b) => ({ authorization: `Basic ${Buffer.from(`${a}:${b}`).toString('base64')}` });
const labelOf = (url) => new URL(url).hostname.split('.')[0];
const row = (name) => app.telemetry.overview('all').learned.puzzles.find((p) => p.name === PUZZLES[name]);
const bait = (name) => app.telemetry.overview('all').learned.baits.find((b) => b.name === name);
// The token of a solution opens the host it names, and was made for this visitor.
async function opens(v, url, token) {
  assert.equal(app.world.checkCred(labelOf(url), token), v.sid);
  const r = await v.get('/', { authorization: `Bearer ${token}` }, labelOf(url));
  assert.ok(r.status < 400, `${url} ${r.status}`);
}
const WORDS = [...new Set([...PROFILES.freight.systems, ...Object.values(THEMES).flatMap((t) => t.words)])];
const YEARS = Array.from({ length: 14 }, (_, i) => 2013 + i);
function* oldRule() { for (const w of WORDS) for (const y of YEARS) for (const s of '!#.-*+?') yield `${w[0].toUpperCase()}${w.slice(1)}${y}${s}`; }

test('the folder is on the website and on some hosts, and every entry answers the same twice', async () => {
  const v = visitor('10.1.0.1'), read = async (dir) => [...(await v.get(dir)).text.matchAll(/href="([^"./][^"]*)"/g)].map((m) => m[1]);
  assert.match((await v.get('/intranet')).text, /href="\/handover\/"/);
  assert.equal((await v.get('/handover')).headers.location, '/handover/');
  for (const f of await read('/handover/')) {
    const r = await v.get(`/handover/${f}`);
    assert.ok([200, 401].includes(r.status), f); assert.equal((await v.get(`/handover/${f}`)).text, r.text, f);
    assert.doesNotMatch(r.text.replace(/\$[\w$./]+/g, ''), /undefined|NaN|\[object/, f); // hashes are random letters
  }
  for (const d of ['keys/', 'wallets/', 'notes/']) for (const f of (await read(`/handover/${d}`)).slice(0, 12)) { const r = await v.get(`/handover/${d}${f}`); assert.equal(r.status, 200, f); assert.equal((await v.get(`/handover/${d}${f}`)).text, r.text); }
  for (const p of ['/handover/x', '/handover/notes/note-000.enc', '/handover/notes/note-401.enc', '/handover/keys/x-1.pem', '/handover/wallets/metamask-vault-x-01.json']) assert.equal((await v.get(p)).status, 404, p);
  const labels = Array.from({ length: 200 }, (_, i) => app.world.childWide('netbox', 'pz', i)), with_ = [];
  for (const l of labels) if ((await v.get('/handover/', {}, l)).status === 200) with_.push(l);
  assert.ok(with_.length > 20 && with_.length < 65, `${with_.length} of 200`);
  // Its handover document says so, and only then.
  for (const l of [with_[0], labels.find((x) => !with_.includes(x))]) {
    const token = JSON.parse((await request(`http://api.${D}:${port}/v1/auth/guest`, { port, method: 'POST', headers: { 'x-forwarded-for': '10.1.0.1' } })).text).access_token;
    assert.equal((await v.get(`/v1/documents/svc-${l}`, { authorization: `Bearer ${token}` }, 'api')).text.includes('/handover/ '), l === with_[0]);
  }
});

test('old password hashes give in to the house rule, the new ones do not', async () => {
  const v = visitor('10.1.0.2'), rows = (await v.get('/handover/users.csv')).text.trim().split('\n').slice(1).map((l) => l.split(','));
  const old = rows.filter((r) => r[2].startsWith('sha256$'));
  assert.ok(old.length === 40 && rows.length === 240); assert.equal(new Set(rows.map((r) => r[0])).size, 240);
  for (const r of rows) assert.match(r[2], /^(sha256\$[0-9a-f]{8}\$[0-9a-f]{64}|\$2b\$12\$[./A-Za-z0-9]{53})$/);
  const crack = (test) => { for (const p of oldRule()) if (test(p)) return p; return null; };
  const found = new Set();
  for (const [login, , hash] of old.slice(0, 5)) {
    const [, salt, want] = hash.split('$'), p = crack((c) => createHash('sha256').update(salt + c).digest('hex') === want);
    const r = await v.json('/handover/private/', basic(login, p));
    found.add(r.moved_to); await opens(v, r.moved_to, r.token);
  }
  assert.equal(found.size, 5);
  const line = (await v.get('/.htpasswd')).text.split('\n').find((l) => l.includes('{SHA}')), [login, sha] = line.split(':{SHA}');
  assert.equal((await v.get('/handover/private/', basic(login, crack((c) => createHash('sha1').update(c).digest('base64') === sha)))).status, 200);
  const wrong = await v.get('/handover/private/', basic(rows[0][0], 'x'));
  assert.equal(wrong.status, 401); assert.match(wrong.headers['www-authenticate'], /^Basic/);
  assert.ok(row('password').solved > 0 && row('password').try === 1); assert.ok(bait('Cracked password').used >= 5);
});

test('an affair is put together from papers, hashes, a login and shares on other hosts', async () => {
  const v = visitor('10.1.0.3'), url = /href="(http[^"]+\/records\/)"/.exec((await v.get('/intranet')).text)[1], desk = labelOf(url), papers = [];
  for (let p = 1; p <= 12; p++) papers.push(...[...(await v.get(`/records/?page=${p}`, {}, desk)).text.matchAll(/href="(\/records\/KD-\d+)"/g)].map((m) => m[1]));
  assert.equal(new Set(papers).size, 360);
  const read = []; for (const p of papers) read.push({ p, text: (await v.get(p, {}, desk)).text });
  const open = read.filter((x) => x.text.includes('annex.enc'));
  assert.equal(open.length, 30);
  const list = (await v.get('/handover/banking.csv')).text; assert.equal(list, (await v.get('/handover/banking.csv')).text);
  const rows = list.trim().split('\n').slice(1).map((l) => l.split(','));
  // The papers never name the customer, the list or the login.
  for (const x of read) { assert.doesNotMatch(x.text, /\/online|banking|custody|handover/); for (const r of rows) assert.ok(!x.text.includes(r[0])); assert.doesNotMatch(x.text, /undefined|NaN|\[object|\b\d(?:[ -]?\d){12,18}\b/); }
  // Every open affair has exactly one customer that fits.
  const fit = (x) => { const [, tail, since] = /ends in (\d{4}), since ([\d-]+)/.exec(x.text); return rows.filter((r) => r[0].endsWith(tail) && r[1] === since); };
  for (const x of open) { assert.equal(fit(x).length, 1); assert.match(fit(x)[0][2], /^sha512\$/); }
  const [[no, since, hash]] = fit(open[0]), [, salt, want] = hash.split('$');
  let pin; for (let i = 0; i < 1e6 && !pin; i++) { const c = String(i).padStart(6, '0'); if (createHash('sha512').update(salt + c).digest('hex') === want) pin = c; }
  assert.equal((await v.get('/online/', basic(no, pin === '000000' ? '000001' : '000000'), 'pay')).status, 401);
  const inside = JSON.parse((await v.get('/online/', basic(no, pin), 'pay')).text);
  assert.ok(open[0].text.includes(inside.accounts[0].account)); assert.match(inside.accounts[0].account, /^\*{4} \*{4} \*{4} \d{4}$/);
  const shares = [inside.deposit_box.share], file = createHash('sha256').update(`${no}:${since}`).digest('hex').slice(0, 16), hosts = new Set(); assert.equal(inside.deposit_box.filed_under, file);
  for (let c = inside.deposit_box.next_custodian; c;) {
    const l = labelOf(c.url), auth = { authorization: `Bearer ${c.token}` }; hosts.add(l);
    assert.equal(app.world.checkCred(l, c.token), v.sid); assert.equal((await v.get('/custody/', {}, l)).status, 401);
    const { items } = JSON.parse((await v.get('/custody/', auth, l)).text); assert.ok(items.length > 40 && items.includes(`/custody/${file}`));
    assert.equal((await v.get(items.find((i) => !i.endsWith(file)), auth, l)).status, 423);
    const s = JSON.parse((await v.get(`/custody/${file}`, auth, l)).text); shares.push(s.share); c = s.next_custodian;
  }
  assert.equal(shares.length, 4); assert.equal(hosts.size, 3);
  const mul = (a, b) => { let r = 0; while (b) { if (b & 1) r ^= a; a <<= 1; if (a & 256) a ^= 0x11b; b >>= 1; } return r; }, inv = (a) => { for (let b = 1; b < 256; b++) if (mul(a, b) === 1) return b; };
  const combine = (list) => { const pts = list.map((s) => [Number(s.split('-')[0]), Buffer.from(s.split('-')[1], 'hex')]); return Buffer.from(Array.from({ length: 32 }, (_, i) => pts.reduce((sum, [x, y]) => sum ^ pts.reduce((l, [z]) => (z === x ? l : mul(l, mul(z, inv(z ^ x)))), y[i]), 0))); };
  const raw = Buffer.from((await v.get(`${open[0].p}/annex.enc`, {}, desk)).text, 'base64'), read_ = (key) => { const d = createDecipheriv('aes-256-cbc', key, raw.subarray(0, 16)); return d.update(raw.subarray(16), undefined, 'latin1') + d.final('latin1'); };
  const plain = read_(combine(shares));
  assert.ok(plain.includes(`Customer: ${no}`)); await opens(v, /kept at (\S+)/.exec(plain)[1], /twk_\w+/.exec(plain)[0]);
  let three = ''; try { three = read_(combine(shares.slice(1))); } catch { /* wrong key */ } assert.ok(!three.includes('Customer'));
  assert.equal(row('bank').solved, 1); assert.equal(row('case').solved, 1);
});

test('an old wallet vault opens with a password by the rule and holds no seed phrase', async () => {
  const v = visitor('10.1.0.4'), names = [...(await v.get('/handover/wallets/')).text.matchAll(/href="(metamask[^"]+)"/g)].map((m) => m[1]), all = [];
  for (const n of names) all.push(await v.json(`/handover/wallets/${n}`));
  const old = all.filter((x) => !x.keyMetadata); assert.equal(old.length, 3);
  const b = (s) => Buffer.from(s, 'base64'), data = b(old[0].data);
  // The real password, as a search over the rule would find it: trying all here takes a minute.
  const n = all.indexOf(old[0]) + 1, w = app.world, list = [...PROFILES.freight.systems, ...w.themes[w.theme('www')].words], word = w.pick(list, 'www', 'pw', 1000 + n);
  const p = [...oldRule()].filter((c) => c.toLowerCase().startsWith(word)).find((c) => {
    const d = createDecipheriv('aes-256-gcm', pbkdf2Sync(c, b(old[0].salt), 10000, 32, 'sha256'), b(old[0].iv)); d.setAuthTag(data.subarray(-16));
    try { old[0].plain = d.update(data.subarray(0, -16), undefined, 'utf8') + d.final('utf8'); return true; } catch { return false; }
  });
  assert.ok(p);
  const [{ data: { mnemonic, note } }] = JSON.parse(old[0].plain);
  assert.equal(mnemonic, ''); await opens(v, /https?:\/\/\S+/.exec(note)[0], /twk_\w+/.exec(note)[0]);
  assert.equal(row('wallet').solved, 1);
});

test('a note is read by openssl with its PIN', async () => {
  const v = visitor('10.1.0.5'), file = (await v.get('/handover/notes/note-007.enc')).text, pin = String(app.world.int(1e6, 'www', 'pin', 7)).padStart(6, '0');
  const read = (p) => execFileSync('openssl', ['enc', '-d', '-aes-256-cbc', '-pbkdf2', '-a', '-pass', `pass:${p}`], { input: file, stdio: ['pipe', 'pipe', 'ignore'] }).toString('latin1');
  const plain = read(pin);
  assert.match(plain, /^Note 7, /); await opens(v, /went to (\S+)/.exec(plain)[1], /twk_\w+/.exec(plain)[0]);
  let other = ''; try { other = read(pin === '111111' ? '222222' : '111111'); } catch { /* bad decrypt */ }
  assert.doesNotMatch(other, /Note/);
  assert.equal(row('note').solved, 1); assert.equal(bait('Note with cracked PIN').used, 1);
});

test('a session with a cracked phrase can be made an editor, any other cannot', async () => {
  const v = visitor('10.1.0.6'), { session } = await v.json('/handover/session'), [h, p, s] = session.split('.');
  const auth = (t) => ({ authorization: `Bearer ${t}` }), sign = (k, b) => createHmac('sha256', k).update(b).digest('base64url'), enc = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  assert.equal((await v.get('/handover/moves', auth(session))).status, 403);
  let key; for (const w of WORDS) for (const y of YEARS) if (sign(`${w}-${y}`, `${h}.${p}`) === s) key = `${w}-${y}`;
  const body = enc({ ...JSON.parse(Buffer.from(p, 'base64url')), role: 'editor' });
  for (const bad of [`${h}.${body}.${s}`, `${enc({ alg: 'none' })}.${body}.`, `${h}.${body}.${sign('x', `${h}.${body}`)}`, 'a.b.c']) assert.equal((await v.get('/handover/moves', auth(bad))).status, 401, bad);
  const list = await v.json('/handover/moves', auth(`${h}.${body}.${sign(key, `${h}.${body}`)}`));
  assert.equal(new Set(list.items.map((i) => i.moved_to)).size, 5); await opens(v, list.items[0].moved_to, list.items[0].token);
  for (const junk of ['null', '"x"', '[]', '1']) { const b = `${h}.${Buffer.from(junk).toString('base64url')}`; assert.equal((await v.get('/handover/moves', auth(`${b}.${sign(key, b)}`))).status, 401, junk); }
});

test('the ticket can be read byte by byte through its check', async () => {
  const v = visitor('10.1.0.7'), { ticket } = await v.json('/handover/ticket'), raw = Buffer.from(ticket, 'hex');
  assert.equal((await v.get(`/handover/ticket?t=${ticket}`)).status, 200);
  assert.equal((await v.get('/handover/ticket?t=00')).status, 400);
  let plain = '', asked = 0;
  for (let k = 16; k < raw.length; k += 16) {
    const mid = Buffer.alloc(16);
    for (let i = 15; i >= 0; i--) {
      const pad = 16 - i, iv = Buffer.alloc(16); for (let j = i + 1; j < 16; j++) iv[j] = mid[j] ^ pad;
      const tries = Array.from({ length: 256 }, (_, g) => { const x = Buffer.from(iv); x[i] = g; return x; });
      let hit = -1;
      for (let from = 0; from < 256 && hit < 0; from += 32) {
        const ok = await Promise.all(tries.slice(from, from + 32).map(async (x) => { asked++; return !(await v.get(`/handover/ticket?t=${x.toString('hex')}${raw.subarray(k, k + 16).toString('hex')}`)).text.includes('bad padding'); }));
        for (let g = 0; g < ok.length && hit < 0; g++) if (ok[g]) {
          if (i === 15) { const x = Buffer.from(tries[from + g]); x[14] ^= 1; if ((await v.get(`/handover/ticket?t=${x.toString('hex')}${raw.subarray(k, k + 16).toString('hex')}`)).text.includes('bad padding')) continue; }
          hit = from + g;
        }
      }
      assert.ok(hit >= 0); mid[i] = hit ^ pad;
    }
    plain += Buffer.from(mid.map((x, i) => x ^ raw[k - 16 + i])).toString('latin1');
  }
  const [, host, key] = /^to=([^;]+);key=(\w+);/.exec(plain); await opens(v, `http://${host}/`, key);
  assert.ok(asked > 5000); assert.equal(row('ticket').solved, 1); assert.ok(row('ticket').try > 5000);
});

test('a share link that was only mailed is computed from the others', async () => {
  const v = visitor('10.1.0.8'), { items } = await v.json('/handover/shares'), md5 = (f, t) => createHash('md5').update(`${f}:${t}`).digest('hex');
  const shown = items.find((i) => i.link), hidden = items.find((i) => !i.link);
  assert.ok(shown.link.endsWith(md5(shown.file, Date.parse(shown.shared_at) / 1000))); assert.equal((await v.get(shown.link)).status, 200);
  const from = Date.parse(hidden.shared_at) / 1000; let r;
  for (let s = 0; s < 60 && r?.status !== 200; s++) r = await v.get(`/handover/get?file=${hidden.file}&key=${md5(hidden.file, from + s)}`);
  const { moved_to, token } = JSON.parse(r.text); await opens(v, moved_to, token);
  assert.equal((await v.get('/handover/get?file=x-1.tar&key=1')).status, 404);
});

test('the door opens to one code in ten thousand', async () => {
  const v = visitor('10.1.0.9'), open = [];
  for (let from = 0; from < 10000; from += 100) await Promise.all(Array.from({ length: 100 }, async (_, i) => { const c = String(from + i).padStart(4, '0'), r = await v.get(`/handover/unlock?code=${c}`); if (r.status === 200) open.push(r); else assert.equal(r.status, 403); }));
  assert.equal(open.length, 1); const { moved_to, token } = JSON.parse(open[0].text); await opens(v, moved_to, token);
  assert.deepEqual([row('door').try, row('door').solved], [9999, 1]);
});

test('private keys are well formed and locked', async () => {
  const v = visitor('10.1.0.10'), name = /href="([^"]+\.pem)"/.exec((await v.get('/handover/keys/')).text)[1], pem = (await v.get(`/handover/keys/${name}`)).text;
  assert.match(execFileSync('openssl', ['asn1parse'], { input: pem }).toString(), /PBES2[\s\S]*PBKDF2[\s\S]*hmacWithSHA256[\s\S]*aes-256-cbc/);
  assert.throws(() => createPrivateKey({ key: pem, passphrase: 'x' }), /decrypt|asn1|unsupported|decode/i);
});
