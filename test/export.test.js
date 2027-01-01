// The export profile: a forwarding company in the United States that ships to Turkey
// and the Middle East. Its trade is its own and its geography is its own.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadConfig } from '../src/config.js';
import { startApp } from '../src/app.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { makeServices } from '../src/services.js';
import { GEO, EUROPE } from '../src/geo.js';
import { PROFILES } from '../src/profiles.js';
import { bulletin } from '../src/bulletin.js';
import { hunt, request } from '../scripts/client.js';

const SECRET = 'test-secret-test-secret-test-secret';

for (const TRAP_COMPACT of ['', '1']) test(`the export profile ships to the Gulf and speaks of its own trade${TRAP_COMPACT && ', at real size'}`, async () => {
  const base = 'bramblewick.localhost', own = await startApp(loadConfig({ TRAP_PORT: '0', DASH_PORT: '0', DASH_PORT: '0', TRAP_DELAY_MS: '0', TRAP_RATE: '10000', TRAP_BURST: '100000', TRAP_DOMAIN: base, TRAP_COMPANY: 'Bramblewick Freight', TRAP_TOKEN_PREFIX: 'brw', TRAP_PROFILE: 'export', TRAP_COMPACT }), SECRET, { persist: false }), p = own.port;
  try {
    const w = own.world, sid = w.hex(8, 'sid', '127.0.0.1'), seen = new Set(), queue = [], at = (l) => (l === 'www' ? base : `${l}.${base}`);
    const add = (l, path) => { const k = `${l} ${path}`; if (!seen.has(k) && queue.length < 900) { seen.add(k); queue.push([l, path]); } };
    for (const path of ['/', '/services', '/tracking?ref=US184220', '/news', '/developers', '/register', '/invoices/48213', '/sitemap.xml', '/intranet', '/customers', '/downloads', '/changelog', '/health']) add('www', path);
    for (const path of ['/openapi.json', '/docs', '/v1/shipments', '/v1/shipments/184220', '/v1/documents', '/v1/integrations', '/v1/documents/D7-0']) add('api', path);
    for (const [l, path] of [['netbox', '/api/sites'], ['netbox', '/api/devices'], ['sso', '/api/groups'], ['sso', '/api/users'], ['mail', '/api/mailboxes/7'], ['mail', '/api/search?q=contract'], ['pay', '/v1/payouts'], ['pay', '/v1/accounts'], ['db', '/api/databases'], ['ci', '/'], ['git', '/explore'], ['store', '/'], ['config', '/v1/kv/']]) add(l, path);
    let ok = 0, said = '';
    for (let i = 0; i < queue.length && i < 500; i++) {
      const [l, path] = queue[i], r = await request(`http://${at(l)}:${p}${path}`, { port: p, headers: { authorization: `Bearer ${w.cred(l, sid)}` } });
      if (r.status === 200) { ok++; said += r.text; }
      assert.ok(r.status < 500, `${l}${path}`);
      // No other trade leaks in, and no other geography.
      assert.doesNotMatch(r.text, /merchant|stablecoin|reseller|playtest|game server|partner practice|pick-up point|Gdansk|Hamburg|Rotterdam|Malmo|Riga\b|Warsaw|Helsinki/i, `${l}${path}`);
      assert.doesNotMatch(r.text, /undefined|NaN|\[object/, `${l}${path}`);
      for (const m of r.text.matchAll(/(?:href="|"(?:href|next|reveal)": ")(\/[^"]*)"/g)) if (!m[1].startsWith('/api/devices/')) add(l, m[1].replaceAll('&amp;', '&'));
    }
    assert.ok(ok > 200, `${ok} pages`);
    for (const word of ['Air freight', 'Bonded warehousing', 'warehouse-managers', 'United States']) assert.ok(said.includes(word), word);
    // Its sites are American and Gulf. A company of real size has the six it stands
    // at; the ordinary maze lists the whole network.
    const sites = JSON.parse((await request(`http://netbox.${base}:${p}/api/sites`, { port: p, headers: { authorization: `Bearer ${w.cred('netbox', sid)}` } })).text);
    assert.equal(sites.total, TRAP_COMPACT ? GEO.GULF.home.length : GEO.GULF.sites.length);
    const shown = sites.items.map((s) => s.city);
    for (const name of TRAP_COMPACT ? ['Chicago', 'Houston', 'Newark'] : ['Chicago', 'Houston', 'Istanbul', 'Dubai', 'Jeddah']) assert.ok(shown.includes(name), name);
    for (const name of ['Gdansk', 'Hamburg', 'Rotterdam', 'Malmo']) assert.ok(!shown.includes(name), name);
    // A shipment runs one way: out of the United States, to Turkey or the Gulf.
    const one = JSON.parse((await request(`http://api.${base}:${p}/v1/shipments/184220`, { port: p, headers: { authorization: `Bearer ${w.cred('api', sid)}` } })).text);
    assert.ok(GEO.GULF.origin.includes(one.origin), `origin ${one.origin}`);
    assert.ok(GEO.GULF.destination.includes(one.destination), `destination ${one.destination}`);
    // A town may be two words: "Los Angeles to Dubai".
    assert.match((await request(`http://${base}:${p}/tracking?ref=US184220`, { port: p })).text, /US184220: \w+, [A-Za-z ]+ to [A-Za-z ]+/);
    if (!TRAP_COMPACT) { let steps = 0; for await (const s of hunt({ domain: base, port: p, tokenPrefix: 'brw', maxRequests: 300 })) { assert.ok(s.ok); steps++; } assert.ok(steps > 10); }
  } finally { await own.close(); }
});

test('the European default is unchanged, and the export profile alone moves it', () => {
  const europe = (cfg) => makeWorld(makeSeed(SECRET), loadConfig({ TRAP_DOMAIN: 'base.localhost', ...cfg }));
  // Every other profile keeps the northern European sites, whatever its trade.
  for (const profile of ['freight', 'payments', 'games', 'hospital', 'shop']) {
    const w = europe({ TRAP_PROFILE: profile });
    assert.deepEqual(w.geo, EUROPE, profile);
    assert.equal(w.geo.sites[0][1], 'Gdansk');
    assert.ok(w.city('k', 1));
  }
  const gulf = europe({ TRAP_PROFILE: 'export' });
  assert.deepEqual(gulf.geo, GEO.GULF);
  assert.ok(gulf.geo.sites.some(([, city]) => city === 'Istanbul'));
  // A town a payee is named after has a country in the Gulf set, or the account
  // would read "undefined** **** **** 1234".
  for (const town of gulf.geo.towns) {
    const land = Object.entries(gulf.geo.homeByLand).find(([, towns]) => towns.split(' ').includes(town))?.[0];
    assert.ok(land, `${town} has a country`);
  }
});

test('the export profile claims the places it ships to, and no others', () => {
  const { profile, geo } = makeWorld(makeSeed(SECRET), loadConfig({ TRAP_PROFILE: 'export' }));
  // A town may be two words, as Los Angeles is.
  const land = (town) => Object.entries(geo.homeByLand).find(([, towns]) => ` ${towns} `.includes(` ${town} `))?.[0];
  const GULF = ['AE', 'SA', 'QA', 'KW', 'OM', 'BH'], NAMES = { TR: 'Turkey', JO: 'Jordan', LB: 'Lebanon', IQ: 'Iraq', EG: 'Egypt' };
  const to = new Set(geo.destination.map(land));
  assert.ok(geo.origin.every((t) => land(t) === 'US'));
  for (const c of to) assert.ok(GULF.includes(c) ? /\bthe Gulf\b/.test(profile.intro) : profile.intro.includes(NAMES[c]), `${c} is not named`);
  for (const [c, name] of Object.entries(NAMES)) if (profile.intro.includes(name)) assert.ok(to.has(c), `${name} is named but not shipped to`);
  assert.doesNotMatch(`${profile.headline} ${profile.intro}`, /\d+ countries/);
});

test('every headline of every trade has a text of its own under it', () => {
  const texts = (title) => { let list; bulletin((x) => { list = x; return ''; }, title, {}); return list; }, fallback = texts('New contact for Town');
  for (const [name, { news }] of Object.entries(PROFILES)) for (const h of news) assert.notEqual(texts(`${h} Town`), fallback, `${name}: ${h}`);
});

test('the news of the ordinary website goes on with time, and an old post keeps its number', () => {
  const world = makeWorld(makeSeed(SECRET), loadConfig({ TRAP_PROFILE: 'export' })), handle = makeServices(world), DAY = 86400e3;
  const ask = (now, path) => { const u = new URL(path, 'http://x'); return handle({ host: world.resolve(world.hostName('www')), path: u.pathname, q: u.searchParams, method: 'GET', sid: '0a0b0c0d', requestId: 'R', now, reveals: [], body: '' }); };
  for (const later of [0, 3, 90, 400]) {
    const now = world.epoch + later * DAY, list = [...ask(now, '/news').body.matchAll(/href="(\/news\/\d+)">([\d-]{10})/g)];
    assert.equal(list.length, 8);
    const newest = Date.parse(list[0][2]);
    assert.ok(newest <= now && now - newest < 8 * DAY, `${later} days: newest post of ${list[0][2]}`);
    for (const [, href, day] of list) { const r = ask(now, href); assert.equal(r.status, 200, href); assert.ok(r.body.includes(`/news">News</a>`)); assert.ok(Date.parse(day) <= now); }
    assert.equal(ask(now, '/news/400').body, ask(world.epoch, '/news/400').body, 'a post stays what it was');
    assert.equal(ask(now, `/news/${Number(list[0][1].split('/')[2]) + 1}`).status, 404, 'no post from the future');
  }
});

test('a shipment moves on with time and only forward', () => {
  const world = makeWorld(makeSeed(SECRET), loadConfig({ TRAP_COMPACT: '1', TRAP_PROFILE: 'export' })), handle = makeServices(world), order = ['booked', 'in_transit', 'customs_hold', 'delivered'];
  const ask = (now, path) => { const u = new URL(path, 'http://x'); return JSON.parse(handle({ host: world.resolve(world.hostName('api')), path: u.pathname, q: u.searchParams, method: 'GET', sid: '0a0b0c0d', auth: true, requestId: 'R', now, reveals: [], body: '' }).body); };
  const total = ask(world.epoch, '/v1/shipments').total, old = ask(world.epoch, `/v1/shipments?page=${Math.floor(total / 30)}`).items;
  assert.ok(total > 100);
  const rank = (s) => order.indexOf(s.status);
  for (const item of old.slice(0, 10)) assert.ok(rank(ask(world.epoch, `/v1/shipments/${item.id}`)) >= rank(item), `${item.reference} went backwards`);
});
