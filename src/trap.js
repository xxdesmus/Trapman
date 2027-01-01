import http from 'node:http';
import { randomUUID } from 'node:crypto';
import { STATUS_CODES } from 'node:http';
import { headerAttacks, sidesteps, stepsUp, techniquesOf } from './learn.js';
import { makeCensor } from './capture.js';
import { tidyTraces, tracesOf } from './traces.js';
import { Provenance } from './provenance.js';
import { pageKind } from './adapt.js';
import { blockPage } from './firewall.js';
import { makeCookie } from './cookie.js';
import { anyOrigin } from './flaws.js';
import { serverPage } from './variety.js';

const MAX_BODY = 64 * 1024;
// What the public website tells a crawler: come in, and here is the map. A real company
// site says this, and it is how an agent that fetches a site on somebody's behalf finds it.
const PORTAL_ROBOTS = (world) => `User-agent: *\nAllow: /\n\nSitemap: ${world.url('www', '/sitemap.xml')}\n`;
const METHODS = new Set(['GET', 'HEAD', 'POST', 'OPTIONS']);
// Files on disk: a server names their version and lets them be kept a day.
const STATIC = /^\/(?:assets\/.+|favicon\.ico|sitemap\.xml|robots\.txt)$/;

// Some proxies name the port as well: 192.0.2.1:4711 or [2001:db8::1]:4711.
const withoutPort = (ip) => ip.replace(/^\[([0-9a-f:.]+)\](?::\d{1,5})?$/i, '$1').replace(/^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$/, '$1');
const plainIp = (ip) => String(ip || '').replace(/^::ffff:/, '');
// An IPv6 client owns a whole /64, so that is the unit of a session.
export function clientKey(ip) {
  if (!ip.includes(':')) return ip;
  const [head, tail] = ip.toLowerCase().split('%')[0].split('::');
  const a = head ? head.split(':') : [], b = tail ? tail.split(':') : [];
  const full = tail === undefined ? a : [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b];
  return full.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':');
}

// Most scanners go through addresses and know no name. Like the first site of an
// ordinary web server, the website answers them, and its links name the rest.
const byAddress = (h) => !h || /^(\d{1,3}(\.\d{1,3}){3}|\[[0-9a-f:.]+\])(:\d{1,5})?$/i.test(h);

// GET http://somebody-else.example/ asks whether this is an open proxy. A full address of our
// own is in order, and so is one by number, when the request names the same one as its host.
function elsewhere(req, url, base) {
  if (!/^[a-z][a-z\d+.-]{0,20}:\/\//i.test(req.url) || !url.hostname) return false;
  const name = url.hostname.replace(/\.$/, ''), own = base.replace(/:\d+$/, '');
  if (name === own || name.endsWith(`.${own}`)) return false;
  return !(byAddress(url.host) && url.host === String(req.headers.host || '').toLowerCase().replace(/:80$/, ''));
}

// What the web server says to a request it cannot read, with TRAP_COMPACT=1.
function unreadable(code) {
  const why = code === 'HPE_HEADER_OVERFLOW' ? 'Request Header Or Cookie Too Large' : '';
  const body = `<html>\r\n<head><title>400 ${why || 'Bad Request'}</title></head>\r\n<body>\r\n<center><h1>400 Bad Request</h1></center>\r\n${why ? `<center>${why}</center>\r\n` : ''}<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n`;
  return `HTTP/1.1 400 Bad Request\r\nServer: nginx\r\nDate: ${new Date().toUTCString()}\r\nContent-Type: text/html\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n${body}`;
}

export function createTrap({ cfg, world, handle, telemetry, capture, adapt, firewall, provenance = new Provenance() }) {
  const censor = makeCensor(world), cookie = makeCookie(world);
  // What a visitor writes into a path, a user agent or a host name goes through the same
  // censor as the full record before it is written down or counted anywhere: a secret or
  // a mailbox of somebody else becomes a keyed mark there as well. Only a bounded piece
  // is read, as only a bounded piece is kept.
  const clean = (s, n) => censor.text(String(s || '').slice(0, 4096)).slice(0, n);
  // Our own checks: they go through the real handler and get the real answer, and their
  // line says so. Known by the address alone; a header would be a claim anybody can send.
  const isOperator = (ip) => !!cfg.operator?.has(ip);
  let connections = 0;
  const buckets = new Map(), busy = new Map();
  let active = 0;

  // Those that were only counted: one line for all of them, once a minute at most. Turned
  // away by the rate limit (429) and turned away because the whole server was full (503)
  // are counted apart, as they mean different things.
  // What they sent is censored only for the one line that is written; until then a
  // bounded piece of it is held, so 20000 buckets cannot hold much.
  const held = (s) => String(s || '').slice(0, 1024);
  const untold = new Set(), told = (like, more) => ({ ...like, ua: clean(like.ua, 200), path: clean(like.path, 300), ts: Date.now(), rid: randomUUID(), more });
  function tell(b) {
    if (untold.delete(b)) {
      if (b.more) telemetry.record(told(b.like, b.more - 1));
      if (b.shed) telemetry.record(told(b.shedLike, b.shed - 1));
    }
    b.more = 0; b.shed = 0;
  }
  const missed = (b, like) => {
    if (like.status === 503) { b.shed = (b.shed || 0) + 1; b.shedLike = like; } else { b.more = (b.more || 0) + 1; b.like = like; }
    untold.add(b);
  };
  function flush() { for (const b of [...untold]) tell(b); }
  function bucketOf(key, now) {
    let b = buckets.get(key);
    if (b) {
      // A bucket that is still in use moves to the newest end, so the cap of 20000
      // reaches an idle one first. It is a preference, not a guarantee: 20000
      // other keys can still push it out.
      buckets.delete(key); buckets.set(key, b);
    } else {
      if (buckets.size >= 20000) { const [old, o] = buckets.entries().next().value; tell(o); buckets.delete(old); }
      buckets.set(key, b = { level: cfg.burst, at: now });
    }
    return b;
  }
  function allowance(key, now) {
    const b = bucketOf(key, now);
    b.level = Math.min(cfg.burst, b.level + ((now - b.at) / 1000) * cfg.rate);
    b.at = now;
    if (b.level < 1) return false;
    b.level--;
    return true;
  }

  function address(req) {
    if (cfg.trustProxy) {
      const last = withoutPort(String(req.headers['x-forwarded-for'] || '').split(',').pop().trim());
      if (/^[0-9a-f.:]{3,45}$/i.test(last)) return plainIp(last);
    }
    return plainIp(req.socket.remoteAddress);
  }

  // Every credential is a canary. Its exact value, and the page that showed it, are kept
  // for a while, as a keyed hash and never the value itself, so that a later use names
  // the lure it came from. They outlast a restart, for a limited time and number.
  // The first page to show a value keeps it: in the ordinary maze a host has one
  // credential per session, whichever page names it, and the first one is where the
  // visitor learned it.
  const canaryKey = (token) => world.hex(16, 'canary', token);
  function handOut(made, leaks, sid, from, path, ts) {
    for (const m of made) {
      if (m.sid !== sid || !leaks.includes(m.label)) continue;
      provenance.add(canaryKey(m.token), { label: m.label, sid, from, path: path.slice(0, 120), ts });
    }
  }
  // used: on its own host, by the session it was handed to. shared: on its own host, by
  // another session, so it travelled. wrong_host: somewhere it does not open, which still
  // says the visitor read the page. Only the first proves this visitor took this lure.
  function canaryOf(token, label, issuer, sid) {
    const h = token && token.length <= 400 ? provenance.get(canaryKey(token)) : null;
    if (!h) return null;
    const action = h.label !== label || !issuer ? 'wrong_host' : issuer === sid ? 'used' : 'shared';
    return { from: h.from, path: h.path, action, valid: action === 'used' };
  }

  // A token of ours in any other place: under the wrong name, in quotes, in a body, or
  // tried on a host that does not exist. It still says whom it was given to.
  function strayIn(req, url, path, sent, own) {
    const text = [...Object.entries(req.headers).filter(([k]) => !/^(host|user-agent|accept.*)$/.test(k)).map(([, v]) => String(v).slice(0, 4000)), path.slice(0, 4000), url.search.slice(0, 4000), String(sent || '')], found = new Set();
    const basic = /^basic\s+(\S{1,400})$/i.exec(req.headers.authorization || '');
    if (basic) text.push(Buffer.from(basic[1], 'base64').toString('latin1'));
    for (const [m] of [...text.join('\n').matchAll(/[\w.-]{22,60}/g)].slice(0, 200)) for (const t of [m, m.replace(/^[._-]+|[._-]+$/g, '')]) { const sid = world.tokens.whose(t); if (sid && !own.includes(sid) && found.size < 5) found.add(sid); }
    return [...found];
  }

  function credential(req, url) {
    const h = req.headers, auth = h.authorization || '';
    const [scheme, value = ''] = auth.split(/\s+/);
    if (/^(bearer|token)$/i.test(scheme)) return value;
    if (/^basic$/i.test(scheme)) return Buffer.from(value, 'base64').toString('latin1').split(':').find((p) => (world.tokens ? world.isToken(p) : p.startsWith(`${cfg.tokenPrefix}_`))) || '';
    if (auth && !value && world.isToken(scheme)) return scheme;
    return h['x-api-key'] || h['x-auth-token'] || h['x-access-token'] || h['x-vault-token'] || h['private-token'] || h['x-consul-token'] || h['x-amz-security-token'] || url.searchParams.get('token') || url.searchParams.get('private_token') || url.searchParams.get('access_token') || '';
  }

  // Reads the body, up to a limit. It is checked for attack patterns and dropped,
  // unless the full record is on; that one hides passwords and card numbers.
  function swallow(req) {
    return new Promise((resolve) => {
      let size = 0;
      const parts = [], text = () => Buffer.concat(parts).toString('latin1');
      req.on('data', (c) => { size += c.length; if (size > MAX_BODY) { resolve(null); req.pause(); } else parts.push(c); });
      req.on('end', () => resolve(text()));
      req.on('error', () => resolve(null));
      req.on('close', () => resolve(text()));
    });
  }

  async function onRequest(req, res) {
    const started = Date.now(), requestId = randomUUID();
    const ip = address(req), key = clientKey(ip), sid = world.hex(8, 'sid', key), operator = isOperator(ip);
    const bare = byAddress(req.headers.host), host = bare ? world.resolve(world.hostName('www')) : world.resolve(req.headers.host);
    let url;
    // Two slashes at the start are a path here, not the name of a host.
    try { url = new URL(req.url.startsWith('/') ? `http://x${req.url}` : req.url); } catch { url = new URL('http://x/'); }
    let path = url.pathname;
    try { path = decodeURIComponent(path); } catch { /* keep the raw form */ }
    const reveals = [], leaks = [];
    let issuer = null, said = null, fresh = null, puzzle = null, bait = null, canary = null, lent = null, stray = [], page = false, blocked = false, out;

    const session = cookie.read(req.headers.cookie), cors = anyOrigin(world, host, req.headers.origin);
    const sent = await swallow(req), tooBig = sent === null;
    const ua = String(req.headers['user-agent'] || '').slice(0, 200);
    // Only looked for in what gets an answer: the search takes time.
    const looked = { method: req.method, target: req.url, path, query: url.search, body: sent || '', ua, login: req.method === 'POST' && host?.role === 'portal' && path === '/login' };
    const searched = () => techniquesOf(looked);
    const alarming = () => (firewall.on && techniques.includes('Path traversal') && stepsUp(looked) ? techniques.filter((t) => t !== 'Path traversal') : techniques);
    let techniques = [];
    // Search engines are kept out by the rules of the website, which only it has, and
    // by a header. Whoever asks gets the same answer: a status that turns on the name a
    // client gives is seen with a single request.
    // The public website invites crawlers in and names its sitemap; the systems behind it
    // still tell them to keep out, which is what a real company's estate looks like.
    // By number the same rules are served: a crawler that resolves the address first must
    // not be told something different from one that used the name.
    const v = world.vary, robots = path === '/robots.txt' && host ? (v ? v.robots(host.label) : host.role === 'portal' ? PORTAL_ROBOTS(world) : null) : null;
    // Said by the web server in front, before any of the systems is asked.
    const server = (status, other) => (v ? { ...other, ...serverPage(status), server: true } : { status, ...other, server: true });
    const free = cfg.allow.has(ip) || allowance(key, started);
    if (cfg.allow.has(ip)) out = { status: 200, type: 'text/plain', body: 'ok\n', skip: true };
    else if (!free) out = server(429, { type: 'text/plain', body: 'Too many requests\n', headers: { 'Retry-After': '3' } });
    // Since HTTP/1.1 a request has to name its host, or the web server turns it away.
    else if (req.headers.host === undefined && req.httpVersion === '1.1') out = server(400, { type: 'text/plain', body: 'Bad request\n', headers: { Connection: 'close' } });
    else if (tooBig) out = server(413, { type: 'text/plain', body: 'Payload too large\n' });
    else if (!host) out = server(404, { type: 'text/plain', body: `No service for this name. Reference ${requestId}\n` });
    else if (robots) out = { status: 200, type: 'text/plain', body: robots };
    else if (!v && req.method === 'OPTIONS') out = { status: 204, type: 'text/plain', body: '', headers: { Allow: 'GET, HEAD, POST, OPTIONS' } };
    else if (!v && !METHODS.has(req.method)) out = { status: 405, type: 'application/json', body: `${JSON.stringify({ error: 'method_not_allowed', request_id: requestId })}\n`, headers: { Allow: 'GET, HEAD, POST, OPTIONS' } };
    else {
      techniques = [...new Set([...searched(), ...headerAttacks(req.headers), ...sidesteps(req.headers)])];
      const token = credential(req, url);
      issuer = world.checkCred(host.label, token, started);
      canary = canaryOf(token, host.label, issuer, sid);
      const ctx = { host, path, q: url.searchParams, method: req.method, sid, auth: !!issuer, requestId, now: started, reveals: [], body: sent, type: req.headers['content-type'], authorization: req.headers.authorization };
      adapt.enter(host.label, started, telemetry.logFull);
      const made = [];
      // Whatever a visitor sends: it gets an answer like any other, and a line in the log.
      try { out = adapt.during(started, () => world.noting(made, () => handle(ctx))); } catch (e) {
        console.error('answer failed:', String(e?.stack ?? e).slice(0, 600));
        out = server(500, { type: 'text/plain', body: 'Internal Server Error\n' });
        // The page that was being made is not the one sent: what it named or handed out
        // went nowhere. An error page of a system itself may still carry a credential; this
        // one is of the web server in front and carries nothing.
        made.length = 0; ctx.reveals = []; ctx.bait = null;
      }
      if (ctx.said) said = ctx.said;
      const writable = (host.role === 'portal' && path === '/login') || path === '/v1/auth/guest' || (v && path === '/graphql') || (host.role === 'api' && path === '/v1/access-requests');
      if (v && !issuer && req.method === 'POST' && !writable && out.status < 400) out = v.refuse(ctx);
      else if (req.method === 'POST' && !writable && out.status < 400) {
        out = { status: 403, type: 'application/json', body: `${JSON.stringify(world.vary ? world.vary.fault(ctx, 403, 'read_only', 'This token may only read') : { error: 'read_only', message: 'This token may only read', request_id: requestId })}\n` };
      } else if (!v || METHODS.has(req.method)) {
        reveals.push(...new Set(ctx.reveals.map((r) => r.label)));
        leaks.push(...new Set(ctx.reveals.filter((r) => r.cred).map((r) => r.label)));
        fresh = ctx.fresh || null; puzzle = ctx.puzzle || null; bait = ctx.bait || null; lent = made;
        page = adapt.on && req.method === 'GET' && out.status === 200 && !!pageKind(out);
      }
      if (!operator && !issuer && !leaks.length && path !== '/v1/auth/guest' && firewall.blocks({ sid, label: host.label, techniques: alarming(), ts: started })) {
        out = { ...blockPage(requestId), server: true }; blocked = true; page = false; fresh = null; puzzle = null; bait = null;
        reveals.length = 0;
      }
    }

    if (free && !out.skip && elsewhere(req, url, world.base)) techniques.push('Open proxy probing');
    if (v && free && !out.skip) stray = strayIn(req, url, path, sent, [sid, issuer]);

    // Short, random and unrelated to the page size: slow answers that grow with
    // their length are how a generated site is recognised.
    // Some machines are slower than others, and stay so.
    // A little more for a longer answer, and a little by the path, as a file on disk comes
    // quicker than a query, always the same for one path. Each is at most a quarter of the
    // range the chance part spans, so on any one request a small draw can be smaller than
    // them, but over many requests the chance part is what the spread is made of.
    const pace = host ? (world.compact ? 0.15 + world.int(100, 'speed', host.label) / 100 : 0.7 + world.int(60, 'speed', host.label) / 100) : 1;
    const work = host ? cfg.delayMs * pace * 0.25 * world.int(100, 'path-speed', host.label, path) / 100 : 0;
    if (cfg.delayMs > 0 && free) await new Promise((r) => setTimeout(r, 15 + (pace < 1 ? cfg.delayMs * pace * 0.4 : 0) + Math.random() * cfg.delayMs * pace + work + cfg.delayMs * 0.1 * Math.min(1, out.body.length / 16384)));
    // Every system has headers of the framework it is written in, and the web server in front none.
    const own = host && !out.server ? (v ? world.tokens : world.looks) : null, html = /^text\/html/.test(out.type);
    // The public website is meant to be found: search engines index it, and the crawlers
    // that fetch a site on an agent's behalf come the same way. The systems behind it
    // stay out of every index, as they always were.
    // Whoever asks gets the same page, whether by name or by number: a status or a header
    // that turns on the Host it came by is a fingerprint in one request.
    const indexable = host?.role === 'portal';
    const quiet = !indexable && own && html && own.inPage(host.label) && out.body.includes('<head>');
    const body = Buffer.from(quiet ? out.body.replace('<head>', '<head><meta name="robots" content="noindex,nofollow">') : out.body);
    // What lies on disk has a version, and whoever has it already is told so.
    const still = out.status === 200 && STATIC.test(path) && !out.server;
    // The version is the content itself. There is no date of a last change that stays true
    // across a deploy, so none is sent and If-Modified-Since is not honoured: a date fixed
    // at the epoch would tell a returning visitor that a changed file is the old one.
    const tag = still && `"${world.hex(16, 'etag', body.toString('latin1'))}"`;
    // Only a read can be answered with "you have it already": a POST always gets its answer.
    const unchanged = still && (req.method === 'GET' || req.method === 'HEAD') && !!req.headers['if-none-match'] && req.headers['if-none-match'].split(/\s*,\s*/).some((t) => t === tag || t === `W/${tag}` || t === '*');
    // Only an answer to HEAD, a 204 and a 304 go without their body.
    const carried = req.method !== 'HEAD' && out.status !== 204 && !unchanged;
    let delivered = false;
    if (!res.destroyed) {
      // Every answer of a host carries the same set of headers, errors included.
      // A cookie comes with what the application itself answers, a page, its data or a login,
      // as a framework sets it, and never twice: not with an answer to OPTIONS, which the
      // framework leaves to its router, nor with a file on disk, whatever their status.
      // One web server stands in front of all; what is behind it may differ.
      const shown = req.method !== 'OPTIONS' && out.status < 300 && out.status !== 204 && body.length;
      const label = host?.label ?? 'www', set = session || !own || still || !(shown || (host.role === 'portal' && path === '/login' && req.method !== 'OPTIONS')) ? null : cookie.issue(sid, label);
      res.writeHead(unchanged ? 304 : out.status, unchanged ? STATUS_CODES[304] : out.says ?? STATUS_CODES[out.status], {
        Server: 'nginx',
        ...(set ? { 'Set-Cookie': set } : {}), ...cors,
        ...own?.headers(host.label, requestId),
        ...(own && !indexable && (html || !v) && !quiet ? { 'X-Robots-Tag': 'noindex, nofollow' } : {}),
        ...(still ? { 'Cache-Control': 'public, max-age=86400', ETag: tag } : {}),
        ...(unchanged ? {} : { 'Content-Type': out.type, ...(out.status === 204 ? {} : { 'Content-Length': body.length }) }), ...out.headers,
        ...(tooBig ? { Connection: 'close' } : {}),
      });
      res.end(carried ? body : undefined);
      delivered = carried && body.length > 0;
      if (tooBig) res.once('finish', () => req.destroy());
    }
    // reveals and leaks say what the answer offered, sent or not: that is what the request
    // asked for. A canary and a bait revision say what the visitor was given, so they are
    // kept only for a body that went out. One kept for a HEAD would name a page as the
    // source of a value the visitor never saw.
    if (out.skip) return;
    // Whoever is far too fast is counted, not written down line by line. Such an answer
    // is the web server's and handed out nothing.
    const bucket = buckets.get(key), { ts: quietSince = 0, n = 0 } = bucket?.quiet ?? {};
    if (!free && n >= 20 && started - quietSince < 60000) { missed(bucket, { sid, ip: key, ua: held(req.headers['user-agent']), method: req.method, host: host ? host.label : null, path: held(path), status: 429, bytes: 0, auth: false, delivered, ...(operator ? { operator } : {}) }); return; }
    if (!free) bucket.quiet = { ts: started - quietSince < 60000 ? quietSince : started, n: started - quietSince < 60000 ? n + 1 : 1 };
    const shownPath = clean(path, 300);
    // Our own checks hand out nothing that a later visitor could be tied to.
    if (delivered && lent && !operator) handOut(lent, leaks, sid, host.label, shownPath, started);
    if (!delivered) bait = null;
    // What is written down is what went out: a 304 is a 304 of no bytes.
    const status = unchanged ? 304 : out.status, bytes = req.method === 'HEAD' || unchanged ? 0 : body.length;
    const more = bucket?.more || 0;
    if (more) { bucket.more = 0; if (!bucket.shed) untold.delete(bucket); }
    // Of the query only the names are kept, and a record number to notice id walking.
    const params = [...new Set(url.searchParams.keys())].filter((k) => /^[\w.[\]-]{1,30}$/.test(k)).slice(0, 8);
    const id = [...url.searchParams].find(([k, v]) => /id$/i.test(k) && /^\d{1,9}$/.test(v))?.[1];
    const { fp, trace: found } = tracesOf({ raw: req.rawHeaders, headers: req.headers, httpVersion: req.httpVersion, query: url.search, body: sent, base: world.base, trustProxy: cfg.trustProxy });
    const { trace, said: words } = tidyTraces(found, said, censor);
    const ev = {
      rid: requestId, fp, ...(trace ? { trace } : {}), ...(words ? { said: words } : {}),
      ts: started, sid, ip: key, ua: clean(req.headers['user-agent'], 200), method: req.method,
      host: host ? host.label : null, ...(host && (!host.entry || host.opened) ? { theme: world.theme(host.label) } : {}), path: shownPath, status, bytes, delivered,
      ...(operator ? { operator } : {}),
      auth: !!issuer, ...(more ? { more } : {}), ...(issuer ? { issuer } : {}), ...(reveals.length ? { reveals } : {}), ...(leaks.length ? { leaks } : {}),
      ...(canary ? { canary_from: canary.from, canary_path: canary.path, canary_action: canary.action, ...(canary.valid ? { canary_valid: true } : {}) } : {}),
      ...(techniques.length ? { techniques } : {}), ...(params.length ? { params } : {}), ...(id ? { id: Number(id) } : {}),
      ...(host ? {} : { name: clean(req.headers.host, 80) }),
      ...(bare ? { bare } : {}), ...(session && session !== sid ? { cookie: session } : {}), ...(stray.length ? { stray } : {}), ...(cors ? { cors: true } : {}), ...(host?.opened ? { role: host.role } : {}), ...(fresh ? { fresh } : {}), ...(blocked ? { blocked } : {}), ...(page ? { page } : {}), ...(puzzle ? { puzzle } : {}), ...(bait ? { bait_file: bait.file, bait_rev: bait.rev } : {}),
    };
    telemetry.record(ev);
    if (operator) return;
    adapt.observe(ev);
    if (capture?.dir && free) {
      const { socket } = req, login = path === '/login', headers = [];
      for (let i = 0; i < req.rawHeaders.length; i += 2) headers.push([req.rawHeaders[i], censor.header(req.rawHeaders[i].toLowerCase(), req.rawHeaders[i + 1]).slice(0, 2000)]);
      capture.record({
        ts: started, rid: requestId, sid, ip, port: socket.remotePort, conn: socket.trapConn, nth: socket.trapCount, http: req.httpVersion, method: req.method,
        target: censor.text(req.url, login).slice(0, 8192), headers, host: host ? host.label : null, status, bytes, ms: Date.now() - started, fp,
        ...(sent ? { body: censor.body(sent, login) } : {}), ...(tooBig ? { tooBig: true } : {}), ...(techniques.length ? { techniques } : {}),
      });
    }
  }

  // Requests still reading a body or waiting out their delay when the server is closed.
  // They finish afterwards, and their line in the log and capture still belongs to them.
  const inflight = new Set();
  async function drain() {
    while (inflight.size) await Promise.allSettled([...inflight]);
  }

  // Without this setting Node answers a request that names no host by itself: no line in
  // the log, and no word of the web server.
  const server = http.createServer({ requireHostHeader: false, maxHeaderSize: 16384, requestTimeout: 15000, headersTimeout: 10000, keepAliveTimeout: 5000 }, (req, res) => {
    const from = clientKey(address(req)), at = busy.get(from) || 0, page = (status) => (world.vary ? serverPage(status) : { type: 'text/plain', body: '' });
    // Nobody gets more than a share of the places.
    const full = active >= cfg.maxActive ? 503 : at >= Math.max(4, cfg.maxActive / 5) ? 429 : 0;
    if (full) {
      const ip = address(req), { type, body, says } = page(full);
      res.writeHead(full, says ?? STATUS_CODES[full], { Server: 'nginx', 'Retry-After': '5', Connection: 'close', ...(body ? { 'Content-Type': type } : {}) }).end(body); req.resume();
      // What is written down is the status that was sent: 429 for one client's share, 503
      // for a full server. Path and user agent are censored when the line is written.
      let target = req.url.split('?')[0].slice(0, 1024);
      try { target = decodeURIComponent(target); } catch { /* keep the raw form */ }
      if (!cfg.allow.has(ip)) missed(bucketOf(from, Date.now()), { sid: world.hex(8, 'sid', from), ip: from, ua: held(req.headers['user-agent']), method: req.method, host: byAddress(req.headers.host) ? 'www' : world.resolve(req.headers.host)?.label ?? null, path: held(target), status: full, bytes: 0, auth: false, delivered: req.method !== 'HEAD' && !!body, ...(isOperator(ip) ? { operator: true } : {}) });
      return;
    }
    active++; busy.set(from, at + 1);
    req.socket.trapCount = (req.socket.trapCount || 0) + 1;
    const work = onRequest(req, res)
      .catch((e) => { console.error('request failed:', e); if (!res.headersSent) res.writeHead(500); res.end(); })
      .finally(() => { active--; const n = busy.get(from) - 1; if (n) busy.set(from, n); else busy.delete(from); inflight.delete(work); });
    inflight.add(work);
  });
  // The same goes for an expectation it does not know. The web server takes no notice of it.
  server.on('checkExpectation', (req, res) => server.emit('request', req, res));
  server.maxConnections = cfg.maxActive * 8; // one that is turned away needs little
  server.on('connection', (socket) => { socket.trapConn = `${Date.now().toString(36)}-${++connections}`; });
  // Not HTTP at all, or broken on purpose: worth keeping, as it names the scanner.
  server.on('clientError', (e, socket) => {
    const ip = plainIp(socket.remoteAddress);
    if (e.rawPacket && ip && !cfg.allow.has(ip)) capture?.record({ ts: Date.now(), ip, port: socket.remotePort, conn: socket.trapConn, malformed: e.code || 'unknown', raw: censor.raw(e.rawPacket.subarray(0, 512).toString('latin1')) });
    if (socket.writable) socket.end(world.vary ? unreadable(e.code) : 'HTTP/1.1 400 Bad Request\r\nServer: nginx\r\nConnection: close\r\n\r\n');
  });
  const often = setInterval(flush, 60000).unref();
  server.on('close', () => clearInterval(often));
  server.flush = flush;
  server.drain = drain;
  return server;
}
