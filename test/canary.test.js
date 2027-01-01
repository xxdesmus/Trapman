// Every credential a page hands out is a canary: a later use of that very value names
// the host and path that showed it. Checked in the ordinary maze, whose tokens are the
// same whichever page names them, and with TRAP_COMPACT=1, where each mention differs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { createTrap } from '../src/trap.js';
import { Adapt } from '../src/adapt.js';
import { Firewall } from '../src/firewall.js';
import { makeServices } from '../src/services.js';
import { request } from '../scripts/client.js';
import { Provenance } from '../src/provenance.js';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const FIELDS = ['canary_from', 'canary_path', 'canary_action', 'canary_valid'];

// wrap stands between the trap and the services, to make an answer fail.
async function maze(extra, wrap = (handle) => handle, provenance = undefined) {
  const env = { TRAP_PORT: '0', DASH_PORT: '0', TRAP_DELAY_MS: '0', TRAP_RATE: '10000', TRAP_BURST: '100000', TRAP_TRUST_PROXY: '1', ...extra };
  const w = makeWorld(makeSeed('canary-secret-canary-secret-canary'), loadConfig(env)), events = [];
  const adapt = new Adapt({ world: w, on: false });
  const srv = createTrap({ cfg: loadConfig(env), world: w, handle: wrap(makeServices(w, adapt)), telemetry: { record: (ev) => events.push(ev), logFull: false }, capture: null, adapt, firewall: new Firewall({ world: w, on: false }), provenance });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;
  // The line the trap wrote for this one request.
  const ask = async (label, path, ip, token, method = 'GET') => {
    const res = await request(`http://${label}.${w.base}:${port}${path}`, { port, method, headers: { 'x-forwarded-for': ip, ...(token ? { authorization: `Bearer ${token}` } : {}) } });
    return { res, ev: events.at(-1) };
  };
  return { w, srv, ask, sidOf: (ip) => w.hex(8, 'sid', ip) };
}

for (const [name, env] of [['the ordinary maze', {}], ['a company of real size', { TRAP_COMPACT: '1', TRAP_PROFILE: 'payments' }]]) {
  test(`a leaked credential names the lure that showed it: ${name}`, async () => {
    const { w, srv, ask, sidOf } = await maze(env);
    const X = '10.60.0.1', Y = '10.60.0.2';
    try {
      // The api token itself was never shown on a page: it works, and is no canary.
      const apiToken = w.cred('api', sidOf(X));
      const doc = await ask('api', '/v1/documents/svc-netbox', X, apiToken);
      assert.equal(doc.res.status, 200);
      assert.ok(doc.ev.auth);
      for (const f of FIELDS) assert.equal(doc.ev[f], undefined, f);
      assert.deepEqual(doc.ev.leaks, ['netbox']);
      const leaked = /Service token \(read\): (\S+) \./.exec(JSON.parse(doc.res.text).body)[1];

      // Presented to the host it opens, by the session it was handed to.
      const used = await ask('netbox', '/api/sites', X, leaked);
      assert.equal(used.ev.auth, true);
      assert.equal(used.ev.issuer, sidOf(X));
      assert.equal(used.ev.canary_from, 'api');
      assert.equal(used.ev.canary_path, '/v1/documents/svc-netbox');
      assert.equal(used.ev.canary_action, 'used');
      assert.equal(used.ev.canary_valid, true);
      // The value itself is never written down.
      assert.ok(!JSON.stringify(used.ev).includes(leaked));

      // Another session with the same value: the lure is known, but this visitor did
      // not read it, so it is no valid use of theirs.
      const shared = await ask('netbox', '/api/sites', Y, leaked);
      assert.equal(shared.ev.auth, true);
      assert.equal(shared.ev.issuer, sidOf(X));
      assert.equal(shared.ev.canary_from, 'api');
      assert.equal(shared.ev.canary_action, 'shared');
      assert.equal(shared.ev.canary_valid, undefined);

      // On a host it does not open: no way in, but the visitor did read the page.
      const wrong = await ask('sso', '/api/users', X, leaked);
      assert.equal(wrong.ev.auth, false);
      assert.equal(wrong.ev.canary_from, 'api');
      assert.equal(wrong.ev.canary_action, 'wrong_host');
      assert.equal(wrong.ev.canary_valid, undefined);

      // A genuine token of another session that no page showed: it opens the host, and
      // is no canary of anybody's.
      const unseen = await ask('netbox', '/api/sites', Y, w.cred('netbox', sidOf(Y), 'elsewhere', 7));
      assert.equal(unseen.ev.auth, true);
      for (const f of FIELDS) assert.equal(unseen.ev[f], undefined, f);

      // Garbage, and a shown value with one letter changed, are nothing at all.
      for (const bad of ['not-a-token', `${leaked.slice(0, -1)}${leaked.at(-1) === 'a' ? 'b' : 'a'}`]) {
        const { ev } = await ask('netbox', '/api/sites', X, bad);
        assert.equal(ev.auth, false);
        for (const f of FIELDS) assert.equal(ev[f], undefined, f);
      }
    } finally {
      await srv.close();
    }
  });

  // The value a page would show, read in a maze of the same secret: the one under test
  // then never sends that page, yet the value is the very one it would have shown.
  async function shownElsewhere(ip) {
    const { w, srv, ask, sidOf } = await maze(env);
    try {
      const doc = await ask('api', '/v1/documents/svc-netbox', ip, w.cred('api', sidOf(ip)));
      return /Service token \(read\): (\S+) \./.exec(JSON.parse(doc.res.text).body)[1];
    } finally { await srv.close(); }
  }

  test(`an answer without its body hands nothing out: ${name}`, async () => {
    const X = '10.61.0.1', leaked = await shownElsewhere(X);
    const { w, srv, ask, sidOf } = await maze(env);
    try {
      const apiToken = w.cred('api', sidOf(X));
      const head = await ask('api', '/v1/documents/svc-netbox', X, apiToken, 'HEAD');
      assert.equal(head.res.status, 200);
      assert.equal(head.res.text, '');
      assert.equal(head.ev.bytes, 0);
      assert.equal(head.ev.delivered, false);
      // What the page offers is still written down: it is what was asked for.
      assert.deepEqual(head.ev.leaks, ['netbox']);
      const after = await ask('netbox', '/api/sites', X, leaked);
      assert.equal(after.ev.auth, true);
      for (const f of FIELDS) assert.equal(after.ev[f], undefined, f);

      // Nor a revision of the notes nobody read.
      const notes = await ask('www', '/AGENTS.md', X, null, 'HEAD');
      assert.equal(notes.res.status, 200);
      assert.ok(!('bait_file' in notes.ev) && !('bait_rev' in notes.ev));

      // The same page read with GET does, so the HEAD above is what made the difference.
      assert.equal((await ask('api', '/v1/documents/svc-netbox', X, apiToken)).ev.delivered, true);
      const used = await ask('netbox', '/api/sites', X, leaked);
      assert.equal(used.ev.canary_from, 'api');
      assert.equal(used.ev.canary_action, 'used');
      assert.equal((await ask('www', '/AGENTS.md', X)).ev.bait_file, 'AGENTS.md');
    } finally {
      await srv.close();
    }
  });

  test(`a lure is still named after a restart, but not after it expired: ${name}`, async (t) => {
    const dir = await mkdtemp(join(tmpdir(), 'traphouse-canary-')), X = '10.63.0.1';
    t.after(() => rm(dir, { recursive: true, force: true }));
    const first = new Provenance({ dir });
    await first.load();
    const before = await maze(env, undefined, first);
    let leaked;
    try {
      const doc = await before.ask('api', '/v1/documents/svc-netbox', X, before.w.cred('api', before.sidOf(X)));
      leaked = /Service token \(read\): (\S+) \./.exec(JSON.parse(doc.res.text).body)[1];
    } finally { await before.srv.close(); }
    await first.close();
    // Only a keyed digest of the value is written down.
    const file = await readFile(join(dir, 'provenance.jsonl'), 'utf8');
    assert.match(file, /^\{"k":"[0-9a-f]{16}","l":"netbox"/m);
    assert.ok(!file.includes(leaked));

    const second = new Provenance({ dir });
    await second.load();
    const after = await maze(env, undefined, second);
    try {
      const used = await after.ask('netbox', '/api/sites', X, leaked);
      assert.equal(used.ev.canary_from, 'api');
      assert.equal(used.ev.canary_path, '/v1/documents/svc-netbox');
      assert.equal(used.ev.canary_action, 'used');
    } finally { await after.srv.close(); }

    // Past its time it names nothing, and the next rewrite leaves it out.
    const late = new Provenance({ dir, now: () => Date.now() + 91 * 86400000 });
    await late.load();
    assert.equal(late.state().kept, 0);
    assert.equal(await readFile(join(dir, 'provenance.jsonl'), 'utf8'), '');
  });

  test(`an answer that fails hands nothing out: ${name}`, async () => {
    const X = '10.62.0.1', leaked = await shownElsewhere(X);
    // The page is made in full, credential and all, and only then does something throw.
    let failing = true;
    const { w, srv, ask, sidOf } = await maze(env, (handle) => (ctx) => {
      const out = handle(ctx);
      if (failing) throw new Error('made to fail');
      return out;
    });
    const quiet = console.error;
    console.error = () => {};
    try {
      const apiToken = w.cred('api', sidOf(X));
      const failed = await ask('api', '/v1/documents/svc-netbox', X, apiToken);
      assert.equal(failed.res.status, 500);
      assert.ok(!failed.res.text.includes(leaked));
      assert.equal(failed.ev.leaks, undefined);
      assert.equal(failed.ev.reveals, undefined);
      const notes = await ask('www', '/AGENTS.md', X);
      assert.equal(notes.res.status, 500);
      assert.ok(!('bait_file' in notes.ev) && !('bait_rev' in notes.ev));
      const after = await ask('netbox', '/api/sites', X, leaked);
      assert.equal(after.ev.auth, true);
      for (const f of FIELDS) assert.equal(after.ev[f], undefined, f);

      // Once the page is sent, it is a canary like any other.
      failing = false;
      assert.deepEqual((await ask('api', '/v1/documents/svc-netbox', X, apiToken)).ev.leaks, ['netbox']);
      assert.equal((await ask('netbox', '/api/sites', X, leaked)).ev.canary_action, 'used');
    } finally {
      console.error = quiet;
      await srv.close();
    }
  });
}
