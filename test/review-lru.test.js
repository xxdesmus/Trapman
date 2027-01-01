// The rate-limit map holds 20000 buckets. An address that is still asking keeps its
// place, so a flood of others cannot hand it a fresh burst. Its own file: the flood
// is 20000 requests and takes about ten seconds.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadConfig } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { createTrap } from '../src/trap.js';
import { Telemetry } from '../src/telemetry.js';
import { Origins } from '../src/origin.js';
import { Adapt } from '../src/adapt.js';
import { Firewall } from '../src/firewall.js';
import { makeServices } from '../src/services.js';
import { request } from '../scripts/client.js';

test('an address that keeps asking keeps its place in the rate limit', async (t) => {
  // Exercise eviction, not refill. A slow runner can cross a refill boundary
  // between the last two probes even when the original bucket was retained.
  const now = Date.now();
  t.mock.method(Date, 'now', () => now);
  const w = makeWorld(makeSeed('review-lru-secret-review-lru-secret'), loadConfig({ TRAP_COMPACT: '1', TRAP_PROFILE: 'payments' }));
  const cfg = loadConfig({ TRAP_COMPACT: '1', TRAP_PROFILE: 'payments', TRAP_PORT: '0', DASH_PORT: '0', TRAP_DELAY_MS: '0', TRAP_RATE: '0.1', TRAP_BURST: '2', TRAP_TRUST_PROXY: '1' });
  const tele = new Telemetry({ dir: null, maxLogBytes: 1e9, origins: new Origins() });
  const adapt = new Adapt({ world: w, on: false });
  const srv = createTrap({ cfg, world: w, handle: makeServices(w, adapt), telemetry: tele, capture: null, adapt, firewall: new Firewall({ world: w, on: false }) });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;
  const get = (ip) => request(`http://${w.base}:${port}/`, { port, headers: { 'x-forwarded-for': ip } });
  // A failed assertion must still close the server, or the run never ends.
  try {
    // The address spends its burst, then keeps knocking and is refused.
    assert.equal((await get('10.50.0.1')).status, 200);
    assert.equal((await get('10.50.0.1')).status, 200);
    assert.equal((await get('10.50.0.1')).status, 429);

    // 20000 other addresses fill the map past its cap, which is 20000. The first
    // address keeps asking every 500 keys, so its bucket is never the oldest one.
    for (let i = 0; i < 20000; i++) {
      await get(`10.${100 + (i >> 16)}.${(i >> 8) & 255}.${i & 255}`);
      if (i % 500 === 0) await get('10.50.0.1');
    }

    // Still refused: its own bucket was kept, not handed back as a fresh burst.
    assert.equal((await get('10.50.0.1')).status, 429);
    // And a brand new address is still let in, so the limit is not stuck.
    assert.equal((await get('10.99.99.99')).status, 200);
  } finally {
    await srv.close();
  }
});
