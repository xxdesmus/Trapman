import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { makeSeed } from './seed.js';
import { makeWorld } from './world.js';
import { makeServices } from './services.js';
import { Telemetry } from './telemetry.js';
import { Origins } from './origin.js';
import { Capture } from './capture.js';
import { Adapt } from './adapt.js';
import { Firewall } from './firewall.js';
import { createTrap } from './trap.js';
import { Access } from './access.js';
import { Provenance } from './provenance.js';
import { createDashboard } from './dashboard.js';

const VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
const listen = (server, port, host) => new Promise((resolve, reject) => {
  server.once('error', reject);
  server.listen(port, host, () => { server.off('error', reject); resolve(server.address().port); });
});

export async function startApp(cfg, secret, { persist = true } = {}) {
  const origins = new Origins();
  // Optional: without a readable file the maze runs, only without network names.
  await origins.load(cfg.asnFile).catch((e) => console.error(`Address data not loaded: ${e.message}`));
  const world = makeWorld(makeSeed(secret), cfg);
  const adapt = new Adapt({ world, on: cfg.adapt, times: cfg.adaptTimes });
  // A checkpoint holds the numbers, not what adapt learned from every request: with adapt on the
  // whole log is read at every start.
  const telemetry = new Telemetry({
    dir: persist ? cfg.dataDir : null, maxLogBytes: cfg.maxLogBytes, origins, restore: (ev) => adapt.restore(ev), operator: cfg.operator ?? null,
    segmentBytes: cfg.segmentBytes ?? 0, prune: !!cfg.prune, checkpointMs: cfg.checkpointMs ?? 0, checkpointOff: cfg.adapt && cfg.checkpointMs ? 'TRAP_ADAPT reads the whole log' : null,
  });
  const capture = new Capture({ dir: persist && cfg.capture ? join(cfg.dataDir, 'capture') : null, maxBytes: cfg.maxCaptureBytes, days: cfg.captureDays ?? 0 });
  await capture.load({ version: VERSION, node: process.version, domain: cfg.domain, epoch: cfg.epoch });
  const provenance = new Provenance({ dir: persist ? cfg.dataDir : null });
  await provenance.load();
  const trap = createTrap({ cfg, world, handle: makeServices(world, adapt), telemetry, capture, adapt, provenance, firewall: new Firewall({ world, on: cfg.firewall }) });
  // The log can take a while to read back. Meanwhile the port is open and says what a busy web server
  // says, so the proxy in front does not answer with its own error; nothing is counted or written then,
  // but how many were turned away goes into the log once it is read.
  const serve = trap.listeners('request'), begun = Date.now(), turned = { rejected: 0, first: null, last: null };
  let ready = false;
  trap.removeAllListeners('request');
  trap.on('request', (req, res) => {
    if (ready) { for (const f of serve) f.call(trap, req, res); return; }
    const now = Date.now();
    turned.rejected++; turned.first ??= now; turned.last = now;
    res.writeHead(503, { Server: 'nginx', 'Retry-After': '5', Connection: 'close' }).end(); req.resume();
  });
  const port = await listen(trap, cfg.port, cfg.host);
  try { await telemetry.load(); } catch (e) { trap.close(); trap.closeAllConnections(); throw e; }
  adapt.write = (line) => telemetry.append(`${JSON.stringify(line)}\n`);
  ready = true;
  telemetry.started({ ms: Date.now() - begun, ...turned });
  const access = new Access(persist ? cfg.dataDir : null);
  const dash = createDashboard({ access, telemetry, capture, adapt, firewall: cfg.firewall, domain: cfg.domain, company: cfg.company });
  const dashPort = await listen(dash, cfg.dashPort, cfg.dashHost);
  const close = async () => {
    for (const s of [trap, dash]) { s.close(); s.closeAllConnections(); }
    // Let requests that are still reading or waiting finish their log line first.
    await trap.drain();
    trap.flush();
    await telemetry.close();
    await capture.writing;
    await provenance.close();
  };
  return { access, telemetry, world, port, dashPort, close, flush: trap.flush };
}
