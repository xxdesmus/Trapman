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
  const telemetry = new Telemetry({ dir: persist ? cfg.dataDir : null, maxLogBytes: cfg.maxLogBytes, origins, restore: (ev) => adapt.restore(ev) });
  const capture = new Capture({ dir: persist && cfg.capture ? join(cfg.dataDir, 'capture') : null, maxBytes: cfg.maxCaptureBytes });
  await capture.load({ version: VERSION, node: process.version, domain: cfg.domain, epoch: cfg.epoch });
  const trap = createTrap({ cfg, world, handle: makeServices(world, adapt), telemetry, capture, adapt, firewall: new Firewall({ world, on: cfg.firewall }) });
  // The log can take minutes to read back. Meanwhile the port is open and says what a busy web server
  // says, so the proxy in front does not answer with its own error; nothing is counted or written then.
  const serve = trap.listeners('request');
  let ready = false;
  trap.removeAllListeners('request');
  trap.on('request', (req, res) => {
    if (ready) { for (const f of serve) f.call(trap, req, res); return; }
    res.writeHead(503, { Server: 'nginx', 'Retry-After': '5', Connection: 'close' }).end(); req.resume();
  });
  const port = await listen(trap, cfg.port, cfg.host);
  try { await telemetry.load(); } catch (e) { trap.close(); trap.closeAllConnections(); throw e; }
  adapt.write = (line) => telemetry.append(`${JSON.stringify(line)}\n`);
  ready = true;
  const access = new Access(persist ? cfg.dataDir : null);
  const dash = createDashboard({ access, telemetry, capture, adapt, firewall: cfg.firewall, domain: cfg.domain, company: cfg.company });
  const dashPort = await listen(dash, cfg.dashPort, cfg.dashHost);
  const close = async () => {
    for (const s of [trap, dash]) { s.close(); s.closeAllConnections(); }
    // Let requests that are still reading or waiting finish their log line first.
    await trap.drain();
    trap.flush();
    while (telemetry.writing) await telemetry.writing;
    await capture.writing;
  };
  return { access, telemetry, world, port, dashPort, close, flush: trap.flush };
}
