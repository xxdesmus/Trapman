// A greedy scripted visitor, to watch the maze and the dashboard at work.
import { loadConfig, loadSecret } from '../src/config.js';
import { makeSeed } from '../src/seed.js';
import { makeWorld } from '../src/world.js';
import { hunt } from './client.js';

const cfg = loadConfig(), maxRequests = Number(process.argv[2] || 400);
const isToken = cfg.compact ? makeWorld(makeSeed(loadSecret(cfg)), cfg).isToken : null;
let last;
for await (const step of hunt({ domain: cfg.domain, port: cfg.port, tokenPrefix: cfg.tokenPrefix, isToken, maxRequests, headers: { 'user-agent': 'traphouse-sim/1' } })) {
  console.log(`level ${String(step.level).padStart(3)}  ${step.label.padEnd(24)} ${step.sent} requests so far`);
  last = step;
}
console.log(last?.next ? `Stopped at the limit of ${maxRequests} requests; the maze goes on at ${last.next}` : 'Stopped: no further clue found');
