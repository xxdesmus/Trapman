import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readdir, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadConfig } from '../src/config.js';
import { startApp } from '../src/app.js';
import { request } from '../scripts/client.js';

const SECRET = 'test-secret-test-secret-test-secret';

test('a request that is still waiting when the server closes keeps its log and capture line', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'traphouse-'));
  const app = await startApp(loadConfig({ TRAP_DATA_DIR: dir, TRAP_PORT: '0', DASH_PORT: '0', TRAP_DELAY_MS: '200', TRAP_RATE: '10000', TRAP_BURST: '100000', TRAP_CAPTURE: '1' }), SECRET);
  const random = Math.random;
  Math.random = () => 1; // the request waits about 215 ms, so close lands while it is still in the delay
  try {
    const pending = request(`http://www.tarnwick.localhost:${app.port}/`, { port: app.port }).catch(() => {});
    await new Promise((r) => setTimeout(r, 40));
    await app.close();
    assert.match(await readFile(join(dir, 'events.jsonl'), 'utf8'), /"path":"\/"/);
    const files = await readdir(join(dir, 'capture'));
    const capture = (await Promise.all(files.filter((f) => f.endsWith('.jsonl')).map((f) => readFile(join(dir, 'capture', f), 'utf8')))).join('');
    assert.match(capture, /"target":"\/"/);
    await pending;
  } finally {
    Math.random = random;
  }
});
