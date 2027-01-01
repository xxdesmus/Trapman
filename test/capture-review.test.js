// The capture.js findings from the review. The baseline for the four reported defects
// is the branch the review was written on (PR #59), not main: three of them were
// introduced there. Against main only the encoded-name test fails.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { makeCensor } from '../src/capture.js';

const SECRET = 'a-secret-for-the-tests-0123456789abcdef';
let app, censor;
before(async () => {
  app = await startApp(loadConfig({ TRAP_PORT: '0', DASH_PORT: '0', TRAP_DATA_DIR: await mkdtemp(join(tmpdir(), 'traphouse-')) }), SECRET);
  censor = makeCensor(app.world);
});
after(() => app.close());

// A line that would hang the censor has to be bounded by a deadline, not a clock: the
// censor is synchronous, so it runs in a child process with a hard timeout. The
// timing inside is CPU time, which does not move when other tests take the processor.
const timed = async (input) => {
  const code = `
    import { mkdtemp } from 'node:fs/promises';
    import { tmpdir } from 'node:os';
    import { join } from 'node:path';
    import { startApp } from '${process.cwd()}/src/app.js';
    import { loadConfig } from '${process.cwd()}/src/config.js';
    import { makeCensor } from '${process.cwd()}/src/capture.js';
    const app = await startApp(loadConfig({ TRAP_PORT: '0', DASH_PORT: '0', TRAP_DATA_DIR: await mkdtemp(join(tmpdir(), 'traphouse-')) }), '${SECRET}');
    const c = makeCensor(app.world);
    const s = await new Promise((r) => { let b = ''; process.stdin.setEncoding('utf8'); process.stdin.on('data', (d) => b += d); process.stdin.on('end', () => r(b)); });
    const began = process.cpuUsage();
    const out = c.text(s, true);
    const { user, system } = process.cpuUsage(began);
    process.stdout.write(JSON.stringify({ ms: (user + system) / 1000, out }));
    await app.close();
  `;
  return new Promise((resolve, reject) => {
    const child = execFile(process.execPath, ['--input-type=module', '-e', code], { timeout: 20000, maxBuffer: 32 * 1024 * 1024 }, (err, stdout) => {
      if (err) reject(new Error(`timed out or failed: ${err.message}`));
      else resolve(JSON.parse(stdout));
    });
    child.stdin.end(input);
  });
};

test('a JSON array of empty strings does not hang the censor, and a real array is still hidden', async () => {
  const hang = '"pass":[' + '""     '.repeat(20) + 'x';
  const { ms } = await timed(hang);
  assert.ok(ms < 1000, `took ${Math.round(ms)}ms of cpu`);
  // The array form itself must still be redacted, or removing it would pass the above.
  const out = censor.text('{"pass":["hunter2secret","other"],"n":1}', true);
  assert.ok(!out.includes('hunter2secret') && !out.includes('other'), out);
  assert.ok(out.endsWith('"n":1}'), out);
});

test('a long row of escaped separators stays fast', async () => {
  const s = 'card%3D'.repeat(9000) + '!';
  const { ms, out } = await timed(s);
  // PR #59 took ~1.4s of cpu here; the linear scan takes ~10ms.
  assert.ok(ms < 400, `took ${Math.round(ms)}ms of cpu`);
  // The text is not destroyed: whatever is hidden, the row is still there.
  assert.ok(out.length > s.length / 4, `out ${out.length} of ${s.length}`);
  assert.ok(out.endsWith('!'), 'the end of the line is kept');
});

test('a long row of name= lines stays fast and each real part is redacted', async () => {
  const s = ('name=' + 'pwd'.repeat(20) + '\n').repeat(4000);
  const { ms } = await timed(s);
  // PR #59 took ~2.9s of cpu here.
  assert.ok(ms < 400, `took ${Math.round(ms)}ms of cpu`);
  // A part with a value behind a blank line is hidden; the name and the blank stay.
  const part = censor.text('name="password"\n\nhunter2secret\n', true);
  assert.ok(!part.includes('hunter2secret'), part);
  assert.ok(part.includes('name="password"') && part.includes('\n\n'), part);
  // Repeated name= lines with no blank line are not parts and keep their text.
  const bare = 'name=pwd\nname=pwd\nname=pwd\n';
  assert.equal(censor.text(bare, true), bare);
});

test('a name written with escapes is still caught, and only the value changes', () => {
  for (const s of ['user=admin&p%61ssword=hunter2secret', 'user[p%61ssword]=hunter2secret', 'p%61ssword[]=hunter2secret', 'p%61ssword%3Dhunter2secret']) {
    const out = censor.text(s, true);
    assert.ok(!out.includes('hunter2secret'), `${s} -> ${out}`);
    assert.match(out, /\[hidden:[0-9a-f]{10}\]/, `${s} -> ${out}`);
    // Everything outside the value is byte-identical.
    assert.equal(out.replace(/\[hidden:[0-9a-f]{10}\]/g, 'X'), s.replace(/hunter2secret/, 'X'), `${s} -> ${out}`);
  }
});

test('an escaped value ends at an escaped delimiter', () => {
  const out = censor.text('q=p%61ssword%3Dsecret123%26mode%3Dreadonly', true);
  assert.ok(!out.includes('secret123'), out);
  assert.ok(out.includes('mode%3Dreadonly'), 'the next field stays readable');
});

test('a long credential behind an escaped name is still hidden', () => {
  const key = 'a'.repeat(1025);
  const out = censor.text(`t%6Fken=${key}`, true);
  assert.ok(!out.includes(key), out.slice(0, 60));
  assert.match(out, /^t%6Fken=\[hidden:[0-9a-f]{10}\]$/);
});

test('an escaped name right after a query mark, and the field after it, are both caught', () => {
  const first = censor.text('/?t%6Fken=AbCd1234xyz9AbCd1234', true);
  assert.ok(!first.includes('AbCd1234xyz9AbCd1234'), first);
  const both = censor.text('p%61ssword%3Dsecret123%26t%6Fken%3DAbCd1234xyz9AbCd1234', true);
  assert.ok(!both.includes('secret123'), both);
  assert.ok(!both.includes('AbCd1234xyz9AbCd1234'), both);
});

test('a credential carrying escaped key characters is still hidden', () => {
  const out = censor.text('p%61ssword%3DAbCd1234xyz9%2Ftail', true);
  assert.ok(!out.includes('AbCd1234xyz9'), out);
});

test('an escaped token name inside a longer name is still caught', () => {
  // accessToken / refreshToken: the name ends in `token`, so the value is hidden.
  for (const s of ['accessT%6Fken=abcdefghijklmnop', 'refreshT%6Fken=abcdefghijklmnop']) {
    const out = censor.text(s, true);
    assert.ok(!out.includes('abcdefghijklmnop'), `${s} -> ${out}`);
  }
});

test('a long escaped credential is hidden whole, not just its start', () => {
  const value = '%2F'.repeat(40) + 'abcdefghijklmno';
  const out = censor.text(`p%61ssword=${value}`, true);
  assert.ok(!out.includes('ijklmno'), out);
  assert.ok(!out.includes('abcdefghijklmno'), out);
});

test('a row of escaped separators followed by semicolons stays fast', async () => {
  const s = ('card%3D' + 'a'.repeat(128) + ';').repeat(1000);
  const { ms } = await timed(s);
  assert.ok(ms < 2000, `took ${Math.round(ms)}ms of cpu`);
});

test('an empty value after an escaped name does not throw', () => {
  for (const s of ['t%6Fken=&x=1', 'p%61ssword=&x=1', 'p%61ssword%3D&x=1']) assert.equal(censor.text(s, true), s, s);
});

test('a harmless query value is not mistaken for a secret', () => {
  for (const s of [
    '/api/token?grant_type=client_credentials&scope=a%20b',
    '/x?q=a%20b&token_type=access_token',
    'next=%2Fapi%2Ftoken%3Fgrant_type%3Dclient_credentials',
  ]) assert.equal(censor.text(s, true), s, s);
});

test('a part with four headers, CRLF, or an uppercase name is handled', () => {
  const four = censor.text('name="password"\nA: 1\nB: 2\nC: 3\nD: 4\n\nhunter2secret', true);
  assert.ok(!four.includes('hunter2secret'), four);
  const upper = censor.text('NAME="password"\n\nhunter2secret', true);
  assert.ok(!upper.includes('hunter2secret'), upper);
  const crlf = censor.text('name="password"\r\n\r\nhunter2secret\r\n--x', true);
  assert.ok(!crlf.includes('hunter2secret'), crlf);
  assert.ok(crlf.endsWith('\r\n--x'), 'the line ending of the value is left as it was');
});
