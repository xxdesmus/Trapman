import { createHash, randomBytes } from 'node:crypto';
import { link, open, readdir, readFile, rename, rm, stat } from 'node:fs/promises';
import { join } from 'node:path';

// The files of the event log in its directory, and what the collector that ships them leaves there.
//
//   events.jsonl                the active segment, the only one that is written to
//   events.<seq, 10 digits>.jsonl  sealed segments, never written again
//   .events.next.tmp            the next active segment while it is being made
//   events.checkpoint           the numbers up to a place in the log, so a restart reads only the rest
//   events.pruned               what was deleted, so the numbers can say they are incomplete
//   collector.ack               written by the collector: "<seq>\n", every sealed segment up to it is shipped
//
// A segment made with rotation on starts with one header line. A headerless events.jsonl is
// the log from before segments, sequence 0. Nothing else in the directory is touched.
export const ACTIVE = 'events.jsonl', NEXT = '.events.next.tmp', CHECKPOINT = 'events.checkpoint', PRUNED = 'events.pruned', ACK = 'collector.ack';
const SEALED = /^events\.(\d{10})\.jsonl$/;
const HEADER = /^\{"log":1,"gen":"([0-9a-f]{32})","seq":(\d{1,10}),"ts":\d{1,15}\}$/;
const MAX_SEQ = 9999999999;

export const sealedName = (seq) => `events.${String(seq).padStart(10, '0')}.jsonl`;

export function header(seq, ts = Date.now()) {
  if (!Number.isSafeInteger(seq) || seq < 1 || seq > MAX_SEQ) throw new Error(`No segment number ${seq}`);
  const gen = randomBytes(16).toString('hex');
  return { gen, line: `${JSON.stringify({ log: 1, gen, seq, ts })}\n` };
}

// The header of a segment, or null for one without.
export async function headerOf(file) {
  const f = await open(file, 'r');
  try {
    const buf = Buffer.alloc(256), { bytesRead } = await f.read(buf, 0, 256, 0), end = buf.subarray(0, bytesRead).indexOf(0x0a);
    const m = end > 0 && HEADER.exec(buf.toString('latin1', 0, end));
    return m ? { gen: m[1], seq: Number(m[2]), bytes: end + 1 } : null;
  } finally { await f.close(); }
}

export async function sealedSegments(dir) {
  const out = [];
  for (const name of await readdir(dir)) {
    const m = SEALED.exec(name);
    if (!m) continue;
    const s = await stat(join(dir, name)).catch(() => null);
    if (s?.isFile()) out.push({ seq: Number(m[1]), file: join(dir, name), bytes: s.size, ino: s.ino, dev: s.dev });
  }
  return out.sort((a, b) => a.seq - b.seq);
}

// The last sealed segment the collector has shipped, or null for none or anything unreadable.
export async function readAck(dir) {
  const text = await readFile(join(dir, ACK), 'latin1').catch(() => null);
  const m = text !== null && /^(\d{1,10})\n?$/.exec(text);
  return m ? Number(m[1]) : null;
}

// Written whole or not at all, and on the disk before it takes the place of the old one.
export async function writeDurable(file, data) {
  const tmp = `${file}.tmp`, f = await open(tmp, 'w', 0o600);
  try { await f.writeFile(data); await f.sync(); } finally { await f.close(); }
  await rename(tmp, file);
}

export async function syncDir(dir) {
  const d = await open(dir, 'r').catch(() => null);
  if (d) try { await d.sync(); } catch { /* not every file system syncs a directory */ } finally { await d.close(); }
}

// Seals the active segment under its number and puts a new one with `next` in its place.
// The sealed name exists before the active one changes, so the active name is never missing.
// A link that is already there from an earlier attempt counts when it is the same file.
export async function rotate(dir, seq, next) {
  const active = join(dir, ACTIVE), sealed = join(dir, sealedName(seq)), tmp = join(dir, NEXT);
  const f = await open(tmp, 'w', 0o600);
  try { await f.writeFile(next); await f.sync(); } finally { await f.close(); }
  try {
    try { await link(active, sealed); } catch (e) {
      if (e.code !== 'EEXIST') throw e;
      const [a, b] = await Promise.all([stat(active), stat(sealed)]);
      if (a.ino !== b.ino || a.dev !== b.dev) throw new Error(`${sealedName(seq)} exists already and is another file`);
    }
    await rename(tmp, active);
  } catch (e) { await rm(tmp, { force: true }); throw e; }
  await syncDir(dir);
  return sealed;
}

// What identifies the bytes up to `offset`: its first and its last few KiB.
export async function fingerprint(file, offset) {
  const f = await open(file, 'r');
  try {
    const hash = createHash('sha256').update(String(offset)), head = Math.min(offset, 4096), tail = Math.min(offset, 4096);
    const a = Buffer.alloc(head), b = Buffer.alloc(tail);
    if ((await f.read(a, 0, head, 0)).bytesRead !== head || (await f.read(b, 0, tail, offset - tail)).bytesRead !== tail) return null;
    return hash.update(a).update(b).digest('hex');
  } finally { await f.close(); }
}
