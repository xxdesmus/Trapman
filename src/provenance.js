import { appendFile, readFile, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { endLine } from './capture.js';

const DAY = 86400000;
const KEY = /^[0-9a-f]{16}$/, SID = /^[0-9a-f]{8}$/;
const text = (v, n) => typeof v === 'string' && v.length <= n;

// Which page handed out which synthetic credential, so that a use after a restart still
// names its lure. Kept under a keyed digest of the credential, never the value, with the
// host, the session it was given to and the page, for a limited time and number.
// The file only ever grows by new entries; it is rewritten whole once it holds twice as
// many lines as are kept, through a temporary file, so a crash leaves one of the two.
export class Provenance {
  constructor({ dir = null, max = 50000, days = 90, now = Date.now } = {}) {
    this.file = dir ? join(dir, 'provenance.jsonl') : null;
    this.max = max; this.ttl = days * DAY; this.now = now;
    this.map = new Map(); this.lines = 0; this.pending = []; this.writing = null; this.dropped = 0; this.error = null;
  }
  async load() {
    if (!this.file) return;
    let body;
    try { await endLine(this.file); body = await readFile(this.file, 'utf8'); } catch (e) { this.error = e.code || String(e); return; }
    const now = this.now();
    for (const line of body.split('\n')) {
      if (!line) continue;
      this.lines++;
      let e;
      try { e = JSON.parse(line); } catch { continue; }
      if (!KEY.test(e?.k) || !SID.test(e.s) || !text(e.l, 80) || !text(e.f, 80) || !text(e.p, 120) || !Number.isFinite(e.t) || now - e.t > this.ttl) continue;
      this.put(e.k, { label: e.l, sid: e.s, from: e.f, path: e.p, ts: e.t });
    }
    if (this.lines > this.map.size * 2) { this.writing = this.drain(true); await this.writing; }
  }
  put(k, v) {
    this.map.delete(k);
    if (this.map.size >= this.max) this.map.delete(this.map.keys().next().value);
    this.map.set(k, v);
  }
  get(k) {
    const h = this.map.get(k);
    if (!h) return null;
    if (this.now() - h.ts > this.ttl) { this.map.delete(k); return null; }
    // One still in use moves to the newest end, so the cap reaches an old one first.
    this.map.delete(k); this.map.set(k, h);
    return h;
  }
  // The first page to show a value keeps it; a later one changes nothing.
  add(k, v) {
    if (this.get(k)) return;
    this.put(k, v);
    if (!this.file) return;
    if (this.pending.length >= 10000) { this.dropped++; return; }
    this.pending.push(`${JSON.stringify({ k, l: v.label, s: v.sid, f: v.from, p: v.path, t: v.ts })}\n`);
    this.writing ??= this.drain();
  }
  async drain(compact = false) {
    await null;
    while (this.pending.length || compact) {
      try {
        if (compact || this.lines + this.pending.length > this.max * 2) {
          // Whatever was waiting is in the map already, and so in the new file.
          this.pending.length = 0;
          const now = this.now(), kept = [...this.map].filter(([, v]) => now - v.ts <= this.ttl);
          await writeFile(`${this.file}.tmp`, kept.map(([k, v]) => `${JSON.stringify({ k, l: v.label, s: v.sid, f: v.from, p: v.path, t: v.ts })}\n`).join(''), { mode: 0o600 });
          await rename(`${this.file}.tmp`, this.file);
          this.lines = kept.length;
        } else {
          const lines = this.pending.splice(0);
          await appendFile(this.file, lines.join(''), { mode: 0o600 });
          this.lines += lines.length;
        }
        this.error = null;
      } catch (e) { this.error = e.code || String(e); }
      compact = false;
    }
    this.writing = null;
  }
  state() { return this.file ? { kept: this.map.size, dropped: this.dropped, error: this.error } : null; }
  async close() { while (this.writing) await this.writing; }
}
