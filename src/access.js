import { chownSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs';
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { join } from 'node:path';

const DAYS = 30;
const sha = (text) => createHash('sha256').update(text).digest('hex');
const same = (a, b) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));

// The token for the dashboard. Only its hash is kept, in a file that is read again
// for every request: a new token counts at once and signs everybody out.
export class Access {
  constructor(dir) { this.file = dir && join(dir, 'dashboard-token'); this.kept = ''; }
  get hash() {
    if (!this.file) return this.kept;
    try { const h = readFileSync(this.file, 'utf8').trim(); return /^[0-9a-f]{64}$/.test(h) ? h : ''; } catch (e) { if (e.code === 'ENOENT') return ''; throw e; }
  }
  issue() {
    const token = randomBytes(24).toString('base64url'), hash = sha(token);
    if (!this.file) { this.kept = hash; return token; }
    const next = `${this.file}.new`;
    writeFileSync(next, `${hash}\n`, { mode: 0o600 });
    // Made by root, it still has to be readable for the service.
    if (process.getuid?.() === 0) { const { uid, gid } = statSync(join(this.file, '..')); chownSync(next, uid, gid); }
    renameSync(next, this.file);
    return token;
  }
  // The cookie holds its end and a signature, so it outlasts a restart. Its name
  // differs for each token: browsers share cookies between all ports of localhost.
  sign(hash, end) { return createHmac('sha256', hash).update(`dashboard ${end}`).digest('hex'); }
  name(hash) { return `traphouse_${sha(hash).slice(0, 8)}`; }
  login(token, now = Date.now()) {
    const { hash } = this;
    if (!hash || typeof token !== 'string' || !same(sha(token.trim()), hash)) return null;
    const end = now + DAYS * 86400000;
    return `${this.name(hash)}=${end}.${this.sign(hash, end)}; Path=/; Max-Age=${DAYS * 86400}; HttpOnly; SameSite=Strict`;
  }
  logout() { return `${this.name(this.hash)}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict`; }
  allows(cookies = '', now = Date.now()) {
    const { hash } = this, name = hash && `${this.name(hash)}=`;
    const m = name && /^(\d{1,15})\.([0-9a-f]{64})$/.exec(cookies.split(/; */).find((c) => c.startsWith(name))?.slice(name.length) ?? '');
    return !!m && Number(m[1]) > now && same(this.sign(hash, m[1]), m[2]);
  }
}
