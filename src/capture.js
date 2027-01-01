import { lstat, mkdir, open, readdir, stat, unlink } from 'node:fs/promises';
import { join } from 'node:path';
import { makeCookie } from './cookie.js';
import { unescaped } from './traces.js';

async function needsLineBreak(file) {
  const { size } = await file.stat();
  return size > 0 && (await file.read(Buffer.alloc(1), 0, 1, size - 1)).buffer[0] !== 10;
}

// A crash can leave half a line at the end of a log. It gets its line break, or else
// the next line would be stuck to it and lost as well.
export async function endLine(file) {
  const f = await open(file, 'a+', 0o600);
  try {
    if (!(await needsLineBreak(f))) return 0;
    await f.appendFile('\n');
    return 1;
  } finally { await f.close(); }
}

// The full record of each request, for analysis later. One file a day, joined
// with events.jsonl by `rid`. The answers are not in it: they can be computed
// again from the secret. With `days` set, a day file older than that is deleted, at
// the start and when a new day begins; without it nothing is ever deleted. At the
// size limit it stops until old days make room.
const DAY_FILE = /^\d{4}-\d{2}-\d{2}\.jsonl$/, DAY = 86400000;
export class Capture {
  constructor({ dir, maxBytes, days = 0, now = Date.now }) {
    this.dir = dir; this.maxBytes = maxBytes; this.days = days; this.now = now;
    this.bytes = 0; this.full = false; this.error = null; this.queue = []; this.waiting = 0; this.dropped = 0; this.writing = null;
    this.partial = new Set(); this.removed = 0; this.today = null; this.sweep = false;
  }
  // Only what this class writes is deleted: a regular file named after a day, directly
  // in its own directory, whole days before the cut. Nothing else there is touched, and
  // a symbolic link is not followed. At most a year of files goes in one sweep.
  async prune() {
    if (!this.days || !this.dir) return;
    const cut = new Date(this.now() - this.days * DAY).toISOString().slice(0, 10);
    const waiting = new Set(this.queue.map(([day]) => day));
    const old = (await readdir(this.dir, { withFileTypes: true })).filter((f) => f.isFile() && DAY_FILE.test(f.name) && f.name.slice(0, 10) < cut && !waiting.has(f.name.slice(0, 10))).slice(0, 366);
    for (const f of old) {
      const file = join(this.dir, f.name);
      try {
        const { size } = await lstat(file);
        await unlink(file);
        this.bytes = Math.max(0, this.bytes - size); this.removed++;
        this.partial.delete(f.name.slice(0, 10));
      } catch (e) { if (e.code !== 'ENOENT') this.error = e.code || String(e); }
    }
    if (old.length && this.bytes + this.waiting < this.maxBytes) this.full = false;
  }
  async load(about) {
    if (!this.dir) return;
    try {
      await mkdir(this.dir, { recursive: true, mode: 0o700 });
      await this.prune();
      this.today = new Date(this.now()).toISOString().slice(0, 10);
      const files = (await readdir(this.dir)).filter((f) => f.endsWith('.jsonl')).sort();
      for (const f of files) this.bytes += (await stat(join(this.dir, f))).size;
      // Only the latest file is written to again, and the repair also needs space.
      if (files.length && this.bytes + 1 <= this.maxBytes) {
        const latest = files.at(-1), day = latest.slice(0, -'.jsonl'.length);
        this.partial.add(day);
        this.bytes += await endLine(join(this.dir, latest));
        this.partial.delete(day);
      }
    } catch (e) { this.error = e.code || String(e); }
    this.record({ ts: this.now(), start: about });
  }
  state() { return this.dir ? { bytes: this.bytes, max: this.maxBytes, full: this.full, dropped: this.dropped, error: this.error, days: this.days, removed: this.removed } : null; }
  record(entry) {
    if (!this.dir) return;
    const day = new Date(entry.ts).toISOString().slice(0, 10);
    // A new day: the oldest one may now be due, and its space is free again.
    if (this.days && this.today !== null && day > this.today) { this.today = day; this.sweep = true; this.writing ??= this.drain(); }
    const line = `${JSON.stringify(entry)}\n`, size = Buffer.byteLength(line);
    // Reserve a newline for each file that ended with a partial record.
    if (this.bytes + this.waiting + this.partial.size + size > this.maxBytes) { this.full = true; return; }
    // What the disk cannot take in time is counted and let go.
    if (this.waiting + size > PENDING) { this.dropped++; return; }
    this.waiting += size;
    this.queue.push([day, line]);
    this.writing ??= this.drain();
  }
  async drain() {
    await null;
    while (this.queue.length || this.sweep) {
      if (this.sweep) {
        this.sweep = false;
        try { await this.prune(); } catch (e) { this.error = e.code || String(e); }
        continue;
      }
      const days = new Map();
      for (const [day, line] of this.queue.splice(0)) days.set(day, (days.get(day) || '') + line);
      let error = null;
      for (const [day, lines] of days) {
        try { await this.writeDay(day, lines); } catch (e) {
          error ??= e.code || String(e);
          // The records of a day that could not be written are lost, and counted.
          this.dropped += lines.split('\n').length - 1;
        }
      }
      this.error = error;
    }
    this.writing = null;
  }
  async writeDay(day, lines) {
    let data = Buffer.from(lines), written = 0, file;
    const size = data.length, hadPartial = this.partial.has(day);
    let partial = hadPartial;
    try {
      file = await open(join(this.dir, `${day}.jsonl`), hadPartial ? 'a+' : 'a', 0o600);
      if (hadPartial) {
        partial = await needsLineBreak(file);
        if (partial) data = Buffer.concat([Buffer.from('\n'), data]);
      }
      // Count each successful write. A later write can fail after part of the batch reached disk.
      while (written < data.length) {
        const { bytesWritten } = await file.write(data, written, data.length - written, null);
        if (!bytesWritten) throw new Error('Empty capture write');
        written += bytesWritten;
      }
    } finally {
      if (written) partial = data[written - 1] !== 10;
      if (partial) this.partial.add(day);
      else this.partial.delete(day);
      this.bytes += written;
      this.waiting -= size;
      if (written + Number(partial) < size + Number(hadPartial)) this.full = false;
      await file?.close();
    }
  }
}

const KEEP = 8192, PENDING = 16 * 1024 * 1024;
const SECRET = '(?:pass|pwd|secret|cvv|cvc|card|iban|ssn)';
const FORM = new RegExp(`((?:^|[?&;\\s])[^=&\\s]{0,60}${SECRET}[^=&\\s]{0,60}=)(\\[hidden:\\w+\\]|[^&\\s]+)`, 'gi');
// An array of strings after the key is read with a single space run and an optional
// comma, never two overlapping runs: "  ,  " could be split in many ways and a long
// row of spaces would be tried from every position in it.
const JSONISH = new RegExp(`("[^"\\n]{0,60}${SECRET}[^"\\n]{0,60}"\\s{0,5}:\\s{0,5})("(?:[^"\\\\]|\\\\.)*"|[\\d.]+|\\[(?:"(?:[^"\\\\]|\\\\.)*"\\s*(?:,\\s*)?){0,20}\\])`, 'gi');
// A multipart part names its field, then sends a few header lines, an empty line and
// the value. The name and the tail are walked with indexOf instead of one pattern:
// as a pattern, a long run of name letters was tried again at every `name=` in it,
// and a row of blank lines made the header loop try every way of covering them.
const SECRET_RE = new RegExp(SECRET, 'i');
const PART_NAME = /name=(?:"([^"\n]{1,200})"|([^\s"=]{1,200}))/gi;
// One part: the rest of the line the name is on, up to four header lines, the empty
// line, then the value. Everything is looked for inside a window of fixed size, so a
// long line of `name=` costs the same at every one of them.
const PART_WINDOW = 200 + 4 * 202 + 2 + 4096;
function hideParts(s, test, hide) {
  if (!/name=/i.test(s)) return s;
  let out = '', done = 0;
  PART_NAME.lastIndex = 0;
  for (let m; (m = PART_NAME.exec(s));) {
    if (!test(m[1] ?? m[2])) continue;
    const win = s.slice(m.index, m.index + PART_WINDOW);
    // The line the name is on must end within the bound the old pattern had.
    const end = win.indexOf('\n');
    if (end < 0 || end > 200 + m[0].length) continue;
    // Header lines, then the empty line. Without the empty line this is not a part,
    // and the text after it is not its value.
    let at = end + 1, blank = -1;
    for (let n = 0; n <= 4; n++) {
      if (win[at] === '\n') { blank = at; break; }
      if (win[at] === '\r' && win[at + 1] === '\n') { blank = at + 1; break; }
      const next = win.indexOf('\n', at);
      if (next < 0 || next - at > 201) break;
      at = next + 1;
    }
    if (blank < 0) continue;
    const from = blank + 1;
    // The value runs to the end of its line, wherever that is: reading it from the
    // window alone cut a long password off at the window's edge and left the rest.
    const start = m.index + from;
    const nl = s.indexOf('\n', start);
    let to = nl < 0 ? s.length : nl;
    if (s[to - 1] === '\r') to--;
    if (to <= start) continue;
    out += s.slice(done, start) + hide(s.slice(start, to));
    done = to;
    PART_NAME.lastIndex = done;
  }
  return out + s.slice(done);
}

function luhn(digits) {
  let sum = 0;
  for (let i = 0; i < digits.length; i++) { let d = Number(digits[digits.length - 1 - i]); if (i % 2 && (d *= 2) > 9) d -= 9; sum += d; }
  return sum % 10 === 0;
}

// Account numbers of all countries that have them, by their length. What stands around
// one in a text is left alone.
const LENGTHS = Object.fromEntries('AD24 AE23 AL28 AT20 AZ28 BA20 BE16 BG22 BH22 BR29 BY28 CH21 CR22 CY28 CZ24 DE22 DK18 DO28 EE20 EG29 ES24 FI18 FO18 FR27 GB22 GE22 GI23 GL18 GR27 GT28 HR21 HU28 IE22 IL23 IQ23 IS26 IT27 JO30 KW30 KZ20 LB28 LC32 LI21 LT20 LU20 LV21 LY25 MC27 MD24 ME22 MK19 MR27 MT31 MU30 NL18 NO15 OM23 PK24 PL28 PS29 PT25 QA29 RO24 RS22 SA24 SC31 SD18 SE24 SI19 SK24 SM27 ST25 SV28 TL23 TN24 TR26 UA29 VA22 VG24 XK20'.split(' ').map((x) => [x.slice(0, 2), Number(x.slice(2))]));
function hideAccounts(s, mark) {
  const start = /(?<![A-Za-z0-9])(?:IBAN)?(?=[A-Z]{2}\d{2})|(?<=%[0-9A-F]{2})(?=[A-Z]{2}\d{2})/gi, one = /(?:[ .+\u00a0\u202f-]|%20|%C2%A0){0,2}([A-Za-z0-9])/y;
  let out = '', done = 0;
  for (let m; (m = start.exec(s));) {
    let at = m.index + m[0].length, v = ''; const from = at, size = LENGTHS[s.slice(at, at + 2).toUpperCase()];
    while (size && v.length < size) { one.lastIndex = at; const c = one.exec(s); if (!c) break; v += c[1].toUpperCase(); at = one.lastIndex; }
    if (v.length === size && !/[A-Za-z0-9]/.test(s[at] ?? '')) {
      let rest = 0; for (const c of v.slice(4) + v.slice(0, 4)) for (const d of String(parseInt(c, 36))) rest = (rest * 10 + Number(d)) % 97;
      if (rest === 1) { out += s.slice(done, from) + mark(v); done = start.lastIndex = at; continue; }
    }
    start.lastIndex = from + 1;
  }
  return out + s.slice(done);
}

// What people bring along in free text. A key is known by the form that its maker gave
// it, or by the name in front of it. It may stand behind an escape: %3D, \n or \u0022.
const START = '(?:(?<![A-Za-z0-9_])|(?<=%[0-9A-Fa-f]{2})|(?<=\\\\[nrt])|(?<=\\\\u[0-9A-Fa-f]{4}))';
const KEYS = new RegExp(`${START}(?:${[
  '(?:AKIA|ASIA)[A-Z2-7]{16}\\w*', 'gh[opsur]_[A-Za-z0-9]{30,}', 'github_pat_\\w{20,}', 'glpat-[\\w-]{16,}', '(?:xox[a-z]|xapp)-[A-Za-z0-9-]{10,}',
  'sk-(?=[\\w-]{0,40}\\d)[\\w-]{20,}', '[prs]k_(?:live|test)_[A-Za-z0-9]{10,}', 'AIza[\\w-]{30,}', 'ya29\\.[\\w-]{20,}', 'GOCSPX-[\\w-]{20,}',
  '(?:npm|hf)_[A-Za-z0-9]{30,}', 'pypi-[\\w-]{40,}', 'SG\\.[\\w-]{16,}\\.[\\w-]{16,}', 'do[opr]_v1_[0-9a-f]{40,}'].join('|')})`, 'g');
// The first part of a JWT names only the method, and that is where attacks on it show.
const JWT = new RegExp(`${START}(eyJ[\\w-]{8,1000}\\.)([\\w-]{8,}(?:\\.[\\w-]*)?)`, 'g');
const TOKEN = '(?:token|api[_-]?key|access[_-]?key|private[_-]?key)', QUOTE = '(?:\\\\{0,3}["\']|%2[27]|\\\\u002[27])';
const NAME = new RegExp(`(?<!\\/etc\\/|%2Fetc%2F)(?:(?:passw|passphrase|pwd|secret)[\\w-]{0,40}|(?<![A-Za-z])pass|(${TOKEN})[\\w-]{0,20})${QUOTE}?(?:[ \\t]{0,3}(?:=>|:(?!-)|=)|(?:%20|\\+)?%3[AD])(?:[ \\t]|%20|\\+){0,3}`, 'gi');
const OPEN = new RegExp(QUOTE, 'iy'), VALUE = /(?:(?!%2[0267]|%0[AD]|\\["'nrtu])[^\s"'&,;<>]){1,4096}/iy, REST = /(?:[\w+/=.~-]|\\\/|%2[BF]|%3D)*/iy;
// What follows `password: ` up to the next space, stopping before a trailing run of
// commas or semicolons. A regex for this checked the whole run at every comma and went
// quadratic on a long one (65 KB of commas cost half a second); this reads it once.
function wideEnd(s, from) {
  if (/^<[a-z!/?]/i.test(s.slice(from, from + 2))) return -1;
  const limit = Math.min(s.length, from + 4096);
  let at = from;
  while (at < limit) {
    const c = s[at];
    if (/\s/.test(c) || c === '"') break;
    if (c === '\\' && at + 1 < s.length && /["'nrtu]/i.test(s[at + 1])) break;
    if (c === ',' || c === ';') {
      let run = at;
      while (run < s.length && (s[run] === ',' || s[run] === ';')) run++;
      if (run >= s.length || /\s/.test(s[run])) break;
      at = Math.min(run, limit);
      continue;
    }
    at++;
  }
  return at > from ? at : -1;
}
const TAG = /(<(?:[\w-]{1,20}:)?(?:passw|pwd|secret)[\w-]{0,40}(?:\s[^<>]{0,300})?>(?:<!\[CDATA\[)?)((?:(?!\]\]>)[^<]){1,300})(?=\]\]>|<\/)/gi, BEARER = /(\bbearer(?: |%20|\+))((?:[\w+/=.~-]|%2[BF]|%3D){16,})/gi, BASIC = /(\bbasic(?: |%20|\+))([\w+/=-]{6,})/gi;
// WordPress and its like take a name and then a password, both without a label.
const RPC = /<(?:value|string)>\s{0,9}(?:wp|metaWeblog|blogger|mt)\.\w|<methodName>\s{0,9}(?:wp|metaWeblog|blogger|mt)\./, RPC_PASS = /(?<=<string>[^<]{1,200}<\/string>\s{0,20}<\/value>\s{0,20}(?:<\/param>\s{0,20}<param>\s{0,20})?<value>\s{0,20}<string>)[^<]{1,200}/g;
// Same walk as PART, for a token name.
const TOKEN_RE = new RegExp(TOKEN, 'i');
// Long enough, and neither a path nor a piece of SQL.
const isKey = (v) => v.length >= 16 && /^(?:[\w+/=.~-]|\\\/|%2[BF]|%3D)+$/i.test(v) && !/\.\.|\+(?:union|select|and|or|order|from|sleep|where)\+/i.test(v);
function hideNamed(s, hide) {
  let out = '', done = 0;
  NAME.lastIndex = 0;
  for (let m; (m = NAME.exec(s));) {
    let from = NAME.lastIndex, to = -1; const key = !!m[1];
    OPEN.lastIndex = from; const q = OPEN.exec(s)?.[0];
    if (q) { from += q.length; const part = s.slice(from, from + 4096).toLowerCase(), last = q.toLowerCase(); let end = part.indexOf(last); while (q.length === 1 && end > 0 && part[end - 1] === '\\') end = part.indexOf(last, end + 1); if (end >= 0) to = from + end; }
    // In "password: a;b" the value goes on to the next space, in a query it does not.
    if (to < 0) {
      if (!q && !key && /[ \t]$/.test(m[0])) { to = wideEnd(s, from); if (to < 0) continue; }
      else { VALUE.lastIndex = from; if (!VALUE.exec(s)) continue; to = VALUE.lastIndex; }
      if (!q && !key && to - from < 3) continue;
    }
    const v = s.slice(from, to);
    // Something else may follow a key: a pipe, a bracket, the rest of an address.
    if (key && !isKey(v)) {
      const run = /^(?:\d{6,12}:)?((?:[\w+/=.~-]|\\\/|%2[BF]|%3D){16,})/i.exec(v);
      if (!run || !isKey(run[1])) continue;
      to = from + (q ? /^(?:(?!\$\{)[^\s'"`<>;|])+/.exec(v)[0] : run[0]).length;
    }
    if (key ? s.startsWith('[hidden:', to) : !v || /^(?:\$[_{(]|[{[]|%7B|%5B)/i.test(v)) continue;
    // Whatever a limit cut off belongs to it.
    if (to - from === 4096) { REST.lastIndex = to; REST.exec(s); to = REST.lastIndex; }
    out += s.slice(done, from) + hide(s.slice(from, to)); done = NAME.lastIndex = to;
  }
  return out + s.slice(done);
}
// https://name:password@host. In http://known.example:80@other it is a port, and a trick to keep.
const PORT = /^\d{1,5}(?:$|[\\/?#&+]|%2[036BF])/i;
const IN_URL = /((?::|%3A)(?:\/\/|%2F%2F)([^\s:@/\\"'<>%[]{0,100})(?::|%3A))((?:(?!%2F)[^\s@/\\"'<>]){1,200}?)(?=@|%40)/gi;
// Written plainly, the name and the password may have escapes in them.
const IN_PLAIN_URL = /(:\/\/([^\s:@/\\"'<>[]{0,100}):)(?!\[hidden:)([^\s@/\\"<>]{1,200})(?=@)/g;
const MAILBOX = /(?:(?<=%[0-9A-F]{2})|(?<=\\[nrt])|(?<![\w.+%-]))(?<!%[0-9A-F])([\w.+-]{1,200})(@|%40)((?:[\w-]{1,63}\.){1,6}[a-z]{2,24})(?![\w-])/gi;
const MAIL_PASS = /((@|%40)(?:[\w-]{1,63}\.){1,6}[a-z]{2,24}(?:[:;|]|%3A|%3B|%7C))(?!\[hidden:|[/~])([^\s"<]{1,200})/gi;
function hideMailPasswords(s, hide) {
  return s.replace(MAIL_PASS, (all, k, at, v, i) => {
    const before = s.slice(Math.max(0, i - 300), i);
    // The host of an address, or a file on another machine.
    if (/^\d{1,5}(?:[/?]|%2F)/i.test(v) || /(?:\/\/|%2F%2F)[^\s"'<>/@&?]*$/i.test(before) || /(?:^|[^\w.+-])git$/.test(before) || (v.includes('/') && /(?:^|[^\w.+-])root$/.test(before))) return all;
    const end = at === '@' ? -1 : v.indexOf('&'), cut = end < 0 ? v.length : end;
    return k + hide(v.slice(0, cut)) + v.slice(cut);
  });
}

function hidePrivateKeys(s, mark) {
  const gap = '(?:[ +]|%20)', start = new RegExp(`-----BEGIN${gap}(?:[A-Z0-9]{1,12}${gap}){0,4}PRIVATE${gap}KEY(?:${gap}BLOCK)?-----`, 'g'), run = /[\w+/=\s\\%:,.()-]*/y;
  let out = '', done = 0;
  for (let m; (m = start.exec(s));) {
    const from = start.lastIndex, end = s.slice(from, from + 16384).indexOf('-----END');
    let to;
    // One that was cut off goes on as far as it looks like a key.
    if (end < 0) { run.lastIndex = from; run.exec(s); to = Math.max(from, run.lastIndex); } else to = from + end;
    out += s.slice(done, from) + (to > from ? mark(s.slice(from, to).replace(/\\[rn]|%0[AD]|\s/gi, '')) : ''); done = start.lastIndex = to;
  }
  return out + s.slice(done);
}

// Lines of name:password, at least three close together: one alone could be anything. The
// list may stand inside a form or JSON, so its first and last line may have more around it.
const BREAK = /(\r?\n|(?:\\r)?\\n|(?:%0D)?%0A|"[ \t]{0,3},\s{0,9}")/i;
const PAIR = '([\\p{L}\\p{N}_.@+%-]{1,100}?)([:;|]|%3A|%3B|%7C|(?<=(?:@|%40)[\\w.-]{3,100})(?:,|\\t|%2C|%09))';
const LINES = ['\\S', '[^\\s"]', '[^\\s&]'].map((c) => [new RegExp(`^([ \\t]*)${PAIR}(${c}{1,128})[ \\t]*$`, 'iu'), new RegExp(`^(.*[=":,\\s])${PAIR}(${c}{1,128})$`, 'isu'), new RegExp(`^()${PAIR}(${c}{1,128})`, 'iu')]);
const NOT_A_PAIR = /^(?:host|user-agent|accept|accept-[\w-]+|connection|content-[\w-]+|cache-control|x-[\w-]+|referer|origin|location|refresh|set-cookie|cookie|server|date|version|service|image|https?|file|localhost|transfer-encoding|upgrade|expect|te|authorization)$/i;
function hideLists(s, hide) {
  const parts = s.split(BREAK);
  if (parts.length < 5) return s;
  const kind = (b) => (!b || /\n/.test(b) && b[0] !== '"' ? 0 : b[0] === '%' ? 2 : 1), near = (i) => parts[i - 1] ?? parts[i + 1];
  const read = (i, text, which, b) => {
    const m = LINES[kind(b)][which].exec(text);
    if (!m || NOT_A_PAIR.test(m[2]) || /^\/\/|^[x*!]{0,2}:\d+:\d+:|^\[hidden:\w+\]$/.test(m[4]) || (m[2].includes('.') && !/@|%40/.test(m[2]) && /^\d{1,5}$/.test(m[4])) || (b[0] === '"' && /^[\d.]+$/.test(m[4]))) return null;
    const at = m[1].length + m[2].length + m[3].length;
    return [i, at, at + m[4].length];
  };
  const whole = [], filled = [];
  for (let i = 0; i < parts.length; i += 2) if (parts[i].trim()) { filled.push(i); whole.push(parts[i].length <= 260 ? read(i, parts[i], 0, near(i)) : null); }
  let group = [], last = -9;
  const close = () => { if (group.length >= 3) for (const [i, from, to] of group) parts[i] = parts[i].slice(0, from) + hide(parts[i].slice(from, to)) + parts[i].slice(to); group = []; };
  for (let n = 0; n < filled.length; n++) {
    const i = filled[n];
    let found = whole[n];
    // The line before may begin with something else, the line after may end with it.
    if (!found && n && whole[n - 1]) found = read(i, parts[i].slice(0, 260), 2, parts[i - 1]);
    if (!found && whole[n + 1]) { const cut = Math.max(0, parts[i].length - 260), f = read(i, parts[i].slice(cut), 1, parts[i + 1]); if (f) found = [i, f[1] + cut, f[2] + cut]; }
    if (!found) continue;
    if (n - last > 3) close();
    group.push(found); last = n;
  }
  close();
  return parts.join('');
}

// A name or the sign after it may be written with escapes once or twice more. The name
// is read after undoing them, so that an encoded one is caught as well. Scanned, not
// matched: a run of escapes must not be tried as a name from every position in it.
// One rule for a name written with escapes, as the branch this replaces had: a name of
// ours is followed by a value that looks like a credential. The path in front of a
// query is not part of a name (see the boundary below), which is what keeps
// `/api/token?grant_type=client_credentials` from being read as a token name.
// `token` may end a name (accessToken, refreshToken), but a name that carries on after
// it is another field: `token_type` says what a token is, and the word behind it is
// not a credential. `token_type` has an `_` after it, `accessToken` does not.
const ENCODED_NAME = /pass|pwd|secret|cvv|cvc|card|iban|ssn|(?:token|api[_-]?key|access[_-]?key|private[_-]?key)(?![a-z_])/i;
const SEPARATORS = ['%253D', '%253d', '%253A', '%253a', '%3D', '%3d', '%3A', '%3a'];
// A name is one run of name characters, so the run starts where the last one ended and
// the scan never looks back further than the name in front of a separator. That is
// what keeps this a single pass over the string, however many escapes it holds. A
// bracket is part of the run (`user[p%61ssword]=`), and so is a `+`, which is how a
// space is written in a query: `p%61ssword+confirm=` is one name.
const NAME_CHAR = /[\w%.\][+-]/;
// An escaped query delimiter ends a name, as the plain one does: in
// `%2Fapi%2Ftoken%3Fgrant_type%3Dclient_credentials` the name is `grant_type`, not the
// whole path in front of it. Both cases of the hex digits count.
const NAME_BREAK = ['%3f', '%26', '%20', '%2f', '%23', '%3b', '%09'];
// The longest value that is read behind an escaped separator. A value that reaches
// this far is still hidden, but only this much of it is looked at: a longer run is not
// a credential, and reading it would be done again at every separator in the text.
const VALUE_MAX = 4096;
const NAMED = new Map(); // a chunk that was looked at once is not decoded again
// What the plain rule accepts as a value behind a name: a key, or something at least
// eight characters long that looks like one. `token_type=access_token` is a word, and
// a word is neither.
const looksValue = (v) => isKey(v) || (v.length >= 8 && /^[\w+/=.~-]+$/.test(v) && !/\.\.|\+(?:union|select|and|or|order|from|sleep|where)\+/i.test(v));
// An escaped separator inside a value ends it: `%26` is an escaped `&`, and `%3F` an
// escaped `?`. Without this, `p%61ssword%3Dsecret%26mode%3Dreadonly` read the whole
// tail as one value, failed its test, then treated `secret%26mode` as a name.
const VALUE_END = /%26|%3f|&|;|[\s"]/i;
// How far a value behind an escaped name is looked at. A credential is shorter than
// this; a run that reaches it is read on to its end only when its start can be one.
const PROBE = 128;
// The whole value behind a separator, taken from the original text without copying.
// It stops at the same characters VALUE_END does, so a value that ends at `;` is not
// read on to the end of the text: a row of `card%3D...;` stays one pass.
const RUN = /(?:[^&;\s"%]|%(?!26|3f)[0-9a-f]{2}|%(?![0-9a-f]{2}))*/iy;
function hideEncoded(s, hide) {
  if (!s.includes('%')) return s;
  let out = '', done = 0, runStart = 0;
  // Only what follows a boundary is a name. A path or a question mark is not one:
  // `GET /?giftcard%3Davailable` is a path segment, not a field called `giftcard`.
  let boundary = true;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    const sep = c === '=' ? '=' : c === '%' ? SEPARATORS.find((k) => s.startsWith(k, i)) : null;
    if (!sep) {
      // An escaped delimiter ends the run: what stands after it is the next name.
      if (c === '%' && NAME_BREAK.some((k) => s.slice(i, i + 3).toLowerCase() === k)) { i += 2; runStart = i + 1; boundary = true; continue; }
      // A '%' that is not a separator, and the rest of a name, stay inside the run.
      if (c === '%' || NAME_CHAR.test(c)) continue;
      // A `?` starts the query, so the first field after it is a name like any other:
      // `/?t%6Fken=...` must be caught. A space before it means the path is not a name.
      boundary = c === '&' || c === ';' || c === ' ' || c === '\t' || c === '"' || c === "'" || c === '?';
      runStart = i + 1;
      continue;
    }
    // A name may end in a bracket, or in two: `user[p%61ssword]=` and `p%61ssword[]=`.
    let end = i;
    while (end > runStart && (s[end - 1] === ']' || s[end - 1] === '[')) end--;
    const chunk = s.slice(runStart, end);
    if (boundary && chunk && chunk.length <= 120 && !/%25/.test(chunk)) {
      let named = NAMED.get(chunk);
      if (named === undefined) {
        // Cheap first: the plain name is there without any escape to undo.
        named = ENCODED_NAME.test(chunk);
        if (!named && chunk.includes('%')) {
          let plain = chunk; try { plain = unescaped(unescaped(chunk)); } catch { /* keep the raw form */ }
          named = ENCODED_NAME.test(plain);
        }
        if (NAMED.size >= 500) NAMED.clear();
        NAMED.set(chunk, named);
      }
      // The name is one of ours, so its value is read here and nowhere else. A short
      // head decides it: characters that can be a credential, and no `%`, which is
      // what `card%3Dcard%3D...` is not. A head that fills the 64 characters means the
      // value goes on, and only then is the rest of it read. So a row of `card%3D`
      // costs the same at every separator, and a key of any length is still hidden.
      if (named) {
        // The value is read from a window of PROBE characters. A delimiter inside it
        // ends the value. A window with no delimiter is only the start of a longer
        // credential when every character in it can be one, which is what a row of
        // `card%3D` is not: there the read stays inside the window at every separator.
        const from = i + sep.length;
        const win = s.slice(from, from + PROBE);
        const cut = win.search(VALUE_END);
        let value = cut === 0 ? null : cut > 0 ? win.slice(0, cut) : win;
        // A window that is full and has no delimiter may be one long credential, and it
        // is read on only when the whole window is made of characters a credential can
        // be. The last two are left out, as they may be half of an escape. A row of
        // `card%3D` fails this at its first `%3D`, which is what keeps it linear.
        if (value && cut < 0 && win.length === PROBE && /^(?:[\w+/=.~-]|%2[BFbf])*$/.test(win.slice(0, PROBE - 2))) {
          RUN.lastIndex = from;
          const run = RUN.exec(s)?.[0] ?? win;
          const at = run.search(VALUE_END);
          value = at > 0 ? run.slice(0, at) : run;
        }
        // `value` is null when the separator is followed by nothing of the sort, and
        // then nothing is hidden at all. A key carries at most two `%3D` (base64
        // padding): a row of `card%3D` is escaped separators, and `isKey` would take
        // the whole row for one long key.
        const padded = value ? (value.match(/%3D/gi) ?? []).length : 0;
        const wanted = !!value && padded <= 2 && (isKey(value) || looksValue(value));
        if (wanted) {
          out += s.slice(done, from) + hide(value);
          done = i = from + value.length;
          // A value that ended at a delimiter is followed by the next field, so its
          // name starts there: `p%61ssword%3Dsecret%26t%6Fken%3Dkey` finds both.
          boundary = true;
          runStart = i + 1;
          continue;
        }
      }
    }
    // Not a name this time: the next name starts after the separator.
    i += sep.length - 1;
    runStart = i + 1;
  }
  return out + s.slice(done);
}

// Attackers try passwords, cards and mailboxes stolen from other people. Such a
// value is replaced by a keyed mark: the same value gives the same mark, so that
// reuse shows, and it cannot be turned back without the secret.
export function makeCensor(world) {
  const mark = (v) => `[hidden:${world.hex(10, 'censor', v)}]`;
  const own = { test: world.isToken }, cookie = makeCookie(world);
  // A token of ours stays, and what is hidden already is not hidden twice.
  const hide = (v) => (own.test(v) || /^(?:eyJ[\w-]+\.)?\[hidden:\w+\]$/.test(v) ? v : mark(v));
  const base = `.${String(world.base).replace(/:\d+$/, '').toLowerCase()}`, ours = (host) => `.${host.toLowerCase()}`.endsWith(base);
  const free = (s) => {
    let out = s.replace(JWT, (_, head, rest) => head + mark(rest)).replace(KEYS, mark);
    out = hideParts(out, (name) => TOKEN_RE.test(name), (v) => (isKey(v) ? hide(v) : v)).replace(TAG, (_, k, v) => k + hide(v));
    out = hideEncoded(out, hide);
    if (RPC.test(out)) out = out.replace(RPC_PASS, hide);
    // A card number may be written with dots as well as with spaces and dashes.
    out = hideNamed(out, hide).replace(BEARER, (all, k, v, i, s) => (s.startsWith('[hidden:', i + all.length) ? all : k + hide(v))).replace(BASIC, (all, k, v) => (Buffer.from(v, 'base64').includes(58) ? k + mark(v) : all))
      .replace(/(?<![\w-])\d{4}(?:\.\d{4}){3}(?![\w-])/g, (n) => (luhn(n.replace(/\D/g, '')) ? mark(n.replace(/\D/g, '')) : n));
    out = out.replace(IN_PLAIN_URL, (all, k, host, v) => (/^[^%]*\.|^localhost$|^$/i.test(host) && PORT.test(v) || /^\d{1,5}[?&]/.test(v) ? all : k + hide(v)));
    out = out.replace(IN_URL, (all, k, host, v) => (/\.|^localhost$|^$/i.test(host) && PORT.test(v) || /^\d{1,5}[?&]/.test(v) ? all : k + hide(v)));
    return hideMailPasswords(hideLists(out, hide), hide);
  };
  // The part behind the @ stays. So do the people of the maze, and http://known.example@other.
  const mailboxes = (s) => s.replace(MAILBOX, (all, v, at, host, i) => (ours(host) || /^(?:git|root|\d{1,5}|\W+)$/i.test(v) || own.test(v) || /(?:\/\/|%2F%2F)$/i.test(s.slice(Math.max(0, i - 6), i)) ? all : mark(v.toLowerCase()) + at + host));
  const text = (s, login = false, named = false) => {
    let out = hidePrivateKeys(String(s), mark).replace(FORM, (_, k, v) => k + hide(v)).replace(JSONISH, (_, k, v) => `${k}${/^\[/.test(v) ? `[${v.slice(1, -1).replace(/"(?:[^"\\]|\\.)*"/g, (q) => `"${hide(q.slice(1, -1))}"`)}]` : `"${hide(v.replace(/^"|"$/g, ''))}"`}`);
    out = hideParts(out, (name) => SECRET_RE.test(name), hide)
      .replace(/(?<![\w-])\d(?:[ -]?\d){12,18}(?![\w-])/g, (n) => (luhn(n.replace(/\D/g, '')) ? mark(n.replace(/\D/g, '')) : n));
    // Accounts for payments that visitors bring along belong to somebody.
    out = free(hideAccounts(out, mark));
    if (login) out = out.replace(/[\w.+-]{1,64}(?=(?:@|%40)[\w-])/gi, (v) => mark(v.toLowerCase()));
    return named ? out : mailboxes(out);
  };
  const header = (name, value) => {
    if (/^(proxy-)?authorization$/.test(name)) {
      const [scheme, ...rest] = value.split(/\s+/), v = rest.join(' ');
      return rest.length ? `${scheme} ${own.test(v) ? v : mark(v)}` : mark(value);
    }
    if (name === 'cookie') return value.split(/;\s*/).map((c) => { const i = c.indexOf('='); return i < 0 ? mark(c) : cookie.mine(c) ? c : `${c.slice(0, i)}=${mark(c.slice(i + 1))}`; }).join('; ');
    // Short names of their own count as well: x-pass, passphrase and such.
    if (/token|api-?key|(?:auth|functions)-key|secret|password|passphrase|(?:^|[a-z-])pass$/.test(name)) return own.test(value) ? value : mark(value);
    // Honest crawlers say here whom to write to.
    return text(value, false, name === 'user-agent' || name === 'from');
  };
  // A login carries whatever somebody typed into it, often what was stolen from others.
  // Of its fields only the names are kept, each value as a keyed mark, and of a mailbox
  // the part behind the @. A body that is neither a form nor an object is one mark.
  const field = (v, at = '@') => { const m = /^([^@\s]{1,64})@((?:[\w-]{1,63}\.){1,6}[a-z]{2,24})$/i.exec(v); return m ? `${mark(m[1].toLowerCase())}${at}${m[2].toLowerCase()}` : hide(v); };
  const loginForm = (s) => {
    const t = s.trim();
    if (t.startsWith('{')) {
      let o = null;
      try { o = JSON.parse(t); } catch { /* not an object */ }
      if (o && typeof o === 'object' && !Array.isArray(o)) {
        return JSON.stringify(Object.fromEntries(Object.entries(o).slice(0, 20).map(([k, v]) => [k.slice(0, 60), typeof v === 'string' ? field(v) : typeof v === 'number' ? hide(String(v)) : v === null || typeof v === 'boolean' ? v : `[${Array.isArray(v) ? 'array' : 'object'}]`])));
      }
    }
    if (/^[^=&\s]{1,60}=/.test(t)) {
      return t.split('&').slice(0, 20).map((p) => {
        const i = p.indexOf('='), k = (i < 0 ? p : p.slice(0, i)).slice(0, 60), v = i < 0 ? '' : unescaped(p.slice(i + 1));
        return i < 0 ? k : `${k}=${v ? field(v, '%40') : ''}`;
      }).join('&');
    }
    return t ? mark(t) : '';
  };
  return {
    text, header, mark,
    // Input that was no request, yet may have headers in it.
    raw: (s) => text(String(s).replace(/^([\w-]{1,60})(:[ \t]{0,9})([^\r\n]+)/gm, (_, k, gap, v) => k + gap + header(k.toLowerCase(), v))),
    body(raw, isLogin) {
      const utf8 = Buffer.from(raw, 'latin1').toString('utf8');
      if (isLogin) return { size: raw.length, text: loginForm(utf8).slice(0, KEEP) };
      // Control characters would take six times their place in the file.
      const clean = text(utf8).replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '?');
      // Keyed, as the marks are: a plain hash of a short body could be guessed back.
      return { size: raw.length, digest: world.hex(16, 'body', raw), text: clean.slice(0, KEEP), ...(clean.length > KEEP ? { cut: true } : {}) };
    },
  };
}
