import { randomBytes } from 'node:crypto';
import { COOKIES } from './tokens.js';

// The session cookie, as an ordinary web framework hands it out: another random
// value for every new session, kept when it comes back, replaced when it was
// made up. Nothing is stored: the value holds, disguised, the session it was
// given to. Used from another address it ties the two together, as a token does.
export function makeCookie(world) {
  // With tokens of their own, hosts have cookies of their own too: see tokens.js.
  if (world.tokens) return { issue: (sid, label) => world.tokens.issue(label, sid), read: world.tokens.session, mine: (pair) => !!world.tokens.session(pair) };
  // A system whose kind has a framework of its own names the session as that does; the
  // rest keep the one name of the company. The value is the same under every name.
  const { hex, same } = world, name = `${world.brand()}_sid`, names = [name, ...new Set(Object.values(COOKIES).flat())];
  const form = new RegExp(`(?:^|;\\s*)(?:${names.join('|')})=([0-9a-f]{12})([0-9a-f]{8})([0-9a-f]{20})(?:;|$)`);
  const flip = (value, salt) => ((parseInt(value, 16) ^ parseInt(hex(8, 'cookie-mask', salt), 16)) >>> 0).toString(16).padStart(8, '0');
  // Names like JSESSIONID are everybody's: only a value that carries our signature is ours,
  // and a stranger's value under such a name is kept out of the capture as any secret is.
  const read = (header) => {
    const m = form.exec(header || '');
    return m && same(m[3], hex(20, 'cookie', m[1], m[2])) ? flip(m[2], m[1]) : null;
  };
  return {
    mine: (pair) => !!read(pair),
    issue(sid, label = 'www') {
      const salt = randomBytes(6).toString('hex'), body = flip(sid, salt);
      return `${world.looks.named(label) ?? name}=${salt}${body}${hex(20, 'cookie', salt, body)}; Path=/; HttpOnly; SameSite=Lax`;
    },
    // The session it was given to, or null when it is missing or not ours.
    read,
  };
}
