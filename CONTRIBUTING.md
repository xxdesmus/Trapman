# Contributing

Pull requests are welcome, and so are small ones. If you are looking for something to do, see
[Ideas for later](README.md#ideas-for-later). For something big, please open a
[discussion](https://github.com/colombo-77/trapman/discussions) first, so that nobody works for nothing.

## House rules

They keep Traphouse safe and light:

- **No dependencies.** Node 20 and nothing else.
- **No outgoing connections.** The maze only answers. It never calls anybody, and never fetches an address that a visitor left.
- **No language model inside.** Everything is computed.
- **Nothing real.** Every company, person, server and key is invented. Never copy a real system, not even with changed
  names: a decoy made from the real thing gives away how the real thing is built. Describe a business in general words
  instead, such as its trade, size and countries.
- **Same secret, same maze.** `freight` without `TRAP_COMPACT` answers exactly as before, since running mazes are made of
  its words. New things go behind `TRAP_COMPACT=1`.
- **No visitor's secrets in the log.** Passwords and keys that visitors bring along are never stored.

## Before you send it

```bash
npm test
TRAP_COMPACT=1 npm run suspect
```

Both should come out clean. If you fix something, a test that failed before is the best explanation.

Only ever let an agent loose on a trap of your own, and please do not post the address of a running trap, yours or anybody
else's. That goes for logs and screenshots too.

## Licence

Contributions come under the licence of the project, [Apache 2.0](LICENSE).
