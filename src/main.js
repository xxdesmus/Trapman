import { loadConfig, loadSecret } from './config.js';
import { startApp } from './app.js';

try {
  const cfg = loadConfig();
  const app = await startApp(cfg, loadSecret(cfg));
  console.log(`maze       ${app.world.url('www')}  (listening on ${cfg.host}:${app.port})`);
  console.log(`dashboard  http://localhost:${app.dashPort}`);
  // A token file that cannot be read costs the dashboard, and not the maze.
  let known = true;
  try { known = !!app.access.hash; } catch (e) { console.error('dashboard failed:', e.message); }
  // A log is no place for a token: it is only shown to somebody at a terminal.
  if (!known) console.log(process.stdout.isTTY ? `token      ${app.access.issue()}  (shown only now; "npm run token" makes a new one)` : 'No dashboard token yet: run "node src/token.js" in this folder');
  // A shutdown that fails still ends the process, and a second signal does not wait for it.
  let closing = false;
  for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => {
    if (closing) process.exit(1);
    closing = true;
    app.close().then(() => process.exit(0), (e) => { console.error('shutdown failed:', e?.message ?? e); process.exit(1); });
  });
} catch (e) {
  console.error(e.message);
  process.exit(1);
}
