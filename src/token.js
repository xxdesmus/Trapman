// Makes a new token for the dashboard and shows it once: npm run token
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { Access } from './access.js';

const dir = resolve(process.env.TRAP_DATA_DIR || 'data');
if (!existsSync(dir)) {
  console.error(`There is no folder ${dir}. Run this from the folder of Traphouse, after its first start.`);
  process.exit(1);
}
try {
  const token = new Access(dir).issue();
  console.log(`New token for the dashboard:\n\n  ${token}\n\nIt is shown only now. The old one no longer works, and everybody is signed out.`);
} catch (e) { console.error(`No token made: ${e.message}`); process.exit(1); }
