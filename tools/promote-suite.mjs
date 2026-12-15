import { cpSync, existsSync, mkdirSync, rmSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

// Assembles a clean Switchframe suite-v1 draft folder from suite/ + modules/.
// Pass the resulting directory to `switchframe promote <draftDir> <targetDir>`.

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const outDir = process.argv[2];
if (!outDir) {
  console.error('Usage: node tools/promote-suite.mjs <output-draft-dir>');
  process.exit(1);
}

const dest = resolve(outDir);
if (existsSync(dest)) rmSync(dest, { recursive: true, force: true });
mkdirSync(dest, { recursive: true });
cpSync(join(REPO_ROOT, 'suite'), dest, { recursive: true });
cpSync(join(REPO_ROOT, 'modules'), join(dest, 'modules'), { recursive: true });

console.log(JSON.stringify({ event: 'draft-assembled', draftDir: dest }));
