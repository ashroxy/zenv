// SPDX-License-Identifier: AGPL-3.0-or-later
// Keeps public/ratchet/ identical to the scripts in src/ratchet/ (the source of truth).
//   node scripts/sync-ratchet.mjs          copy src -> public
//   node scripts/sync-ratchet.mjs --check  fail if they differ (used by CI)
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const sourceDirs = ['src/ratchet', 'src/ratchet/lib'];
const publicDir = 'public/ratchet';
const check = process.argv.includes('--check');

const listScripts = (dir) =>
  fs.readdirSync(path.join(root, dir)).filter((name) => name.endsWith('.js'));

const sources = new Map();
for (const dir of sourceDirs) {
  for (const name of listScripts(dir)) sources.set(name, `${dir}/${name}`);
}

fs.mkdirSync(path.join(root, publicDir), { recursive: true });
const problems = [];

for (const [name, source] of sources) {
  const from = path.join(root, source);
  const to = path.join(root, publicDir, name);
  if (fs.existsSync(to) && fs.readFileSync(from).equals(fs.readFileSync(to))) continue;

  if (check) {
    problems.push(`${publicDir}/${name} is missing or differs from ${source}`);
  } else {
    fs.copyFileSync(from, to);
    process.stdout.write(`synced ${source} -> ${publicDir}/${name}\n`);
  }
}

// A script that exists only in public/ would ship without a reviewed source.
for (const name of listScripts(publicDir)) {
  if (!sources.has(name)) problems.push(`${publicDir}/${name} has no source in src/ratchet/`);
}

if (problems.length > 0) {
  console.error(`Ratchet drift detected:\n  ${problems.join('\n  ')}`);
  console.error('Edit files in src/ratchet/, then run: npm run sync:ratchet');
  process.exit(1);
}
