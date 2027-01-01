#!/usr/bin/env node
/**
 * Reproducible build check for the WASM core.
 *
 * Builds `zenv-wasm` twice from clean copies of the source, in two folders with
 * separate target directories, and fails unless both files are identical. Pass a
 * .wasm file to also check that it is the one this source produces:
 *
 *   node scripts/assert-reproducible-wasm.mjs [file.wasm]
 *
 * Needs git, and Rust with the wasm32-unknown-unknown target. It is not part of
 * `npm run verify`, which does not need Rust. See docs/reproducible-wasm.md.
 */

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import path from 'node:path';

const TARGET = 'wasm32-unknown-unknown';
const WASM = path.join('target', TARGET, 'release', 'zenv_wasm.wasm');

// Panic messages name the source files of dependencies, so cargo's home folder
// ends up in the file. Writing the path GitHub's runners have makes a build on
// any machine comparable with the published one.
const CARGO_HOME = path.resolve(process.env.CARGO_HOME || path.join(homedir(), '.cargo'));
const PUBLISHED_CARGO_HOME = '/home/runner/.cargo';

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const compilerOf = (bytes) => /\/rustc\/([0-9a-f]{40})\//.exec(bytes.toString('latin1'))?.[1];

const fail = (message) => {
  console.error(`verify:reproducible-wasm: FAILED - ${message}`);
  process.exitCode = 1;
};

const build = (files, dir) => {
  for (const file of files) cpSync(file, path.join(dir, file));
  const env = {
    ...process.env,
    CARGO_TARGET_DIR: path.join(dir, 'target'),
    // Takes the place of RUSTFLAGS, which could change the result.
    CARGO_ENCODED_RUSTFLAGS: `--remap-path-prefix=${CARGO_HOME}=${PUBLISHED_CARGO_HOME}`,
  };
  const args = ['build', '--quiet', '--locked', '--release', '-p', 'zenv-wasm', '--target', TARGET];
  execFileSync('cargo', args, { cwd: dir, env, stdio: 'inherit' });
  return readFileSync(path.join(dir, WASM));
};

const published = process.argv[2] && readFileSync(process.argv[2]);
const compiler = execFileSync('rustc', ['-vV'], { encoding: 'utf8' });
const files = execFileSync('git', ['ls-files', '-z', '--', '*.rs', '*.toml', 'Cargo.lock'], {
  encoding: 'utf8',
}).split('\0').filter(Boolean);

// The names differ in length too, which would move data around in the file.
const dirs = ['zenv-a-', 'zenv-second-build-'].map((name) => mkdtempSync(path.join(tmpdir(), name)));
try {
  const [first, second] = dirs.map((dir) => build(files, dir));
  console.log(compiler.trim());
  console.log(`build 1: ${sha256(first)} (${first.length} bytes)`);
  console.log(`build 2: ${sha256(second)} (${second.length} bytes)`);

  if (!first.equals(second)) {
    fail('two builds of the same source are different.');
  } else if (published && !published.equals(first)) {
    console.log(`given:   ${sha256(published)} (${published.length} bytes)`);
    const other = compilerOf(published);
    fail(
      other && other !== compilerOf(first)
        ? `${process.argv[2]} was built by another Rust compiler (commit ${other}).`
        : `${process.argv[2]} is not what this source produces.`,
    );
  } else {
    const match = published ? `, and ${process.argv[2]} is the same file` : '';
    console.log(`verify:reproducible-wasm: OK - both builds are identical${match}.`);
  }
} finally {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
}
