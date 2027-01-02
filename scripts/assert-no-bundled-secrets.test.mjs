// SPDX-License-Identifier: AGPL-3.0-or-later
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

const SCRIPT = path.join(path.dirname(fileURLToPath(import.meta.url)), 'assert-no-bundled-secrets.mjs');

describe('assert-no-bundled-secrets', () => {
  let root;

  beforeEach(() => {
    root = mkdtempSync(path.join(tmpdir(), 'zenv-no-secrets-'));
    mkdirSync(path.join(root, 'dist'));
  });

  afterEach(() => {
    if (root) rmSync(root, { recursive: true, force: true });
    root = undefined;
  });

  it('passes for a clean temporary fixture directory', () => {
    writeFileSync(path.join(root, 'dist', 'app.js'), 'console.log("hello, world");\n');

    const result = spawnSync(process.execPath, [SCRIPT], { cwd: root, encoding: 'utf8' });

    expect(result.status).toBe(0);
    expect(result.stdout).toContain('OK');
  });

  it('fails for a fixture containing a synthetic secret pattern', () => {
    const syntheticKey = 'AIza' + 'Ab1_'.repeat(8) + 'Ab1';
    writeFileSync(path.join(root, 'dist', 'app.js'), `const apiKey = "${syntheticKey}";\n`);

    const result = spawnSync(process.execPath, [SCRIPT], { cwd: root, encoding: 'utf8' });

    expect(result.status).toBe(1);
    expect(result.stderr).toContain('FAILED');
  });
});
