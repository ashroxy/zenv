// SPDX-License-Identifier: AGPL-3.0-or-later
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const guard = fileURLToPath(new URL('../scripts/assert-no-remote-assets.mjs', import.meta.url));

// Write only synthetic references. Using URLs generated at runtime keeps the
// fixture data separate from the real source tree that the guard also scans.
const external = (asset: string): string => new URL(asset, 'https://assets.invalid/').href;

function runFixture(files: Record<string, string>) {
  const root = mkdtempSync(join(tmpdir(), 'zenv-remote-assets-'));
  try {
    const fixture: Record<string, string> = {
      'package.json': JSON.stringify({ scripts: { 'verify:no-remote-assets': 'node scanner.mjs' } }),
      'android/app/src/debug/AndroidManifest.xml':
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><uses-permission android:name="android.permission.INTERNET" /></manifest>',
      ...files,
    };
    for (const [name, contents] of Object.entries(fixture)) {
      const filename = join(root, name);
      mkdirSync(dirname(filename), { recursive: true });
      writeFileSync(filename, contents);
    }

    // The production CLI uses process.cwd() as its scan root. Keep it intact
    // and run against the disposable fixture, never the repository itself.
    const result = spawnSync(process.execPath, [guard], {
      cwd: root,
      encoding: 'utf8',
      timeout: 15_000,
    });
    expect(result.error).toBeUndefined();
    expect(result.signal).toBeNull();
    return result;
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

describe('assert-no-remote-assets CLI', () => {
  it('accepts relative scripts, styles, fonts and background images', () => {
    const result = runFixture({
      'index.html': '<link rel="stylesheet" href="./styles/app.css"><script src="./app.js"></script>',
      'app.js': 'export {};',
      'styles/app.css': [
        '@import "./base.css";',
        '@font-face { font-family: Test; src: url("../assets/fonts/test.woff2"); }',
        'body { background-image: url("../assets/pixel.png"); }',
      ].join('\n'),
      'styles/base.css': 'body { margin: 0; }',
      'assets/fonts/test.woff2': 'fixture',
      'assets/pixel.png': 'fixture',
    });
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('verify:no-remote-assets: OK');
    expect(result.stderr).toBe('');
  });

  const cases = [
    {
      name: 'remote CSS imports',
      file: 'styles/app.css',
      source: `@import "${external('fonts.css')}";`,
      rule: 'remote CSS @import',
    },
    {
      name: 'remote font sources',
      file: 'styles/fonts.css',
      source: `@font-face { font-family: Test; src: url("${external('test.woff2')}"); }`,
      rule: 'remote @font-face src',
    },
    {
      name: 'remote background images',
      file: 'styles/app.css',
      source: `body { background-image: url("${external('pixel.png')}"); }`,
      rule: 'remote url()',
    },
    {
      name: 'remote CDN scripts',
      file: 'index.html',
      source: `<script src="${external('cdn/app.js')}"></script>`,
      rule: 'remote <script src>',
    },
    {
      name: 'remote stylesheet links',
      file: 'index.html',
      source: `<link rel="stylesheet" href="${external('cdn/app.css')}">`,
      rule: 'remote <link href>',
    },
  ];

  it.each(cases)('rejects $name with a file and line diagnostic', ({ file, source, rule }) => {
    const result = runFixture({ [file]: `\n${source}\n` });
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('verify:no-remote-assets: FAILED');
    expect(result.stderr).toContain(`[${rule}] ${file.replaceAll('/', process.platform === 'win32' ? '\\' : '/')}:2 ->`);
    expect(result.stdout).not.toContain('verify:no-remote-assets: OK');
  });
});
