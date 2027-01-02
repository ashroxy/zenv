#!/usr/bin/env node
/* global document, window */
// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy

/**
 * Opt-in Playwright E2E smoke test for the ZenV Console against `vite preview`.
 *
 * Kept outside `package.json` dependencies so Android / F-Droid builds never
 * download browser binaries. Install Playwright opt-in when needed:
 *
 *   npm install --no-save playwright && npx playwright install chromium
 *   npm run build && npm run test:e2e
 */

import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import net from 'node:net';
import path from 'node:path';

const ROOT = process.cwd();
const DIST_INDEX = path.join(ROOT, 'dist', 'index.html');

function fail(message) {
  console.error(`e2e:console-smoke: FAIL - ${message}`);
  process.exit(1);
}

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

async function loadPlaywright() {
  try {
    return await import('playwright');
  } catch {
    fail(
      'Playwright is not installed (kept opt-in outside Android/F-Droid builds).\n' +
        'Install it temporarily with:\n' +
        '  npm install --no-save playwright && npx playwright install chromium\n' +
        'Then run:\n' +
        '  npm run build && npm run test:e2e',
    );
  }
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      if (!addr || typeof addr === 'string') {
        server.close(() => reject(new Error('Could not allocate ephemeral port')));
        return;
      }
      const { port } = addr;
      server.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

async function waitForServer(url, proc, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (proc.exitCode !== null) {
      throw new Error(`vite preview exited early with code ${proc.exitCode}`);
    }
    try {
      const res = await globalThis.fetch(url);
      if (res.ok) return;
    } catch {
      // Server not listening yet
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for vite preview at ${url}`);
}

async function assertNoHorizontalOverflow(page, label) {
  const metrics = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
  }));
  assert(
    metrics.scrollWidth <= metrics.innerWidth,
    `Horizontal overflow on ${label}: scrollWidth=${metrics.scrollWidth} > innerWidth=${metrics.innerWidth}`,
  );
}

async function assertControlsReachable(page, label) {
  const innerWidth = await page.evaluate(() => window.innerWidth);
  const selectors = [
    '#zenvKeyInput',
    '#zenvKeyBtn',
    '#issueBtn',
    '#roSw',
    '#appNav button[data-view="approve"]',
    '#appNav button[data-view="passes"]',
    '#appNav button[data-view="log"]',
  ];
  for (const sel of selectors) {
    const count = await page.locator(sel).count();
    assert(count > 0, `Missing primary control ${sel} on ${label}`);
    const box = await page.locator(sel).boundingBox();
    assert(box, `Primary control ${sel} has no bounding box on ${label}`);
    assert(
      box.width > 0 && box.height > 0,
      `Primary control ${sel} is empty on ${label}`,
    );
    assert(
      box.x >= 0 && box.x + box.width <= innerWidth,
      `Primary control ${sel} is horizontally clipped on ${label}: x=${box.x} width=${box.width} innerWidth=${innerWidth}`,
    );
  }
}

async function openConsole(page, baseUrl) {
  await page.goto(baseUrl, { waitUntil: 'networkidle' });
  await page.click('#topCta');
  await page.waitForSelector('#page-console.on', { state: 'visible', timeout: 10000 });
}

async function runDesktopFlow(browser, baseUrl) {
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();
  const errors = [];

  page.on('console', (msg) => {
    if (msg.type() === 'error') errors.push(`console.error: ${msg.text()}`);
  });
  page.on('pageerror', (err) => {
    errors.push(`pageerror: ${err.message}`);
  });

  try {
    // 1. Landing -> Console + overflow check
    await page.goto(baseUrl, { waitUntil: 'networkidle' });
    await assertNoHorizontalOverflow(page, 'desktop landing (1440x900)');

    await page.click('#topCta');
    await page.waitForSelector('#page-console.on', { state: 'visible', timeout: 10000 });
    await assertNoHorizontalOverflow(page, 'desktop console approve (1440x900)');

    // 2. Unlock with Master Key
    const initialState = await page.textContent('#zenvKeyState');
    assert(initialState?.includes('Locked'), `Expected initial state Locked, got: ${initialState}`);
    await page.fill('#zenvKeyInput', 'correct-horse-battery-staple');
    await page.click('#zenvKeyBtn');
    await page.waitForFunction(
      () => document.querySelector('#zenvKeyState')?.textContent?.includes('Unlocked'),
      undefined,
      { timeout: 10000 },
    );
    await page.waitForFunction(
      () => Boolean(window.__zenvCore?.isUnlocked?.()),
      undefined,
      { timeout: 10000 },
    );
    const lockBtnText = await page.textContent('#zenvKeyBtn');
    assert(lockBtnText?.trim() === 'Lock', `Expected Lock button, got: ${lockBtnText}`);

    // 3. Read-only enforcement: toggle Read-Only, issue Prepare pass, attempt mutating use
    await page.click('#roSw');
    const roChecked = await page.getAttribute('#roSw', 'aria-checked');
    assert(roChecked === 'true', 'Expected Read-Only switch aria-checked="true"');
    const capText = await page.textContent('#capRO');
    assert(capText?.trim() === 'read-only', `Expected #capRO "read-only", got: ${capText}`);

    await page.click('#issueBtn');
    await page.click('#appNav button[data-view="passes"]');
    await page.waitForSelector('#view-passes.on', { state: 'visible', timeout: 15000 });
    await assertNoHorizontalOverflow(page, 'desktop console passes (1440x900)');

    // Check for toasts (issuePass may have failed silently via WASM core)
    const toasts = await page.evaluate(() =>
      Array.from(document.querySelectorAll('.toast')).map(t => t.textContent?.trim())
    );
    console.log('e2e toasts after issue:', JSON.stringify(toasts));

    // Wait for issuePass (async via WASM core) to add a new read-only pass
    await page.locator('#board .pass .st.ro').first().waitFor({ state: 'visible', timeout: 10000 });
    const roPass = page.locator('#board .pass').first();
    await roPass.waitFor({ state: 'visible', timeout: 5000 });
    await roPass.locator('[data-do="use"]').click();

    await page.click('#appNav button[data-view="log"]');
    await page.waitForSelector('#view-log.on', { state: 'visible', timeout: 5000 });
    await assertNoHorizontalOverflow(page, 'desktop console log (1440x900)');

    const entryCount = await page.locator('#logList .entry').count();
    assert(entryCount > 0, 'Expected at least one log entry on desktop');

    const roLogEntry = page.locator('#logList .entry').first();
    const roOutcome = roLogEntry.locator('.outcome').first();
    await roOutcome.waitFor({ state: 'visible', timeout: 10000 });
    const roOutcomeText = await roOutcome.textContent();
    assert(
      roOutcomeText && roOutcomeText.includes('Failed') && roOutcomeText.includes('exit 126'),
      `Expected read-only mutating use outcome "Failed · exit 126", got: ${roOutcomeText}`,
    );

    // 4. One-Time pass burn: switch to One-Time, turn off Read-Only, issue & use
    await page.click('#appNav button[data-view="approve"]');
    await page.waitForSelector('#view-approve.on', { state: 'visible', timeout: 5000 });
    await page.click('#modes button[data-mode="oneshot"]');
    await page.click('#roSw');
    assert(
      (await page.getAttribute('#roSw', 'aria-checked')) === 'false',
      'Expected Read-Only switch aria-checked="false"',
    );

    await page.click('#issueBtn');
    await page.waitForSelector('#view-passes.on', { state: 'visible', timeout: 15000 });

    const oneshotPass = page.locator('#board .pass[data-mode="oneshot"]').first();
    await oneshotPass.waitFor({ state: 'visible', timeout: 5000 });
    await oneshotPass.locator('[data-do="use"]').click();
    await page.waitForFunction(
      () => document.querySelector('.pass[data-mode="oneshot"]')?.getAttribute('data-state') === 'used',
      undefined,
      { timeout: 10000 },
    );
    const useBtnCount = await oneshotPass.locator('[data-do="use"]').count();
    assert(useBtnCount === 0, 'Expected burned One-Time pass to remove [data-do="use"] button');

    // 5. QR modal open + Escape close
    await oneshotPass.locator('[data-do="qr"]').click();
    await page.waitForSelector('#qrScrim.open', { state: 'visible', timeout: 5000 });
    await page.waitForSelector('#qrHost canvas, #qrHost svg', { state: 'visible', timeout: 5000 });
    await page.keyboard.press('Escape');
    await page.waitForFunction(
      () => !document.querySelector('#qrScrim')?.classList.contains('open'),
      undefined,
      { timeout: 5000 },
    );

    // 6. Merkle-DAG receipt verification
    await page.click('#appNav button[data-view="log"]');
    await page.waitForSelector('#view-log.on', { state: 'visible', timeout: 5000 });
    const logEntry = page.locator('#logList .entry').first();
    await logEntry.locator('[data-verify]').click();
    await page.waitForFunction(
      () => {
        const v = document.querySelector('#logList .entry [data-verdict]');
        return Boolean(v && v.textContent && v.textContent.includes('Merkle-DAG valid'));
      },
      undefined,
      { timeout: 15000 },
    );

    // 7. Lock session
    await page.click('#zenvKeyBtn');
    await page.waitForFunction(
      () => document.querySelector('#zenvKeyState')?.textContent?.includes('Locked'),
      undefined,
      { timeout: 10000 },
    );
    const unlockBtnText = await page.textContent('#zenvKeyBtn');
    assert(unlockBtnText?.trim() === 'Unlock', `Expected Unlock button after lock, got: ${unlockBtnText}`);

    assert(errors.length === 0, `Console/page errors on desktop:\n${errors.join('\n')}`);
  } finally {
    await context.close();
  }
}

async function runMobileOverflowCheck(browser, baseUrl) {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
  const page = await context.newPage();
  const errors = [];

  page.on('console', (msg) => {
    if (msg.type() === 'error') errors.push(`console.error: ${msg.text()}`);
  });
  page.on('pageerror', (err) => {
    errors.push(`pageerror: ${err.message}`);
  });

  try {
    await openConsole(page, baseUrl);
    await assertNoHorizontalOverflow(page, 'mobile console approve (390x844)');

    await page.click('#appNav button[data-view="passes"]');
    await page.waitForSelector('#view-passes.on', { state: 'visible', timeout: 15000 });
    await assertNoHorizontalOverflow(page, 'mobile console passes (390x844)');

    await page.click('#appNav button[data-view="log"]');
    await page.waitForSelector('#view-log.on', { state: 'visible', timeout: 15000 });
    await assertNoHorizontalOverflow(page, 'mobile console log (390x844)');

    assert(errors.length === 0, `Console/page errors on mobile:\n${errors.join('\n')}`);
  } finally {
    await context.close();
  }
}

async function runNarrowMobileOverflowCheck(browser, baseUrl) {
  const context = await browser.newContext({ viewport: { width: 375, height: 812 } });
  const page = await context.newPage();
  const errors = [];

  page.on('console', (msg) => {
    if (msg.type() === 'error') errors.push(`console.error: ${msg.text()}`);
  });
  page.on('pageerror', (err) => {
    errors.push(`pageerror: ${err.message}`);
  });

  try {
    await openConsole(page, baseUrl);
    await assertNoHorizontalOverflow(page, 'narrow mobile console approve (375x812)');
    await assertControlsReachable(page, 'narrow mobile console approve (375x812)');

    await page.click('#appNav button[data-view="passes"]');
    await page.waitForSelector('#view-passes.on', { state: 'visible', timeout: 15000 });
    await assertNoHorizontalOverflow(page, 'narrow mobile console passes (375x812)');

    await page.click('#appNav button[data-view="log"]');
    await page.waitForSelector('#view-log.on', { state: 'visible', timeout: 15000 });
    await assertNoHorizontalOverflow(page, 'narrow mobile console log (375x812)');

    assert(errors.length === 0, `Console/page errors on narrow mobile:\n${errors.join('\n')}`);
  } finally {
    await context.close();
  }
}

async function main() {
  if (!existsSync(DIST_INDEX)) {
    fail('Missing dist/index.html. Run "npm run build" before "npm run test:e2e".');
  }

  const { chromium } = await loadPlaywright();
  const port = await getFreePort();
  const baseUrl = `http://127.0.0.1:${port}/`;

  const isWin = process.platform === 'win32';
  const viteBin = path.join(ROOT, 'node_modules', '.bin', isWin ? 'vite.cmd' : 'vite');
  const viteArgs = isWin
    ? ['/c', viteBin, 'preview', '--host', '127.0.0.1', '--port', String(port), '--strictPort']
    : ['preview', '--host', '127.0.0.1', '--port', String(port), '--strictPort'];
  const previewProc = spawn(isWin ? 'cmd.exe' : viteBin, viteArgs, {
    cwd: ROOT,
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  let stderr = '';
  previewProc.stderr?.on('data', (chunk) => {
    stderr += chunk.toString();
  });

  const cleanup = () => {
    if (!previewProc.killed && previewProc.exitCode === null) {
      previewProc.kill('SIGTERM');
    }
  };
  process.on('SIGINT', cleanup);
  process.on('SIGTERM', cleanup);

  let browser;
  try {
    await waitForServer(baseUrl, previewProc);
    browser = await chromium.launch({ headless: true });

    await runDesktopFlow(browser, baseUrl);
    await runMobileOverflowCheck(browser, baseUrl);
    await runNarrowMobileOverflowCheck(browser, baseUrl);

    console.log('e2e:console-smoke: OK - desktop (1440x900), mobile (390x844) and narrow mobile (375x812) Console flows passed with 0 errors and 0 overflow.');
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    const serverNote = stderr.trim() ? `\nvite preview stderr:\n${stderr.trim()}` : '';
    fail(`${detail}${serverNote}`);
  } finally {
    if (browser) await browser.close();
    cleanup();
  }
}

void main();
