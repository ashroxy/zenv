// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy
import './index.css';
import './src/ratchet/styles/landing.css';
import './src/ratchet/styles/console.css';
import './src/ratchet/styles/console-skin.css';

import landingMarkup from './src/ratchet/landing.html?raw';
import consoleMarkup from './src/ratchet/console.html?raw';
import { installZenvBridge } from './services/zenvBridge';

const root = document.getElementById('root');
if (!root) {
  throw new Error('Could not find root element to mount ZenV');
}

// Mount the Ratchet-derived Landing + Console markup cleanly into the document.
root.outerHTML = `${landingMarkup}\n${consoleMarkup}`;

// Install the real Rust/WASM cryptographic bridge before booting console scripts.
installZenvBridge();

function loadScript(src: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const script = document.createElement('script');
    script.src = src;
    script.async = false;
    script.onload = () => resolve();
    script.onerror = () => reject(new Error(`Failed to load ${src}`));
    document.body.appendChild(script);
  });
}

void (async () => {
  const scripts = [
    './ratchet/gsap.min.js',
    './ratchet/ScrollTrigger.min.js',
    './ratchet/lenis.min.js',
    './ratchet/landing.js',
    './ratchet/consoleApp.js',
  ];
  for (const src of scripts) {
    await loadScript(src);
  }
})();
