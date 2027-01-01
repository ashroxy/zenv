// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2025 ashroxy
import type React from 'react';
import { Shield, Terminal, Lock, Key } from './Icons';

const Manual: React.FC = () => {
  return (
    <div className="h-full px-6 pt-8 pb-32 font-sans overflow-y-auto text-[var(--text-secondary)]">
      <h1 className="text-3xl font-bold text-[var(--text-primary)] mb-2">Manual</h1>
      <p className="text-sm text-[var(--text-muted)] mb-8">
        Airgapped Capability Authority, Attenuatable Agent Leases, Merkle-DAG Provenance &amp; ML-KEM-768 Recovery, with an offline deterministic credential vault.
      </p>

      <div className="space-y-4 max-w-prose">
        <section className="surface-card p-5">
          <h2 className="text-[var(--text-primary)] font-semibold text-base mb-2 flex items-center gap-2">
            <Key size={18} /> Airgapped Capability Authority &amp; Agent Leases
          </h2>
          <p className="text-sm leading-relaxed">
            ZenV acts as an offline signing authority for short-lived SSH certificates and attenuatable agent capability leases.
            Leases can be narrowed to specific tools, targets, and plan hashes so execution only proceeds within approved bounds.
          </p>
        </section>

        <section className="surface-card p-5">
          <h2 className="text-[var(--text-primary)] font-semibold text-base mb-2 flex items-center gap-2">
            <Terminal size={18} /> Merkle-DAG Provenance &amp; ML-KEM-768 Recovery
          </h2>
          <p className="text-sm leading-relaxed">
            Every issued capability and delegation step is chained into a verifiable Merkle-DAG provenance log.
            Root authority recovery uses Shamir threshold shares sealed with post-quantum{' '}
            <code className="inset-well font-mono text-xs px-1.5 py-0.5 text-[var(--text-primary)]">ML-KEM-768</code>{' '}
            encapsulation for quorum key reconstruction.
          </p>
        </section>

        <section className="surface-card p-5">
          <h2 className="text-[var(--text-primary)] font-semibold text-base mb-2 flex items-center gap-2">
            <Shield size={18} /> Offline Deterministic Vault
          </h2>
          <p className="text-sm leading-relaxed">
            As a secondary capability, ZenV never stores plaintext passwords. It stores Recipes (site, username, length, version, and character
            classes) and derives each credential on demand from the recipe and your Master Key.
          </p>
        </section>

        <section className="surface-card p-5">
          <h2 className="text-[var(--text-primary)] font-semibold text-base mb-2 flex items-center gap-2">
            <Lock size={18} /> Master Key &amp; Backups
          </h2>
          <p className="text-sm leading-relaxed">
            Your Master Key is never saved to disk—after locking or refreshing, you must re-enter it. Use{' '}
            <strong className="text-[var(--text-primary)] font-semibold">Settings</strong> to export an encrypted{' '}
            <code className="inset-well font-mono text-xs px-1.5 py-0.5 text-[var(--text-primary)]">.cvx</code>{' '}
            recipe archive, and use <strong className="text-[var(--text-primary)] font-semibold">Authority</strong> to issue capability leases
            or split and reconstruct ML-KEM-768 threshold recovery shares.
          </p>
        </section>

        <div className="surface-card p-5">
          <h3 className="text-[var(--text-primary)] font-semibold mb-3">Quick Start</h3>
          <ol className="list-decimal list-inside text-sm space-y-2 tabular-nums">
            <li>Open <strong className="text-[var(--text-primary)] font-semibold">Authority</strong> to initialize your airgapped signing identity, issue attenuatable agent leases, inspect Merkle-DAG provenance, or configure ML-KEM-768 recovery shares.</li>
            <li>Open <strong className="text-[var(--text-primary)] font-semibold">Generator</strong>, enter your <strong className="text-[var(--text-primary)] font-semibold">Master Key</strong>, and enter a website and username.</li>
            <li>Select <strong className="text-[var(--text-primary)] font-semibold">Generate Password</strong> and save the recipe to your <strong className="text-[var(--text-primary)] font-semibold">Vault</strong>.</li>
          </ol>
        </div>
      </div>
    </div>
  );
};

export default Manual;
