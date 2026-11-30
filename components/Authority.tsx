// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy
import React, { useState } from 'react';
import { AlertTriangle, Eye, EyeOff } from './Icons';
import IdentityTreePanel from './authority/IdentityTreePanel';
import LeasePanel from './authority/LeasePanel';
import RecoveryPanel from './authority/RecoveryPanel';

interface AuthorityProps {
  masterKey: string;
  setMasterKey: (key: string) => void;
}

type AuthoritySection = 'identity' | 'leases' | 'recovery';

const Authority: React.FC<AuthorityProps> = ({ masterKey, setMasterKey }) => {
  const [section, setSection] = useState<AuthoritySection>('identity');
  const [showKey, setShowKey] = useState(false);
  const [error, setError] = useState<string | null>(null);

  return (
    <div className="h-full px-6 pt-8 pb-40 font-sans overflow-y-auto space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold text-white tracking-tight">Authority</h1>
          <p className="text-xs text-zinc-500 mt-0.5">Argon2id Core &middot; SSH / Age / Leases</p>
        </div>
        <span className="px-3 py-1 rounded-full bg-surface border border-white/10 text-[11px] font-mono text-zinc-300">
          v2 core
        </span>
      </div>

      <div className="bg-surface rounded-[2rem] p-4 border border-white/5 flex items-center gap-3">
        <input
          type={showKey ? 'text' : 'password'}
          value={masterKey}
          onChange={(e) => setMasterKey(e.target.value)}
          placeholder="Master key for Argon2id derivation..."
          className="flex-1 bg-transparent text-sm text-white font-mono focus:outline-none placeholder-zinc-600 px-2"
        />
        <button
          type="button"
          onClick={() => setShowKey((v) => !v)}
          className="p-2 text-zinc-400 hover:text-white transition-colors"
          aria-label={showKey ? 'Hide master key' : 'Show master key'}
        >
          {showKey ? <EyeOff size={18} /> : <Eye size={18} />}
        </button>
      </div>

      <div className="grid grid-cols-3 gap-2 bg-surface p-1.5 rounded-2xl border border-white/5">
        {([
          { id: 'identity', label: 'Identity' },
          { id: 'leases', label: 'Leases' },
          { id: 'recovery', label: 'Recovery' },
        ] as const).map((tab) => (
          <button
            key={tab.id}
            type="button"
            onClick={() => {
              setSection(tab.id);
              setError(null);
            }}
            className={`py-2.5 rounded-xl text-xs font-semibold transition-colors ${
              section === tab.id ? 'bg-white text-black' : 'text-zinc-400 hover:text-white'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {error && (
        <div role="alert" className="rounded-2xl border border-red-500/30 bg-red-500/10 px-4 py-3 text-xs text-red-300 flex items-center gap-2">
          <AlertTriangle size={14} className="shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {section === 'identity' && <IdentityTreePanel masterKey={masterKey} onError={setError} />}
      {section === 'leases' && <LeasePanel masterKey={masterKey} onError={setError} />}
      {section === 'recovery' && <RecoveryPanel onError={setError} />}
    </div>
  );
};

export default Authority;
