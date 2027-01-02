// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy
import type React from 'react';
import { useState } from 'react';
import { AlertTriangle, Eye, EyeOff } from './Icons';
import IdentityTreePanel from './authority/IdentityTreePanel';
import LeasePanel from './authority/LeasePanel';
import RecoveryPanel from './authority/RecoveryPanel';
import ReceiptPanel from './authority/ReceiptPanel';
import type { PasswordRecipe } from '../types';
import type { SignedEvent, VerifyReceiptLogResult } from '../services/zenvCoreWasm';

interface AuthorityProps {
  masterKey: string;
  setMasterKey: (key: string) => void;
  recipes: PasswordRecipe[];
  profileId: string;
  receiptEvents: SignedEvent[];
  verifiedInfo: VerifyReceiptLogResult | null;
  onRecordEvent: (payload: Record<string, unknown>) => Promise<void>;
  onVerified: (result: VerifyReceiptLogResult) => void;
  onImportEvents: (events: SignedEvent[], result: VerifyReceiptLogResult) => void;
}

type AuthoritySection = 'identity' | 'leases' | 'recovery' | 'receipts';

const Authority: React.FC<AuthorityProps> = ({
  masterKey,
  setMasterKey,
  recipes,
  profileId,
  receiptEvents,
  verifiedInfo,
  onRecordEvent,
  onVerified,
  onImportEvents,
}) => {
  const [section, setSection] = useState<AuthoritySection>('identity');
  const [showKey, setShowKey] = useState(false);
  const [error, setError] = useState<string | null>(null);

  return (
    <div className="h-full px-4 sm:px-6 pt-8 pb-40 md:pb-12 font-sans overflow-y-auto space-y-5 bg-[var(--bg-canvas)] text-[var(--text-primary)]">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-[var(--text-primary)] tracking-tight">Authority</h1>
          <p className="text-xs text-[var(--text-muted)] mt-0.5">Argon2id Core &middot; SSH / Age / Leases</p>
        </div>
        <span className="px-2.5 py-1 rounded-[var(--radius-sm)] bg-[var(--bg-subtle)] border border-[var(--border-default)] text-[11px] font-mono tabular-nums text-[var(--text-secondary)]">
          {verifiedInfo?.valid ? `verified (${verifiedInfo.count})` : 'v2 core'}
        </span>
      </div>

      <div className="space-y-4 lg:space-y-0 lg:grid lg:grid-cols-2 lg:gap-5 lg:items-center">
        <div className="surface-card p-2 flex items-center gap-2">
          <input
            type={showKey ? 'text' : 'password'}
            value={masterKey}
            onChange={(e) => setMasterKey(e.target.value)}
            placeholder="Master key for Argon2id derivation..."
            aria-label="Master key for Argon2id derivation"
            className="input-field h-9 flex-1 text-sm font-mono px-2.5"
          />
          <button
            type="button"
            onClick={() => setShowKey((v) => !v)}
            className="btn-secondary h-9 w-9 flex items-center justify-center"
            aria-label={showKey ? 'Hide master key' : 'Show master key'}
          >
            {showKey ? <EyeOff size={16} /> : <Eye size={16} />}
          </button>
        </div>

        <div className="inset-well grid grid-cols-4 gap-1.5 p-1">
          {([
            { id: 'identity', label: 'Identity' },
            { id: 'leases', label: 'Leases' },
            { id: 'recovery', label: 'Recovery' },
            {
              id: 'receipts',
              label: receiptEvents.length > 0 ? `Receipts (${receiptEvents.length})` : 'Receipts',
            },
          ] as const).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => {
                setSection(tab.id);
                setError(null);
              }}
              className={`h-9 text-xs font-semibold tabular-nums ${
                section === tab.id
                  ? 'btn-primary'
                  : 'btn-ghost text-[var(--text-secondary)]'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {error && (
        <div role="alert" className="surface-card border-[var(--status-danger-border)] px-4 py-3 text-xs text-[var(--status-danger-text)] flex items-center gap-2">
          <AlertTriangle size={14} className="shrink-0" />
          <span className="flex-1">{error}</span>
        </div>
      )}

      {section === 'identity' && <IdentityTreePanel masterKey={masterKey} onError={setError} />}
      {section === 'leases' && (
        <LeasePanel masterKey={masterKey} onError={setError} onRecordEvent={onRecordEvent} />
      )}
      {section === 'recovery' && (
        <RecoveryPanel
          // Locking starts it afresh: an opened capsule names an account.
          key={masterKey ? 'open' : 'locked'}
          recipes={recipes}
          profileId={profileId}
          locked={!masterKey}
          onError={setError}
          onRecordEvent={onRecordEvent}
        />
      )}
      {section === 'receipts' && (
        <ReceiptPanel
          events={receiptEvents}
          verifiedInfo={verifiedInfo}
          onVerified={onVerified}
          onImportEvents={onImportEvents}
          onError={setError}
        />
      )}
    </div>
  );
};

export default Authority;
