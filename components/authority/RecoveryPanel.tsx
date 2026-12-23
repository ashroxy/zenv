// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy
import React, { useState } from 'react';
import { Check, Copy, Lock, RefreshCw, Shield } from '../Icons';
import {
  coreCreateRecoveryBundle,
  coreGeneratePqKeypair,
  coreHybridOpenPq,
  coreHybridSealPq,
  coreRecoverFromShares,
  type PqHybridEnvelope,
  type PqHybridKeypair,
  type RecoveryBundleResult,
} from '../../services/zenvCoreWasm';

interface RecoveryPanelProps {
  onError: (msg: string | null) => void;
  onRecordEvent?: (payload: Record<string, unknown>) => Promise<void> | void;
}

const LABEL_CLS = 'block text-[11px] uppercase tracking-wider text-[var(--text-muted)] mb-1.5';

const RecoveryPanel: React.FC<RecoveryPanelProps> = ({ onError }) => {
  const [threshold, setThreshold] = useState(2);
  const [totalShares, setTotalShares] = useState(3);
  const [bundle, setBundle] = useState<RecoveryBundleResult | null>(null);
  const [recoveredSummary, setRecoveredSummary] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null);

  const [pqKeypair, setPqKeypair] = useState<PqHybridKeypair | null>(null);
  const [pqNote, setPqNote] = useState('zenv-emergency-recovery-capsule-v2');
  const [pqEnvelope, setPqEnvelope] = useState<PqHybridEnvelope | null>(null);
  const [pqOpened, setPqOpened] = useState<string | null>(null);
  const [pqBusy, setPqBusy] = useState(false);

  const handleGenerate = async () => {
    onError(null);
    setRecoveredSummary(null);
    setBusy(true);
    try {
      const res = await coreCreateRecoveryBundle({
        relying_party_id: 'zenv-authority',
        account_hint: 'primary',
        rotation_epoch: 1,
        threshold,
        total_shares: totalShares,
        share_epoch: 1,
      });
      setBundle(res);
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to create recovery shares.');
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyRecovery = async () => {
    if (!bundle || bundle.shares.length === 0) return;
    onError(null);
    try {
      const targetThreshold = bundle.shares[0]?.threshold ?? threshold;
      const capsule = await coreRecoverFromShares({
        sealed_capsule: bundle.sealed_capsule,
        shares: bundle.shares.slice(0, targetThreshold),
      });
      setRecoveredSummary(
        `Verified & unsealed: ${capsule.relying_party_id} (${capsule.account_hint}, epoch ${capsule.rotation_epoch})`,
      );
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Recovery verification failed.');
    }
  };

  const copyShare = async (idx: number, share: RecoveryBundleResult['shares'][number]) => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(share));
      setCopiedIdx(idx);
      window.setTimeout(() => setCopiedIdx(null), 1800);
    } catch {
      onError('Clipboard unavailable.');
    }
  };

  const handleGeneratePq = async () => {
    onError(null);
    setPqEnvelope(null);
    setPqOpened(null);
    setPqBusy(true);
    try {
      setPqKeypair(await coreGeneratePqKeypair());
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to generate PQ hybrid keypair.');
    } finally {
      setPqBusy(false);
    }
  };

  const handleSealPq = async () => {
    if (!pqKeypair || !pqNote.trim()) return;
    onError(null);
    setPqOpened(null);
    setPqBusy(true);
    try {
      const env = await coreHybridSealPq({
        x25519_public_hex: pqKeypair.x25519_public_hex,
        mlkem768_ek_hex: pqKeypair.mlkem768_ek_hex,
        plaintext: pqNote,
      });
      setPqEnvelope(env);
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to seal PQ archive.');
    } finally {
      setPqBusy(false);
    }
  };

  const handleOpenPq = async () => {
    if (!pqKeypair || !pqEnvelope) return;
    onError(null);
    setPqBusy(true);
    try {
      const res = await coreHybridOpenPq({
        x25519_secret_hex: pqKeypair.x25519_secret_hex,
        mlkem768_dk_hex: pqKeypair.mlkem768_dk_hex,
        envelope: pqEnvelope,
      });
      setPqOpened(res.plaintext);
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to open PQ archive.');
    } finally {
      setPqBusy(false);
    }
  };

  return (
    <div className="space-y-4 lg:space-y-0 lg:grid lg:grid-cols-2 lg:gap-5 lg:items-start">
      <div className="space-y-4">
      <div className="surface-card p-5 space-y-4">
        <div>
          <h3 className="text-sm font-semibold text-[var(--text-primary)]">Threshold Recovery Wrapping</h3>
          <p className="text-xs text-[var(--text-muted)] mt-0.5">
            Splits a random wrapping key across signed GF(256) shares without exporting the Argon2id root
          </p>
        </div>

        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className={LABEL_CLS}>Threshold (t)</label>
            <input
              type="number"
              min={2}
              max={totalShares}
              value={threshold}
              onChange={(e) => setThreshold(Math.max(2, Math.min(totalShares, Number(e.target.value) || 2)))}
              className="input-field h-9 w-full px-3 text-sm font-mono tabular-nums"
            />
          </div>
          <div>
            <label className={LABEL_CLS}>Total Shares (n)</label>
            <input
              type="number"
              min={2}
              max={8}
              value={totalShares}
              onChange={(e) => {
                const next = Math.max(2, Math.min(8, Number(e.target.value) || 3));
                setTotalShares(next);
                if (threshold > next) setThreshold(next);
              }}
              className="input-field h-9 w-full px-3 text-sm font-mono tabular-nums"
            />
          </div>
        </div>

        <button
          type="button"
          onClick={() => void handleGenerate()}
          disabled={busy}
          className="btn-primary w-full h-9 font-semibold text-sm flex items-center justify-center gap-2 tabular-nums"
        >
          {busy && <RefreshCw size={15} className="animate-spin" />}
          <span>Generate {threshold}-of-{totalShares} Shares</span>
        </button>
      </div>

      {bundle && (
        <div className="surface-card p-5 space-y-3 animate-fade-in">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-mono tabular-nums text-[var(--text-secondary)]">
              {bundle.shares.length} signed shares generated
            </span>
            <button
              type="button"
              onClick={() => void handleVerifyRecovery()}
              className="btn-primary h-9 px-3 text-xs font-medium tabular-nums"
            >
              Test {threshold}-of-{totalShares} Recovery
            </button>
          </div>

          {recoveredSummary && (
            <p className="text-xs font-mono tabular-nums text-[var(--status-success-text)] bg-[var(--status-success-bg)] border border-[var(--status-success-border)] p-3 rounded-[var(--radius-md)]">
              {recoveredSummary}
            </p>
          )}

          <div className="space-y-2">
            {bundle.shares.map((share, idx) => (
              <div key={share.participant_id} className="inset-well flex items-center justify-between px-3 py-2">
                <span className="text-xs font-mono tabular-nums text-[var(--text-primary)]">
                  Share #{share.participant_id} &middot; commit {share.commitment_hash.slice(0, 4).join('')}
                </span>
                <button
                  type="button"
                  onClick={() => void copyShare(idx, share)}
                  className="btn-secondary h-8 px-2.5 text-xs flex items-center gap-1.5"
                >
                  {copiedIdx === idx ? <Check size={12} /> : <Copy size={12} />}
                  <span>JSON</span>
                </button>
              </div>
            ))}
          </div>
        </div>
      )}
      </div>

      <div className="surface-card p-5 space-y-4">
        <div className="flex items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-[var(--text-primary)]">Hybrid Post-Quantum Archive (X25519 + ML-KEM-768)</h3>
            <p className="text-xs text-[var(--text-muted)] mt-0.5">
              Seal recovery notes with dual classical + FIPS 203 ML-KEM-768 key encapsulation
            </p>
          </div>
          <button type="button" onClick={() => void handleGeneratePq()} disabled={pqBusy} className="btn-secondary h-9 px-3 text-xs font-semibold flex items-center gap-1.5 shrink-0">
            {pqBusy ? <RefreshCw size={13} className="animate-spin" /> : <Shield size={13} />}
            <span>{pqKeypair ? 'Rotate PQ Keys' : 'Generate PQ Keypair'}</span>
          </button>
        </div>

        {pqKeypair && (
          <div className="space-y-3 animate-fade-in">
            <div className="inset-well p-3 space-y-1 text-[11px] font-mono tabular-nums text-[var(--text-secondary)] break-all">
              <div>x25519_pk: {pqKeypair.x25519_public_hex}</div>
              <div>mlkem768_ek: {pqKeypair.mlkem768_ek_hex.slice(0, 48)}&hellip; ({pqKeypair.mlkem768_ek_hex.length / 2} B)</div>
            </div>

            <div>
              <label className={LABEL_CLS}>Recovery Note / Capsule</label>
              <input type="text" value={pqNote} onChange={(e) => setPqNote(e.target.value)} className="input-field h-9 w-full px-3 text-sm font-mono" />
            </div>

            <div className="flex gap-2">
              <button type="button" onClick={() => void handleSealPq()} disabled={pqBusy || !pqNote.trim()} className="btn-primary flex-1 h-9 text-xs font-semibold flex items-center justify-center gap-1.5">
                <Lock size={13} />
                <span>Seal PQ Capsule</span>
              </button>
              {pqEnvelope && (
                <button type="button" onClick={() => void handleOpenPq()} disabled={pqBusy} className="btn-secondary h-9 px-3.5 text-xs font-semibold">
                  Open &amp; Verify
                </button>
              )}
            </div>

            {pqEnvelope && (
              <div className="inset-well p-3 text-[11px] font-mono tabular-nums text-[var(--text-secondary)] space-y-1">
                <div>v{pqEnvelope.version} &middot; mlkem768_ct: {pqEnvelope.mlkem768_ct.length} B &middot; ciphertext: {pqEnvelope.ciphertext.length} B</div>
              </div>
            )}

            {pqOpened !== null && (
              <div className="p-3 rounded-[var(--radius-md)] border bg-[var(--status-success-bg)] border-[var(--status-success-border)] text-[var(--status-success-text)] text-xs font-mono break-all">
                Unsealed: {pqOpened}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};

export default RecoveryPanel;
