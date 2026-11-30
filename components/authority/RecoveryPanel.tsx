// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy
import React, { useState } from 'react';
import { Check, Copy, RefreshCw } from '../Icons';
import {
  coreCreateRecoveryBundle,
  coreRecoverFromShares,
  type RecoveryBundleResult,
} from '../../services/zenvCoreWasm';

interface RecoveryPanelProps {
  onError: (msg: string | null) => void;
}

const RecoveryPanel: React.FC<RecoveryPanelProps> = ({ onError }) => {
  const [threshold, setThreshold] = useState(2);
  const [totalShares, setTotalShares] = useState(3);
  const [bundle, setBundle] = useState<RecoveryBundleResult | null>(null);
  const [recoveredSummary, setRecoveredSummary] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null);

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
      const subset = bundle.shares.slice(0, targetThreshold);
      const capsule = await coreRecoverFromShares({
        sealed_capsule: bundle.sealed_capsule,
        shares: subset,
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

  return (
    <div className="space-y-4">
      <div className="bg-surface rounded-[2rem] p-6 border border-white/5 space-y-4">
        <div>
          <h3 className="text-sm font-semibold text-white">Threshold Recovery Wrapping</h3>
          <p className="text-xs text-zinc-500">
            Splits a random wrapping key across signed GF(256) shares without exporting the Argon2id root
          </p>
        </div>

        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-[11px] uppercase tracking-wider text-zinc-500 mb-1">
              Threshold (t)
            </label>
            <input
              type="number"
              min={2}
              max={totalShares}
              value={threshold}
              onChange={(e) => setThreshold(Math.max(2, Math.min(totalShares, Number(e.target.value) || 2)))}
              className="w-full bg-black/40 border border-white/10 rounded-xl px-3 py-2 text-sm text-white font-mono focus:outline-none"
            />
          </div>
          <div>
            <label className="block text-[11px] uppercase tracking-wider text-zinc-500 mb-1">
              Total Shares (n)
            </label>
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
              className="w-full bg-black/40 border border-white/10 rounded-xl px-3 py-2 text-sm text-white font-mono focus:outline-none"
            />
          </div>
        </div>

        <button
          type="button"
          onClick={() => void handleGenerate()}
          disabled={busy}
          className="w-full py-3.5 bg-white text-black rounded-xl font-semibold text-sm flex items-center justify-center gap-2 hover:bg-zinc-200 transition-colors disabled:opacity-40"
        >
          {busy && <RefreshCw size={16} className="animate-spin" />}
          <span>Generate {threshold}-of-{totalShares} Shares</span>
        </button>
      </div>

      {bundle && (
        <div className="bg-surface rounded-[2rem] p-6 border border-white/5 space-y-3 animate-fade-in">
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono text-zinc-400">
              {bundle.shares.length} signed shares generated
            </span>
            <button
              type="button"
              onClick={() => void handleVerifyRecovery()}
              className="text-xs bg-white text-black px-3 py-1.5 rounded-lg font-medium hover:bg-zinc-200 transition-colors"
            >
              Test {threshold}-of-{totalShares} Recovery
            </button>
          </div>

          {recoveredSummary && (
            <p className="text-xs font-mono text-green-400 bg-green-500/10 border border-green-500/20 p-3 rounded-xl">
              {recoveredSummary}
            </p>
          )}

          <div className="space-y-2">
            {bundle.shares.map((share, idx) => (
              <div
                key={share.participant_id}
                className="flex items-center justify-between bg-black/40 px-3.5 py-2.5 rounded-xl border border-white/5"
              >
                <span className="text-xs font-mono text-zinc-300">
                  Share #{share.participant_id} &middot; commit {share.commitment_hash.slice(0, 4).join('')}
                </span>
                <button
                  type="button"
                  onClick={() => void copyShare(idx, share)}
                  className="text-xs text-white flex items-center gap-1 bg-white/10 px-2.5 py-1 rounded-lg hover:bg-white/20"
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
  );
};

export default RecoveryPanel;
