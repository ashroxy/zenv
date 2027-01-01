// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy
import type React from 'react';
import { useState } from 'react';
import { Check, Copy, Download, Lock, RefreshCw, Shield } from '../Icons';
import type { PasswordRecipe } from '../../types';
import { capsuleContents, compareWithVault, exportCapsule, openCapsule } from '../../services/recovery';
import {
  coreCreateRecoveryBundle,
  coreGeneratePqKeypair,
  coreHybridOpenPq,
  coreHybridSealPq,
  type PolicyCapsule,
  type PqHybridEnvelope,
  type PqHybridKeypair,
  type RecoveryBundleResult,
} from '../../services/zenvCoreWasm';

interface RecoveryPanelProps {
  recipes: PasswordRecipe[];
  profileId: string;
  /** Without the Master Key, no recipes doesn't mean that there are none. */
  locked: boolean;
  onError: (msg: string | null) => void;
  onRecordEvent?: (payload: Record<string, unknown>) => Promise<void> | void;
}

const SUCCESS_CLS = 'text-[var(--status-success-text)] bg-[var(--status-success-bg)] border-[var(--status-success-border)]';
const WARNING_CLS = 'text-[var(--status-warning-text)] bg-[var(--status-warning-bg)] border-[var(--status-warning-border)]';
const LABEL_CLS = 'block text-[11px] uppercase tracking-wider text-[var(--text-muted)] mb-1.5';

const nameOf = (service: string, username: string) => `${service} · ${username}`;

const classesOf = ({ password_policy: p }: PolicyCapsule) =>
  [p.lowercase && 'a-z', p.uppercase && 'A-Z', p.numbers && '0-9', p.special && 'symbols'].filter(Boolean).join(', ');

const RecoveryPanel: React.FC<RecoveryPanelProps> = ({ recipes, profileId, locked, onError }) => {
  const [recipeId, setRecipeId] = useState('');
  const [threshold, setThreshold] = useState(2);
  const [totalShares, setTotalShares] = useState(3);
  const [bundle, setBundle] = useState<(RecoveryBundleResult & { name: string }) | null>(null);
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState<string | null>(null);

  const [capsuleText, setCapsuleText] = useState('');
  const [sharesText, setSharesText] = useState('');
  const [opened, setOpened] = useState<PolicyCapsule | null>(null);
  const [testError, setTestError] = useState<string | null>(null);

  const recipe = recipes.find((r) => r.id === recipeId) ?? recipes[0];
  const comparison = opened && (recipe || !locked) ? compareWithVault(opened, recipes, profileId) : null;

  const [pqKeypair, setPqKeypair] = useState<PqHybridKeypair | null>(null);
  const [pqNote, setPqNote] = useState('zenv-emergency-recovery-capsule-v2');
  const [pqEnvelope, setPqEnvelope] = useState<PqHybridEnvelope | null>(null);
  const [pqOpened, setPqOpened] = useState<string | null>(null);
  const [pqBusy, setPqBusy] = useState(false);

  const handleGenerate = async () => {
    if (!recipe) return;
    onError(null);
    setBusy(true);
    try {
      const res = await coreCreateRecoveryBundle({
        ...capsuleContents(recipe, profileId),
        threshold,
        total_shares: totalShares,
        share_epoch: 1,
      });
      setBundle({ ...res, name: nameOf(recipe.serviceName, recipe.username) });
      setCapsuleText(exportCapsule(res.sealed_capsule));
      // Shares of an earlier set don't open the new capsule.
      setSharesText('');
      setOpened(null);
      setTestError(null);
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to create recovery shares.');
    } finally {
      setBusy(false);
    }
  };

  const handleTestRecovery = async () => {
    setOpened(null);
    setTestError(null);
    setBusy(true);
    try {
      setOpened(await openCapsule(capsuleText, sharesText));
    } catch (err) {
      setTestError(err instanceof Error ? err.message : 'The capsule could not be opened.');
    } finally {
      setBusy(false);
    }
  };

  const copy = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(id);
      window.setTimeout(() => setCopied(null), 1800);
    } catch {
      onError('Clipboard unavailable.');
    }
  };

  const downloadCapsule = (sealed: RecoveryBundleResult['sealed_capsule']) => {
    const url = URL.createObjectURL(new Blob([exportCapsule(sealed)], { type: 'application/json' }));
    const a = document.createElement('a');
    a.href = url;
    // The name doesn't say what is inside: that is encrypted for a reason.
    a.download = `Zenv_recovery_capsule_${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const copyButton = (id: string, label: string, text: () => string) => (
    <button
      type="button"
      onClick={() => void copy(id, text())}
      aria-label={`Copy ${label}`}
      className="btn-secondary h-8 px-2.5 text-xs flex items-center gap-1.5"
    >
      {copied === id ? <Check size={12} /> : <Copy size={12} />}
      <span>Copy</span>
    </button>
  );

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
            Seals a saved recipe in a capsule and splits its random key across signed GF(256) shares. Your Master Key
            isn't in it, so the password still needs that.
          </p>
        </div>

        <div>
          <label htmlFor="recovery-recipe" className={LABEL_CLS}>Saved recipe</label>
          {recipe ? (
            <select
              id="recovery-recipe"
              value={recipe.id}
              onChange={(e) => setRecipeId(e.target.value)}
              className="input-field h-9 w-full px-3 text-sm"
            >
              {recipes.map((r) => (
                <option key={r.id} value={r.id}>{nameOf(r.serviceName, r.username)}</option>
              ))}
            </select>
          ) : (
            <p id="recovery-recipe" className="text-xs text-[var(--text-secondary)]">
              {locked
                ? 'Enter your Master Key above to choose one.'
                : 'Nothing is saved in this profile yet. Save a recipe in the Generator first.'}
            </p>
          )}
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
          disabled={busy || !recipe}
          className="btn-primary w-full h-9 font-semibold text-sm flex items-center justify-center gap-2 tabular-nums"
        >
          {busy && <RefreshCw size={15} className="animate-spin" />}
          <span>Generate {threshold}-of-{totalShares} Shares</span>
        </button>
      </div>

      {bundle && (
        <div className="surface-card p-5 space-y-3 animate-fade-in">
          <div>
            <h3 className="text-sm font-semibold text-[var(--text-primary)] break-words">Recovery set for {bundle.name}</h3>
            <p className="text-xs text-[var(--text-muted)] mt-0.5 tabular-nums">
              Keep the capsule yourself and hand out the shares. Any {bundle.shares[0]?.threshold} of
              the {bundle.shares.length} open it. Without the capsule the shares open nothing.
            </p>
          </div>

          <div className="space-y-2">
            <div className="inset-well flex items-center justify-between gap-2 px-3 py-2">
              <span className="text-xs font-mono text-[var(--text-primary)]">Sealed capsule</span>
              <span className="flex gap-1.5">
                <button
                  type="button"
                  onClick={() => downloadCapsule(bundle.sealed_capsule)}
                  aria-label="Save the sealed capsule as a file"
                  className="btn-secondary h-8 px-2.5 text-xs flex items-center gap-1.5"
                >
                  <Download size={12} />
                  <span>File</span>
                </button>
                {copyButton('capsule', 'the sealed capsule', () => exportCapsule(bundle.sealed_capsule))}
              </span>
            </div>
            {bundle.shares.map((share) => (
              <div key={share.participant_id} className="inset-well flex items-center justify-between gap-2 px-3 py-2">
                <span className="text-xs font-mono tabular-nums text-[var(--text-primary)]">Share #{share.participant_id}</span>
                {copyButton(`share-${share.participant_id}`, `share #${share.participant_id}`, () => JSON.stringify(share))}
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="surface-card p-5 space-y-3">
        <div>
          <h3 className="text-sm font-semibold text-[var(--text-primary)]">Test Recovery</h3>
          <p className="text-xs text-[var(--text-muted)] mt-0.5">
            Opens a capsule with the shares you paste, as it would be done in an emergency
          </p>
        </div>
        <div>
          <label htmlFor="recovery-capsule" className={LABEL_CLS}>Sealed capsule</label>
          <textarea
            id="recovery-capsule"
            rows={2}
            value={capsuleText}
            onChange={(e) => setCapsuleText(e.target.value)}
            spellCheck={false}
            className="input-field w-full p-2.5 text-xs font-mono"
          />
        </div>
        <div>
          <label htmlFor="recovery-shares" className={LABEL_CLS}>Shares, one after the other</label>
          <textarea
            id="recovery-shares"
            rows={4}
            value={sharesText}
            onChange={(e) => setSharesText(e.target.value)}
            spellCheck={false}
            className="input-field w-full p-2.5 text-xs font-mono"
          />
        </div>
        <button
          type="button"
          onClick={() => void handleTestRecovery()}
          disabled={busy || !capsuleText.trim() || !sharesText.trim()}
          className="btn-primary w-full h-9 text-sm font-semibold"
        >
          Open Capsule
        </button>

        {testError && (
          <p role="alert" className="text-xs text-[var(--status-danger-text)] bg-[var(--status-danger-bg)] border border-[var(--status-danger-border)] p-3 rounded-[var(--radius-md)]">
            {testError}
          </p>
        )}
        {opened && (
          <div role="status" className={`text-xs border p-3 rounded-[var(--radius-md)] space-y-1 break-words ${comparison?.state === 'changed' ? WARNING_CLS : SUCCESS_CLS}`}>
            <p className="font-semibold">{nameOf(opened.relying_party_id, opened.account_hint)}</p>
            <p className="font-mono tabular-nums">
              counter {opened.rotation_epoch}, {opened.password_policy.length} characters: {classesOf(opened)}
            </p>
            <p>
              {comparison === null && 'Unlock the vault to compare it with the saved recipe.'}
              {comparison?.state === 'same' && 'Same as the saved recipe, so it gives the same password.'}
              {comparison?.state === 'not-saved' && 'This recipe is not saved in this vault.'}
              {comparison?.state === 'changed' &&
                `The saved recipe is different now (${comparison.fields.join(', ')}). This capsule gives the password from before.`}
            </p>
          </div>
        )}
      </div>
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
