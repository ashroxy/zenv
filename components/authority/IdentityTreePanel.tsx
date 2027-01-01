// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy
import type React from 'react';
import { useState } from 'react';
import { Check, Copy, Eye, EyeOff, Key, RefreshCw, Terminal } from '../Icons';
import {
  coreDeriveAge,
  coreDeriveSsh,
  coreDeriveTotp,
  type AgeResult,
  type SshResult,
} from '../../services/zenvCoreWasm';

interface IdentityTreePanelProps {
  masterKey: string;
  onError: (msg: string | null) => void;
}

type TreeKind = 'ssh' | 'age' | 'totp';

const IdentityTreePanel: React.FC<IdentityTreePanelProps> = ({ masterKey, onError }) => {
  const [kind, setKind] = useState<TreeKind>('ssh');
  const [label, setLabel] = useState('github');
  const [account, setAccount] = useState('ashroxy');
  const [epoch, setEpoch] = useState(1);
  const [busy, setBusy] = useState(false);
  const [revealSecret, setRevealSecret] = useState(false);
  const [copiedField, setCopiedField] = useState<string | null>(null);

  const [ssh, setSsh] = useState<SshResult | null>(null);
  const [age, setAge] = useState<AgeResult | null>(null);
  const [totp, setTotp] = useState<string | null>(null);

  const copyValue = async (field: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedField(field);
      window.setTimeout(() => setCopiedField(null), 1800);
    } catch {
      onError('Clipboard unavailable.');
    }
  };

  const handleDerive = async () => {
    if (!masterKey) {
      onError('Unlock with your master key first.');
      return;
    }
    onError(null);
    setBusy(true);
    setRevealSecret(false);
    try {
      if (kind === 'ssh') {
        setSsh(await coreDeriveSsh({ master_secret: masterKey, label, epoch }));
      } else if (kind === 'age') {
        setAge(await coreDeriveAge({ master_secret: masterKey, label, epoch }));
      } else {
        const res = await coreDeriveTotp({
          master_secret: masterKey,
          issuer: label,
          account,
          epoch,
          unix_secs: Math.floor(Date.now() / 1000),
        });
        setTotp(res.code);
      }
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Derivation failed.');
    } finally {
      setBusy(false);
    }
  };

  const hasActiveOutput = (kind === 'ssh' && ssh) || (kind === 'age' && age) || (kind === 'totp' && totp);

  return (
    <div className="space-y-4 lg:space-y-0 lg:grid lg:grid-cols-2 lg:gap-5 lg:items-start">
      <div className="surface-card p-5 space-y-4">
        <div className="inset-well flex gap-1.5 p-1">
          {([
            { id: 'ssh', label: 'SSH Ed25519' },
            { id: 'age', label: 'Age X25519' },
            { id: 'totp', label: 'TOTP' },
          ] as const).map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setKind(item.id)}
              className={`flex-1 h-9 text-xs font-medium ${
                kind === item.id ? 'btn-primary' : 'btn-ghost text-[var(--text-secondary)]'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>

        <div className="grid grid-cols-3 gap-3">
          <div className="col-span-2">
            <label className="block text-[11px] uppercase tracking-wider text-[var(--text-muted)] mb-1.5">
              {kind === 'totp' ? 'Issuer' : 'Target Label'}
            </label>
            <input
              type="text"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              className="input-field h-9 w-full px-3 text-sm font-mono"
              placeholder="github"
            />
          </div>
          <div>
            <label className="block text-[11px] uppercase tracking-wider text-[var(--text-muted)] mb-1.5">
              Epoch
            </label>
            <input
              type="number"
              min={1}
              value={epoch}
              onChange={(e) => setEpoch(Math.max(1, Number(e.target.value) || 1))}
              className="input-field h-9 w-full px-3 text-sm font-mono tabular-nums"
            />
          </div>
        </div>

        {kind === 'totp' && (
          <div>
            <label className="block text-[11px] uppercase tracking-wider text-[var(--text-muted)] mb-1.5">
              Account
            </label>
            <input
              type="text"
              value={account}
              onChange={(e) => setAccount(e.target.value)}
              className="input-field h-9 w-full px-3 text-sm font-mono"
            />
          </div>
        )}

        <button
          type="button"
          onClick={() => void handleDerive()}
          disabled={busy || !masterKey || !label.trim()}
          className="btn-primary w-full h-9 font-semibold text-sm flex items-center justify-center gap-2"
        >
          {busy ? <RefreshCw size={15} className="animate-spin" /> : <Terminal size={15} />}
          <span>{busy ? 'Running Argon2id...' : 'Derive via Rust Core'}</span>
        </button>
      </div>

      {kind === 'ssh' && ssh && (
        <div className="surface-card p-5 space-y-3 animate-fade-in">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-mono tabular-nums text-[var(--text-secondary)] truncate">{ssh.fingerprint_sha256}</span>
            <button
              type="button"
              onClick={() => void copyValue('ssh-pub', ssh.public_openssh)}
              className="btn-secondary h-9 px-3 text-xs flex items-center gap-1.5 shrink-0"
            >
              {copiedField === 'ssh-pub' ? <Check size={12} /> : <Copy size={12} />}
              <span>Public</span>
            </button>
          </div>
          <p className="inset-well text-xs font-mono text-[var(--text-primary)] break-all p-3">
            {ssh.public_openssh}
          </p>
          <div className="flex items-center justify-between pt-1">
            <button
              type="button"
              onClick={() => setRevealSecret((v) => !v)}
              className="btn-ghost h-9 px-2 text-xs flex items-center gap-1.5"
            >
              {revealSecret ? <EyeOff size={14} /> : <Eye size={14} />}
              <span>{revealSecret ? 'Hide Private Key' : 'Reveal Private Key'}</span>
            </button>
            <button
              type="button"
              onClick={() => void copyValue('ssh-priv', ssh.private_openssh_pem)}
              className="btn-secondary h-9 px-3 text-xs flex items-center gap-1.5"
            >
              {copiedField === 'ssh-priv' ? <Check size={12} /> : <Copy size={12} />}
              <span>Copy PEM</span>
            </button>
          </div>
          {revealSecret && (
            <pre className="inset-well text-[11px] font-mono text-[var(--text-primary)] overflow-x-auto p-3">
              {ssh.private_openssh_pem}
            </pre>
          )}
        </div>
      )}

      {kind === 'age' && age && (
        <div className="surface-card p-5 space-y-3 animate-fade-in">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-[var(--text-primary)]">Age Recipient</span>
            <button
              type="button"
              onClick={() => void copyValue('age-pub', age.public_recipient)}
              className="btn-secondary h-9 px-3 text-xs flex items-center gap-1.5"
            >
              {copiedField === 'age-pub' ? <Check size={12} /> : <Copy size={12} />}
              <span>Copy</span>
            </button>
          </div>
          <p className="inset-well text-xs font-mono text-[var(--text-primary)] break-all p-3">
            {age.public_recipient}
          </p>
          <div className="flex items-center justify-between">
            <button
              type="button"
              onClick={() => setRevealSecret((v) => !v)}
              className="btn-ghost h-9 px-2 text-xs flex items-center gap-1.5"
            >
              {revealSecret ? <EyeOff size={14} /> : <Eye size={14} />}
              <span>{revealSecret ? 'Hide Identity' : 'Reveal Secret Identity'}</span>
            </button>
            <button
              type="button"
              onClick={() => void copyValue('age-sec', age.secret_identity)}
              className="btn-secondary h-9 px-3 text-xs flex items-center gap-1.5"
            >
              {copiedField === 'age-sec' ? <Check size={12} /> : <Copy size={12} />}
              <span>Copy Secret</span>
            </button>
          </div>
          {revealSecret && (
            <p className="inset-well text-xs font-mono text-[var(--text-primary)] break-all p-3">
              {age.secret_identity}
            </p>
          )}
        </div>
      )}

      {kind === 'totp' && totp && (
        <div className="surface-card p-5 flex items-center justify-between animate-fade-in">
          <div>
            <p className="text-[11px] uppercase tracking-wider text-[var(--text-muted)]">Current Code</p>
            <p className="text-3xl font-mono font-bold tabular-nums tracking-[0.2em] text-[var(--text-primary)] mt-1">{totp}</p>
          </div>
          <button
            type="button"
            onClick={() => void copyValue('totp', totp)}
            className="btn-primary h-9 w-9 flex items-center justify-center"
            aria-label="Copy TOTP code"
          >
            {copiedField === 'totp' ? <Check size={16} /> : <Key size={16} />}
          </button>
        </div>
      )}

      {!hasActiveOutput && (
        <div className="hidden lg:block surface-card p-5">
          <div className="inset-well p-6 text-center space-y-1.5">
            <Terminal size={18} className="mx-auto text-[var(--text-muted)]" />
            <p className="text-xs font-medium text-[var(--text-secondary)]">No key material derived yet</p>
            <p className="text-[11px] text-[var(--text-muted)]">
              Unlock your master key and derive an SSH Ed25519 key, Age X25519 identity, or TOTP code.
            </p>
          </div>
        </div>
      )}
    </div>
  );
};

export default IdentityTreePanel;
