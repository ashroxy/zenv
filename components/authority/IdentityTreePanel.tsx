// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy
import React, { useState } from 'react';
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

  return (
    <div className="space-y-4">
      <div className="bg-surface rounded-[2rem] p-6 border border-white/5 space-y-4">
        <div className="flex gap-2">
          {([
            { id: 'ssh', label: 'SSH Ed25519' },
            { id: 'age', label: 'Age X25519' },
            { id: 'totp', label: 'TOTP' },
          ] as const).map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setKind(item.id)}
              className={`flex-1 py-2.5 rounded-xl text-xs font-medium transition-colors ${
                kind === item.id
                  ? 'bg-white text-black'
                  : 'bg-black/40 text-zinc-400 hover:text-white border border-white/5'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>

        <div className="grid grid-cols-3 gap-3">
          <div className="col-span-2">
            <label className="block text-[11px] uppercase tracking-wider text-zinc-500 mb-1.5">
              {kind === 'totp' ? 'Issuer' : 'Target Label'}
            </label>
            <input
              type="text"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              className="w-full bg-black/40 border border-white/10 rounded-xl px-3.5 py-2.5 text-sm text-white font-mono focus:outline-none focus:border-white/30"
              placeholder="github"
            />
          </div>
          <div>
            <label className="block text-[11px] uppercase tracking-wider text-zinc-500 mb-1.5">
              Epoch
            </label>
            <input
              type="number"
              min={1}
              value={epoch}
              onChange={(e) => setEpoch(Math.max(1, Number(e.target.value) || 1))}
              className="w-full bg-black/40 border border-white/10 rounded-xl px-3.5 py-2.5 text-sm text-white font-mono focus:outline-none focus:border-white/30"
            />
          </div>
        </div>

        {kind === 'totp' && (
          <div>
            <label className="block text-[11px] uppercase tracking-wider text-zinc-500 mb-1.5">
              Account
            </label>
            <input
              type="text"
              value={account}
              onChange={(e) => setAccount(e.target.value)}
              className="w-full bg-black/40 border border-white/10 rounded-xl px-3.5 py-2.5 text-sm text-white font-mono focus:outline-none focus:border-white/30"
            />
          </div>
        )}

        <button
          type="button"
          onClick={() => void handleDerive()}
          disabled={busy || !masterKey || !label.trim()}
          className="w-full py-3.5 bg-white text-black rounded-xl font-semibold text-sm flex items-center justify-center gap-2 hover:bg-zinc-200 transition-colors disabled:opacity-40"
        >
          {busy ? <RefreshCw size={16} className="animate-spin" /> : <Terminal size={16} />}
          <span>{busy ? 'Running Argon2id...' : 'Derive via Rust Core'}</span>
        </button>
      </div>

      {kind === 'ssh' && ssh && (
        <div className="bg-surface rounded-[2rem] p-6 border border-white/5 space-y-3 animate-fade-in">
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono text-zinc-400">{ssh.fingerprint_sha256}</span>
            <button
              type="button"
              onClick={() => void copyValue('ssh-pub', ssh.public_openssh)}
              className="text-xs text-white flex items-center gap-1.5 bg-white/10 px-3 py-1.5 rounded-lg hover:bg-white/20"
            >
              {copiedField === 'ssh-pub' ? <Check size={12} /> : <Copy size={12} />}
              <span>Public</span>
            </button>
          </div>
          <p className="text-xs font-mono text-zinc-300 break-all bg-black/40 p-3 rounded-xl border border-white/5">
            {ssh.public_openssh}
          </p>
          <div className="flex items-center justify-between pt-1">
            <button
              type="button"
              onClick={() => setRevealSecret((v) => !v)}
              className="text-xs text-zinc-400 hover:text-white flex items-center gap-1.5"
            >
              {revealSecret ? <EyeOff size={14} /> : <Eye size={14} />}
              <span>{revealSecret ? 'Hide Private Key' : 'Reveal Private Key'}</span>
            </button>
            <button
              type="button"
              onClick={() => void copyValue('ssh-priv', ssh.private_openssh_pem)}
              className="text-xs text-white flex items-center gap-1.5 bg-white/10 px-3 py-1.5 rounded-lg hover:bg-white/20"
            >
              {copiedField === 'ssh-priv' ? <Check size={12} /> : <Copy size={12} />}
              <span>Copy PEM</span>
            </button>
          </div>
          {revealSecret && (
            <pre className="text-[11px] font-mono text-zinc-300 overflow-x-auto bg-black/60 p-3 rounded-xl border border-white/10">
              {ssh.private_openssh_pem}
            </pre>
          )}
        </div>
      )}

      {kind === 'age' && age && (
        <div className="bg-surface rounded-[2rem] p-6 border border-white/5 space-y-3 animate-fade-in">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-zinc-300">Age Recipient</span>
            <button
              type="button"
              onClick={() => void copyValue('age-pub', age.public_recipient)}
              className="text-xs text-white flex items-center gap-1.5 bg-white/10 px-3 py-1.5 rounded-lg hover:bg-white/20"
            >
              {copiedField === 'age-pub' ? <Check size={12} /> : <Copy size={12} />}
              <span>Copy</span>
            </button>
          </div>
          <p className="text-xs font-mono text-zinc-300 break-all bg-black/40 p-3 rounded-xl border border-white/5">
            {age.public_recipient}
          </p>
          <div className="flex items-center justify-between">
            <button
              type="button"
              onClick={() => setRevealSecret((v) => !v)}
              className="text-xs text-zinc-400 hover:text-white flex items-center gap-1.5"
            >
              {revealSecret ? <EyeOff size={14} /> : <Eye size={14} />}
              <span>{revealSecret ? 'Hide Identity' : 'Reveal Secret Identity'}</span>
            </button>
            <button
              type="button"
              onClick={() => void copyValue('age-sec', age.secret_identity)}
              className="text-xs text-white flex items-center gap-1.5 bg-white/10 px-3 py-1.5 rounded-lg hover:bg-white/20"
            >
              {copiedField === 'age-sec' ? <Check size={12} /> : <Copy size={12} />}
              <span>Copy Secret</span>
            </button>
          </div>
          {revealSecret && (
            <p className="text-xs font-mono text-zinc-300 break-all bg-black/60 p-3 rounded-xl border border-white/10">
              {age.secret_identity}
            </p>
          )}
        </div>
      )}

      {kind === 'totp' && totp && (
        <div className="bg-surface rounded-[2rem] p-6 border border-white/5 flex items-center justify-between animate-fade-in">
          <div>
            <p className="text-[11px] uppercase tracking-wider text-zinc-500">Current Code</p>
            <p className="text-3xl font-mono font-bold tracking-[0.2em] text-white mt-1">{totp}</p>
          </div>
          <button
            type="button"
            onClick={() => void copyValue('totp', totp)}
            className="p-3 bg-white text-black rounded-xl hover:bg-zinc-200 transition-colors"
            aria-label="Copy TOTP code"
          >
            {copiedField === 'totp' ? <Check size={18} /> : <Key size={18} />}
          </button>
        </div>
      )}
    </div>
  );
};

export default IdentityTreePanel;
