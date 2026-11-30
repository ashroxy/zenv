// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy
import React, { useState } from 'react';
import { Check, Copy, RefreshCw, Shield } from '../Icons';
import {
  coreIssueLease,
  coreVerifyLease,
  type LeaseResult,
} from '../../services/zenvCoreWasm';

interface LeasePanelProps {
  masterKey: string;
  onError: (msg: string | null) => void;
}

const TTL_OPTIONS = [
  { label: '5m', secs: 300 },
  { label: '15m', secs: 900 },
  { label: '1h', secs: 3600 },
  { label: '24h', secs: 86400 },
] as const;

const LeasePanel: React.FC<LeasePanelProps> = ({ masterKey, onError }) => {
  const [authorityScope, setAuthorityScope] = useState('prod-ssh');
  const [authorityEpoch, setAuthorityEpoch] = useState(1);
  const [audience, setAudience] = useState('bastion.internal');
  const [principal, setPrincipal] = useState('deploy');
  const [forceCommand, setForceCommand] = useState('');
  const [ttlSecs, setTtlSecs] = useState(900);
  const [busy, setBusy] = useState(false);
  const [issued, setIssued] = useState<LeaseResult | null>(null);
  const [verifyStatus, setVerifyStatus] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const handleIssue = async () => {
    if (!masterKey) {
      onError('Unlock with your master key to sign a capability lease.');
      return;
    }
    onError(null);
    setVerifyStatus(null);
    setBusy(true);
    try {
      const res = await coreIssueLease({
        master_secret: masterKey,
        authority_scope: authorityScope,
        authority_epoch: authorityEpoch,
        audience,
        scope: principal,
        ttl_secs: ttlSecs,
        force_command: forceCommand.trim() || undefined,
        now_unix: Math.floor(Date.now() / 1000),
      });
      setIssued(res);
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Could not issue lease.');
    } finally {
      setBusy(false);
    }
  };

  const handleBumpEpoch = async () => {
    const nextEpoch = authorityEpoch + 1;
    setAuthorityEpoch(nextEpoch);
    if (!issued) return;
    try {
      await coreVerifyLease({
        lease: issued.lease,
        current_epoch: nextEpoch,
        now_unix: Math.floor(Date.now() / 1000),
      });
      setVerifyStatus('Valid');
    } catch (err) {
      setVerifyStatus(err instanceof Error ? err.message : 'Revoked');
    }
  };

  const copyCert = async () => {
    if (!issued?.certificate_openssh) return;
    try {
      await navigator.clipboard.writeText(issued.certificate_openssh);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      onError('Clipboard unavailable.');
    }
  };

  return (
    <div className="space-y-4">
      <div className="bg-surface rounded-[2rem] p-6 border border-white/5 space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-white">SSH Capability Lease</h3>
            <p className="text-xs text-zinc-500">Issue short-lived OpenSSH certs without exporting CA keys</p>
          </div>
          <span className="px-2.5 py-1 rounded-full bg-black/50 border border-white/10 text-xs font-mono text-zinc-300">
            e{authorityEpoch}
          </span>
        </div>

        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-[11px] uppercase tracking-wider text-zinc-500 mb-1">CA Scope</label>
            <input
              type="text"
              value={authorityScope}
              onChange={(e) => setAuthorityScope(e.target.value)}
              className="w-full bg-black/40 border border-white/10 rounded-xl px-3 py-2 text-sm text-white font-mono focus:outline-none"
            />
          </div>
          <div>
            <label className="block text-[11px] uppercase tracking-wider text-zinc-500 mb-1">Principal</label>
            <input
              type="text"
              value={principal}
              onChange={(e) => setPrincipal(e.target.value)}
              className="w-full bg-black/40 border border-white/10 rounded-xl px-3 py-2 text-sm text-white font-mono focus:outline-none"
            />
          </div>
        </div>

        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-[11px] uppercase tracking-wider text-zinc-500 mb-1">Audience Host</label>
            <input
              type="text"
              value={audience}
              onChange={(e) => setAudience(e.target.value)}
              className="w-full bg-black/40 border border-white/10 rounded-xl px-3 py-2 text-sm text-white font-mono focus:outline-none"
            />
          </div>
          <div>
            <label className="block text-[11px] uppercase tracking-wider text-zinc-500 mb-1">Force Command</label>
            <input
              type="text"
              value={forceCommand}
              onChange={(e) => setForceCommand(e.target.value)}
              placeholder="optional"
              className="w-full bg-black/40 border border-white/10 rounded-xl px-3 py-2 text-sm text-white font-mono focus:outline-none placeholder-zinc-600"
            />
          </div>
        </div>

        <div className="flex gap-2">
          {TTL_OPTIONS.map((opt) => (
            <button
              key={opt.secs}
              type="button"
              onClick={() => setTtlSecs(opt.secs)}
              className={`flex-1 py-2 rounded-xl text-xs font-mono transition-colors ${
                ttlSecs === opt.secs
                  ? 'bg-white text-black font-semibold'
                  : 'bg-black/40 text-zinc-400 hover:text-white border border-white/5'
              }`}
            >
              {opt.label}
            </button>
          ))}
        </div>

        <div className="flex gap-2">
          <button
            type="button"
            onClick={() => void handleIssue()}
            disabled={busy || !masterKey}
            className="flex-1 py-3.5 bg-white text-black rounded-xl font-semibold text-sm flex items-center justify-center gap-2 hover:bg-zinc-200 transition-colors disabled:opacity-40"
          >
            {busy ? <RefreshCw size={16} className="animate-spin" /> : <Shield size={16} />}
            <span>{busy ? 'Signing...' : 'Issue Lease'}</span>
          </button>
          <button
            type="button"
            onClick={() => void handleBumpEpoch()}
            className="px-4 py-3.5 bg-red-500/10 border border-red-500/20 text-red-400 rounded-xl text-xs font-semibold hover:bg-red-500/20 transition-colors"
          >
            Bump Epoch
          </button>
        </div>
      </div>

      {issued && (
        <div className="bg-surface rounded-[2rem] p-6 border border-white/5 space-y-3 animate-fade-in">
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono text-zinc-400">
              ID {issued.lease_id_hex.slice(0, 12)} &middot; e{issued.revocation_epoch}
            </span>
            {verifyStatus && (
              <span className="text-xs font-mono text-red-400">{verifyStatus}</span>
            )}
          </div>
          <p className="text-[11px] font-mono text-zinc-400 break-all bg-black/40 p-3 rounded-xl border border-white/5">
            CA: {issued.authority_ca_public_key}
          </p>
          {issued.certificate_openssh && (
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs text-zinc-400">OpenSSH User Certificate</span>
                <button
                  type="button"
                  onClick={() => void copyCert()}
                  className="text-xs text-white flex items-center gap-1.5 bg-white/10 px-3 py-1.5 rounded-lg hover:bg-white/20"
                >
                  {copied ? <Check size={12} /> : <Copy size={12} />}
                  <span>Copy Cert</span>
                </button>
              </div>
              <p className="text-[11px] font-mono text-zinc-300 break-all bg-black/60 p-3 rounded-xl border border-white/10 max-h-32 overflow-y-auto">
                {issued.certificate_openssh}
              </p>
            </div>
          )}
        </div>
      )}
    </div>
  );
};

export default LeasePanel;
