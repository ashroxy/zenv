// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy
import type React from 'react';
import { useEffect, useState } from 'react';
import { ChevronDown, ChevronUp, QrCode } from 'lucide-react';
import { Check, Copy, Download, RefreshCw, Shield, Terminal, Upload } from '../Icons';
import QrCodeCanvas from './QrCodeCanvas';
import {
  coreAttenuateLease, coreComputePlanHash, coreIssueLease, coreVerifyAttenuatedLease, coreVerifyLease,
  type AttenuatedLease, type LeaseResult, type VerifyAttenuatedLeaseResult,
} from '../../services/zenvCoreWasm';

interface LeasePanelProps {
  masterKey: string;
  onError: (msg: string | null) => void;
  onRecordEvent?: (payload: Record<string, unknown>) => Promise<void> | void;
}

interface ActiveLeaseEntry {
  id: string;
  principal: string;
  audience: string;
  planLocked: boolean;
  planCommand: string;
  planArgs: string;
  planHashHex: string | null;
  ttlSecs: number;
  result: LeaseResult;
  attenuated: AttenuatedLease | null;
}

const POLICY_PRESETS = [
  { label: 'Git Read-Only', authorityScope: 'prod-ssh', audience: 'git.internal', principal: 'git', ttlSecs: 300, readOnly: true, planCommand: 'git-upload-pack', planArgs: 'org/zenv.git', commandPrefix: 'git-upload-pack' },
  { label: 'Branch Push', authorityScope: 'prod-ssh', audience: 'git.internal', principal: 'deploy', ttlSecs: 900, readOnly: false, planCommand: 'git-receive-pack', planArgs: 'org/zenv.git', commandPrefix: 'git-receive-pack' },
  { label: 'Deploy Dry-Run', authorityScope: 'prod-ssh', audience: 'bastion.internal', principal: 'deploy', ttlSecs: 300, readOnly: true, planCommand: 'systemctl', planArgs: 'status api.service', commandPrefix: 'systemctl status' },
  { label: 'MCP Sandbox', authorityScope: 'mcp-local', audience: 'localhost', principal: 'agent', ttlSecs: 900, readOnly: true, planCommand: 'mcp-tool', planArgs: '--read-only', commandPrefix: 'mcp-tool' },
] as const;

const TTL_OPTIONS = [{ label: '5m', secs: 300 }, { label: '15m', secs: 900 }, { label: '1h', secs: 3600 }, { label: '24h', secs: 86400 }] as const;
const INPUT_CLS = 'input-field h-9 w-full px-3 text-sm font-mono';
const LABEL_CLS = 'block text-[11px] uppercase tracking-wider text-[var(--text-muted)] mb-1';

function randomHex32(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function formatCountdown(expiresAt: number, nowSec: number): string {
  const rem = Math.max(0, expiresAt - nowSec);
  return `${String(Math.floor(rem / 60)).padStart(2, '0')}:${String(rem % 60).padStart(2, '0')}`;
}

function getLeaseStatus(expiresAt: number, revEpoch: number, currentEpoch: number, nowSec: number) {
  if (currentEpoch > revEpoch) return { label: 'REVOKED' as const, cls: 'bg-[var(--status-danger-bg)] border-[var(--status-danger-border)] text-[var(--status-danger-text)]' };
  if (nowSec >= expiresAt) return { label: 'EXPIRED' as const, cls: 'bg-[var(--status-warning-bg)] border-[var(--status-warning-border)] text-[var(--status-warning-text)]' };
  return { label: 'ACTIVE' as const, cls: 'bg-[var(--status-success-bg)] border-[var(--status-success-border)] text-[var(--status-success-text)]' };
}

const LeasePanel: React.FC<LeasePanelProps> = ({ masterKey, onError, onRecordEvent }) => {
  const [authorityScope, setAuthorityScope] = useState('prod-ssh');
  const [authorityEpoch, setAuthorityEpoch] = useState(1);
  const [audience, setAudience] = useState('bastion.internal');
  const [principal, setPrincipal] = useState('deploy');
  const [forceCommand, setForceCommand] = useState('');
  const [ttlSecs, setTtlSecs] = useState(900);
  const [bindPlanHash, setBindPlanHash] = useState(false);
  const [planCommand, setPlanCommand] = useState('systemctl');
  const [planArgs, setPlanArgs] = useState('restart api.service');
  const [planHashHex, setPlanHashHex] = useState<string | null>(null);

  const [busy, setBusy] = useState(false);
  const [activeLeases, setActiveLeases] = useState<ActiveLeaseEntry[]>([]);
  const [selectedLeaseId, setSelectedLeaseId] = useState<string | null>(null);
  const [nowSec, setNowSec] = useState(() => Math.floor(Date.now() / 1000));
  const [verifyStatus, setVerifyStatus] = useState<{ ok: boolean; label: string } | null>(null);
  const [copiedField, setCopiedField] = useState<'cert' | 'chain' | 'cli' | null>(null);
  const [importOpen, setImportOpen] = useState(false);
  const [requestJson, setRequestJson] = useState('');
  const [showQr, setShowQr] = useState(false);
  const [proofOpen, setProofOpen] = useState(false);

  const [readOnly, setReadOnly] = useState(true);
  const [commandPrefix, setCommandPrefix] = useState('systemctl status');
  const [subTtlSecs, setSubTtlSecs] = useState(300);
  const [maxDelegationDepth, setMaxDelegationDepth] = useState(1);
  const [chainResult, setChainResult] = useState<VerifyAttenuatedLeaseResult | null>(null);
  const [chainError, setChainError] = useState<string | null>(null);
  const [attenuateBusy, setAttenuateBusy] = useState(false);
  const [verifyBusy, setVerifyBusy] = useState(false);

  const activeEntry = activeLeases.find((e) => e.id === selectedLeaseId) ?? activeLeases[0] ?? null;
  const issued = activeEntry?.result ?? null;
  const attenuated = activeEntry?.attenuated ?? null;

  useEffect(() => {
    const id = window.setInterval(() => setNowSec(Math.floor(Date.now() / 1000)), 1000);
    return () => window.clearInterval(id);
  }, []);

  useEffect(() => {
    if (!bindPlanHash) return;
    let cancelled = false;
    void coreComputePlanHash({ target: audience, principal, command: planCommand, args_canonical: planArgs })
      .then((res) => { if (!cancelled) setPlanHashHex(res.plan_hash_hex); })
      .catch((err: unknown) => {
        if (!cancelled) onError(err instanceof Error ? err.message : 'Failed to compute plan hash.');
      });
    return () => { cancelled = true; };
  }, [bindPlanHash, audience, principal, planCommand, planArgs, onError]);

  const applyPreset = (p: (typeof POLICY_PRESETS)[number]) => {
    setAuthorityScope(p.authorityScope);
    setAudience(p.audience);
    setPrincipal(p.principal);
    setTtlSecs(p.ttlSecs);
    setReadOnly(p.readOnly);
    setPlanCommand(p.planCommand);
    setPlanArgs(p.planArgs);
    setCommandPrefix(p.commandPrefix);
    setBindPlanHash(true);
    setPlanHashHex(null);
    setSubTtlSecs((prev) => Math.min(prev, p.ttlSecs));
  };

  const selectLease = (entry: ActiveLeaseEntry) => {
    setSelectedLeaseId(entry.id);
    setVerifyStatus(null);
    setChainResult(null);
    setChainError(null);
    setSubTtlSecs((prev) => Math.min(prev, entry.ttlSecs));
  };

  const handleIssue = async () => {
    if (!masterKey) return onError('Unlock with your master key to sign a capability lease.');
    onError(null);
    setVerifyStatus(null);
    setChainResult(null);
    setChainError(null);
    setBusy(true);
    try {
      let activePlanHash = planHashHex ?? undefined;
      if (bindPlanHash && !activePlanHash) {
        activePlanHash = (await coreComputePlanHash({ target: audience, principal, command: planCommand, args_canonical: planArgs })).plan_hash_hex;
        setPlanHashHex(activePlanHash);
      }
      const res = await coreIssueLease({
        master_secret: masterKey, authority_scope: authorityScope, authority_epoch: authorityEpoch,
        audience, scope: principal, ttl_secs: ttlSecs, force_command: forceCommand.trim() || undefined,
        plan_hash_hex: bindPlanHash ? activePlanHash : undefined, now_unix: Math.floor(Date.now() / 1000),
      });
      const entry: ActiveLeaseEntry = {
        id: res.lease_id_hex, principal, audience, planLocked: bindPlanHash,
        planCommand, planArgs, planHashHex: bindPlanHash ? (activePlanHash ?? null) : null,
        ttlSecs, result: res, attenuated: null,
      };
      setActiveLeases((prev) => [entry, ...prev]);
      setSelectedLeaseId(res.lease_id_hex);
      setSubTtlSecs((prev) => Math.min(prev, ttlSecs));
      await onRecordEvent?.({ LeaseIssued: { lease: res.lease } });
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Could not issue lease.');
    } finally {
      setBusy(false);
    }
  };

  const handleBumpEpoch = async (minEpoch?: number) => {
    const nextEpoch = Math.max(authorityEpoch + 1, minEpoch ?? 0);
    setAuthorityEpoch(nextEpoch);
    if (!issued) return;
    try {
      await coreVerifyLease({ lease: issued.lease, current_epoch: nextEpoch, now_unix: Math.floor(Date.now() / 1000) });
      setVerifyStatus({ ok: true, label: 'Valid' });
    } catch (err) {
      setVerifyStatus({ ok: false, label: err instanceof Error ? err.message : 'Revoked' });
    }
  };

  const handleAttenuate = async () => {
    if (!activeEntry || attenuateBusy) return;
    onError(null);
    setChainResult(null);
    setChainError(null);
    setAttenuateBusy(true);
    const now = Math.floor(Date.now() / 1000);
    const clampedTtl = Math.max(1, Math.min(subTtlSecs, activeEntry.ttlSecs));
    try {
      const nextChain = await coreAttenuateLease({
        chain: { root: activeEntry.result.lease, links: [] },
        delegator_signing_key_hex: activeEntry.result.subject_signing_key_hex,
        delegate_public_key_hex: randomHex32(),
        caveat: {
          allowed_audience: activeEntry.audience.trim() || null,
          allowed_command_prefix: commandPrefix.trim() || null,
          plan_hash_hex: activeEntry.planLocked && activeEntry.planHashHex ? activeEntry.planHashHex : null,
          read_only: readOnly,
          max_expires_at: Math.min(activeEntry.result.expires_at, now + clampedTtl),
          max_delegation_depth: Math.max(0, maxDelegationDepth),
        },
        now_unix: now,
      });
      setActiveLeases((prev) => prev.map((e) => (e.id === activeEntry.id ? { ...e, attenuated: nextChain } : e)));
      const last = nextChain.links[nextChain.links.length - 1];
      const leaseId = (activeEntry.result.lease as { lease_id?: number[] })?.lease_id;
      if (leaseId && last) {
        await onRecordEvent?.({ LeaseAttenuated: { lease_id: leaseId, depth: nextChain.links.length, delegate_pk: last.delegate_public_key, read_only: last.caveat.read_only } });
      }
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Attenuation failed.');
    } finally {
      setAttenuateBusy(false);
    }
  };

  const handleVerifyChain = async () => {
    if (!attenuated || verifyBusy) return;
    setChainError(null);
    setVerifyBusy(true);
    try {
      const res = await coreVerifyAttenuatedLease({
        chain: attenuated, current_epoch: authorityEpoch, now_unix: Math.floor(Date.now() / 1000),
        expected_plan_hash: activeEntry?.planLocked && activeEntry.planHashHex ? activeEntry.planHashHex : undefined,
      });
      setChainResult(res);
    } catch (err) {
      setChainResult(null);
      setChainError(err instanceof Error ? err.message : 'Chain verification failed.');
    } finally {
      setVerifyBusy(false);
    }
  };

  const copyText = async (field: 'cert' | 'chain' | 'cli', text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedField(field);
      window.setTimeout(() => setCopiedField(null), 1800);
    } catch { onError('Clipboard unavailable.'); }
  };

  const handleApplyRequest = () => {
    const raw = requestJson.trim();
    if (!raw) return onError('Paste a request JSON payload first.');
    let parsed: Record<string, unknown>;
    try {
      const json: unknown = JSON.parse(raw);
      if (!json || typeof json !== 'object' || Array.isArray(json)) return onError('Request JSON must be an object.');
      parsed = json as Record<string, unknown>;
    } catch (err) {
      return onError(err instanceof Error ? `Invalid JSON: ${err.message}` : 'Invalid request JSON.');
    }
    const reqTarget = typeof parsed.target === 'string' ? parsed.target.trim() : '';
    const reqPrincipal = typeof parsed.principal === 'string' ? parsed.principal.trim() : '';
    if (!reqTarget || !reqPrincipal) return onError('Request JSON requires non-empty "target" and "principal" strings.');
    onError(null);
    setAudience(reqTarget);
    setPrincipal(reqPrincipal);
    if (typeof parsed.ttl_secs === 'number' && Number.isFinite(parsed.ttl_secs)) setTtlSecs(Math.max(1, Math.min(86400, Math.round(parsed.ttl_secs))));
    if (typeof parsed.read_only === 'boolean') setReadOnly(parsed.read_only);
    const reqCmd = typeof parsed.command === 'string' ? parsed.command.trim() : '';
    const reqArgs = typeof parsed.args_canonical === 'string' ? parsed.args_canonical : '';
    if (reqCmd) {
      setPlanCommand(reqCmd);
      setPlanArgs(reqArgs);
      setBindPlanHash(true);
      if (typeof parsed.plan_hash_hex === 'string' && parsed.plan_hash_hex.trim()) setPlanHashHex(parsed.plan_hash_hex.trim());
    } else if (typeof parsed.args_canonical === 'string') {
      setPlanArgs(reqArgs);
    }
    setImportOpen(false);
  };

  const handleDownloadChain = () => {
    if (!chainPayload) return;
    const url = URL.createObjectURL(new Blob([chainPayload], { type: 'application/json' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = 'chain.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  const lastLink = attenuated?.links[attenuated.links.length - 1];
  const chainPayload = issued ? JSON.stringify(attenuated ?? { root: issued.lease, links: [] }, null, 2) : '';
  const compactChainPayload = issued ? JSON.stringify(attenuated ?? { root: issued.lease, links: [] }) : '';
  const activeStatus = issued ? getLeaseStatus(issued.expires_at, issued.revocation_epoch, authorityEpoch, nowSec) : null;
  const execHint = activeEntry
    ? `zenv-agentd exec --chain chain.json --epoch ${authorityEpoch} --target ${activeEntry.audience} --principal ${activeEntry.principal} --command ${activeEntry.planCommand || 'id'}${activeEntry.planLocked && activeEntry.planArgs ? ` --args "${activeEntry.planArgs}"` : ''} --dry-run`
    : '';

  return (
    <div className="space-y-4 lg:space-y-0 lg:grid lg:grid-cols-2 lg:gap-5 lg:items-start">
      <div className="surface-card p-5 space-y-4">
        <div className="flex items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-[var(--text-primary)]">SSH Capability Lease</h3>
            <p className="text-xs text-[var(--text-muted)]">Issue short-lived OpenSSH certs without exporting CA keys</p>
          </div>
          <span className="px-2 py-0.5 rounded-[var(--radius-sm)] bg-[var(--bg-subtle)] border border-[var(--border-default)] text-xs font-mono tabular-nums text-[var(--text-secondary)]">e{authorityEpoch}</span>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-1.5">
          {POLICY_PRESETS.map((p) => (
            <button key={p.label} type="button" onClick={() => applyPreset(p)} className="btn-secondary h-8 px-2 text-[11px] font-medium truncate">{p.label}</button>
          ))}
        </div>

        <div className="border border-[var(--border-default)] rounded-[var(--radius-md)]">
          <button type="button" onClick={() => setImportOpen((v) => !v)} className="w-full px-3 py-2 flex items-center justify-between text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]">
            <span className="flex items-center gap-1.5"><Upload size={13} /> Import Request JSON</span>
            <span className="font-mono text-[11px] text-[var(--text-muted)]">{importOpen ? 'Hide' : 'zenv-agentd request'}</span>
          </button>
          {importOpen && (
            <div className="p-3 pt-0 space-y-2">
              <textarea rows={3} value={requestJson} onChange={(e) => setRequestJson(e.target.value)} placeholder='{"target":"bastion.internal","principal":"deploy","command":"systemctl","args_canonical":"restart api.service"}' className="input-field w-full p-2.5 text-xs font-mono" />
              <button type="button" onClick={handleApplyRequest} className="btn-secondary w-full h-8 text-xs font-semibold">Apply Request</button>
            </div>
          )}
        </div>

        <div className="grid grid-cols-2 gap-3">
          <div><label className={LABEL_CLS}>CA Scope</label><input type="text" value={authorityScope} onChange={(e) => setAuthorityScope(e.target.value)} className={INPUT_CLS} /></div>
          <div><label className={LABEL_CLS}>Principal</label><input type="text" value={principal} onChange={(e) => setPrincipal(e.target.value)} className={INPUT_CLS} /></div>
          <div><label className={LABEL_CLS}>Audience Host</label><input type="text" value={audience} onChange={(e) => setAudience(e.target.value)} className={INPUT_CLS} /></div>
          <div><label className={LABEL_CLS}>Force Command</label><input type="text" value={forceCommand} onChange={(e) => setForceCommand(e.target.value)} placeholder="optional" className={INPUT_CLS} /></div>
        </div>

        <div className="flex gap-2">
          {TTL_OPTIONS.map((opt) => (
            <button key={opt.secs} type="button" onClick={() => setTtlSecs(opt.secs)} className={`flex-1 h-9 text-xs font-mono tabular-nums ${ttlSecs === opt.secs ? 'btn-primary font-semibold' : 'btn-secondary text-[var(--text-secondary)]'}`}>{opt.label}</button>
          ))}
        </div>

        <div className="pt-2 border-t border-[var(--border-default)] space-y-2.5">
          <label className="flex items-center justify-between cursor-pointer select-none">
            <span className="text-xs font-medium text-[var(--text-primary)]">Bind Canonical Plan Hash (BLAKE3)</span>
            <input type="checkbox" checked={bindPlanHash} onChange={(e) => { setBindPlanHash(e.target.checked); if (!e.target.checked) setPlanHashHex(null); }} className="h-4 w-4 accent-[var(--accent-primary)]" />
          </label>
          {bindPlanHash && (
            <div className="space-y-2">
              <div className="grid grid-cols-2 gap-2.5">
                <div><label className={LABEL_CLS}>Command</label><input type="text" value={planCommand} onChange={(e) => setPlanCommand(e.target.value)} className={INPUT_CLS} /></div>
                <div><label className={LABEL_CLS}>Canonical Args</label><input type="text" value={planArgs} onChange={(e) => setPlanArgs(e.target.value)} className={INPUT_CLS} /></div>
              </div>
              {planHashHex && <p className="inset-well text-[11px] font-mono tabular-nums text-[var(--text-secondary)] break-all p-2.5">plan_hash: {planHashHex}</p>}
            </div>
          )}
        </div>

        <div className="flex gap-2">
          <button type="button" onClick={() => void handleIssue()} disabled={busy || !masterKey} className="btn-primary flex-1 h-9 font-semibold text-sm flex items-center justify-center gap-2">
            {busy ? <RefreshCw size={15} className="animate-spin" /> : <Shield size={15} />}<span>{busy ? 'Signing...' : 'Issue Lease'}</span>
          </button>
          <button type="button" onClick={() => void handleBumpEpoch()} className="btn-secondary h-9 px-3.5 border-[var(--status-danger-border)] text-[var(--status-danger-text)] text-xs font-semibold">Bump Epoch</button>
        </div>
      </div>

      <div className="space-y-4">
        {activeLeases.length > 0 ? (
          <>
            <div className="surface-card p-4 space-y-2.5">
              <div className="flex items-center justify-between">
                <h4 className="text-xs font-semibold text-[var(--text-primary)]">Active Leases ({activeLeases.length})</h4>
                <span className="text-[11px] font-mono tabular-nums text-[var(--text-muted)]">epoch e{authorityEpoch}</span>
              </div>
              <div className="space-y-1.5 max-h-48 overflow-y-auto">
                {activeLeases.map((entry) => {
                  const st = getLeaseStatus(entry.result.expires_at, entry.result.revocation_epoch, authorityEpoch, nowSec);
                  return (
                    <div key={entry.id} className={`inset-well px-3 py-2 flex items-center justify-between gap-2 ${entry.id === activeEntry?.id ? 'border-[var(--accent-primary)]' : ''}`}>
                      <button type="button" onClick={() => selectLease(entry)} className="flex items-center gap-2 min-w-0 flex-1 text-left">
                        <span className={`px-1.5 py-0.5 rounded-[var(--radius-sm)] border text-[10px] font-mono font-semibold shrink-0 ${st.cls}`}>{st.label}</span>
                        <span className="text-xs font-mono text-[var(--text-primary)] truncate">{entry.principal}@{entry.audience}</span>
                        <span className="text-[11px] font-mono tabular-nums text-[var(--text-muted)] shrink-0">e{entry.result.revocation_epoch}</span>
                      </button>
                      <div className="flex items-center gap-2 shrink-0">
                        <span className="text-xs font-mono tabular-nums text-[var(--text-secondary)]">{formatCountdown(entry.result.expires_at, nowSec)}</span>
                        {st.label !== 'REVOKED' && (
                          <button type="button" onClick={() => void handleBumpEpoch(entry.result.revocation_epoch + 1)} className="btn-secondary h-7 px-2 text-[11px] border-[var(--status-danger-border)] text-[var(--status-danger-text)]">Revoke</button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            {issued && activeEntry && activeStatus && (
              <div className="surface-card p-5 space-y-4 animate-fade-in">
                <div className="flex items-start justify-between gap-2 flex-wrap">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="text-sm font-mono font-semibold text-[var(--text-primary)]">{activeEntry.principal}@{activeEntry.audience}</span>
                    <span className="px-2 py-0.5 rounded-[var(--radius-sm)] bg-[var(--bg-subtle)] border border-[var(--border-default)] text-xs font-mono tabular-nums text-[var(--text-secondary)]">e{issued.revocation_epoch}</span>
                    <span className={`px-2 py-0.5 rounded-[var(--radius-sm)] border text-xs font-mono tabular-nums ${activeStatus.cls}`}>{activeStatus.label} &middot; {formatCountdown(issued.expires_at, nowSec)}</span>
                    {activeEntry.planLocked && <span className="px-2 py-0.5 rounded-[var(--radius-sm)] border bg-[var(--status-info-bg)] border-[var(--status-info-border)] text-[var(--status-info-text)] text-xs font-mono">Plan-Locked</span>}
                    {verifyStatus && <span className={`px-2 py-0.5 rounded-[var(--radius-sm)] text-xs font-mono border ${verifyStatus.ok ? 'bg-[var(--status-success-bg)] border-[var(--status-success-border)] text-[var(--status-success-text)]' : 'bg-[var(--status-danger-bg)] border-[var(--status-danger-border)] text-[var(--status-danger-text)]'}`}>{verifyStatus.label}</span>}
                  </div>
                  <div className="flex items-center gap-1.5 flex-wrap">
                    <button type="button" onClick={() => void copyText('chain', chainPayload)} className="btn-secondary h-8 px-2.5 text-xs flex items-center gap-1.5">{copiedField === 'chain' ? <Check size={12} /> : <Copy size={12} />}<span>Copy Chain JSON</span></button>
                    <button type="button" onClick={handleDownloadChain} className="btn-secondary h-8 px-2.5 text-xs flex items-center gap-1.5"><Download size={12} /><span>Download chain.json</span></button>
                    <button type="button" onClick={() => setShowQr((v) => !v)} className="btn-secondary h-8 px-2.5 text-xs flex items-center gap-1.5"><QrCode size={12} /><span>{showQr ? 'Hide QR' : 'Show QR'}</span></button>
                  </div>
                </div>

                {showQr && (
                  <div className="inset-well p-4 flex flex-col items-center gap-2">
                    <QrCodeCanvas value={compactChainPayload} />
                    <span className="text-[11px] font-mono tabular-nums text-[var(--text-muted)]">ID {issued.lease_id_hex.slice(0, 12)} &middot; {compactChainPayload.length} bytes</span>
                  </div>
                )}

                <div className="border border-[var(--border-default)] rounded-[var(--radius-md)]">
                  <button type="button" onClick={() => setProofOpen((v) => !v)} className="w-full px-3 py-2 flex items-center justify-between text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]">
                    <span>Cryptographic Proof &amp; CLI</span>
                    {proofOpen ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
                  </button>
                  {proofOpen && (
                    <div className="p-3 pt-0 space-y-2.5">
                      <div className="inset-well px-3 py-2 flex items-center justify-between gap-2">
                        <div className="flex items-center gap-2 min-w-0">
                          <Terminal size={12} className="shrink-0 text-[var(--text-muted)]" />
                          <code className="text-[11px] font-mono text-[var(--text-secondary)] truncate">{execHint}</code>
                        </div>
                        <button type="button" onClick={() => void copyText('cli', execHint)} aria-label="Copy exec command" className="btn-secondary h-7 px-2 text-[11px] shrink-0 flex items-center gap-1">{copiedField === 'cli' ? <Check size={11} /> : <Copy size={11} />}<span>Copy</span></button>
                      </div>
                      {activeEntry.planHashHex && <p className="inset-well text-[11px] font-mono tabular-nums text-[var(--text-secondary)] break-all p-2.5">plan_hash: {activeEntry.planHashHex}</p>}
                      <p className="inset-well text-[11px] font-mono text-[var(--text-secondary)] break-all p-3">CA: {issued.authority_ca_public_key}</p>
                      {issued.certificate_openssh && (
                        <div className="space-y-1.5">
                          <div className="flex items-center justify-between">
                            <span className="text-xs text-[var(--text-secondary)]">OpenSSH User Certificate</span>
                            <button type="button" onClick={() => void copyText('cert', issued.certificate_openssh ?? '')} className="btn-secondary h-8 px-2.5 text-xs flex items-center gap-1.5">{copiedField === 'cert' ? <Check size={12} /> : <Copy size={12} />}<span>Copy Cert</span></button>
                          </div>
                          <p className="inset-well text-[11px] font-mono text-[var(--text-primary)] break-all p-3 max-h-28 overflow-y-auto">{issued.certificate_openssh}</p>
                        </div>
                      )}
                    </div>
                  )}
                </div>

                <div className="pt-3 border-t border-[var(--border-default)] space-y-3">
                  <div className="flex items-center justify-between">
                    <h4 className="text-xs font-semibold text-[var(--text-primary)]">Sub-Agent Attenuation &amp; Chain Verifier</h4>
                    <label className="flex items-center gap-1.5 text-xs text-[var(--text-secondary)] cursor-pointer">
                      <input type="checkbox" checked={readOnly} onChange={(e) => setReadOnly(e.target.checked)} className="h-3.5 w-3.5 accent-[var(--accent-primary)]" />
                      <span>Read-only</span>
                    </label>
                  </div>
                  <div className="grid grid-cols-3 gap-2.5">
                    <div><label className={LABEL_CLS}>Sub TTL (s)</label><input type="number" min={1} max={activeEntry.ttlSecs} value={subTtlSecs} onChange={(e) => setSubTtlSecs(Math.max(1, Math.min(activeEntry.ttlSecs, Number(e.target.value) || 1)))} className={`${INPUT_CLS} tabular-nums`} /></div>
                    <div><label className={LABEL_CLS}>Max Depth</label><input type="number" min={0} max={8} value={maxDelegationDepth} onChange={(e) => setMaxDelegationDepth(Math.max(0, Number(e.target.value) || 0))} className={`${INPUT_CLS} tabular-nums`} /></div>
                    <div><label className={LABEL_CLS}>Cmd Prefix</label><input type="text" value={commandPrefix} onChange={(e) => setCommandPrefix(e.target.value)} placeholder="optional" className={INPUT_CLS} /></div>
                  </div>
                  <div className="flex gap-2">
                    <button type="button" onClick={() => void handleAttenuate()} disabled={attenuateBusy} className="btn-secondary flex-1 h-9 text-xs font-semibold">{attenuateBusy ? 'Attenuating...' : 'Attenuate for Sub-Agent'}</button>
                    {attenuated && <button type="button" onClick={() => void handleVerifyChain()} disabled={verifyBusy} className="btn-primary h-9 px-3.5 text-xs font-semibold">{verifyBusy ? 'Verifying...' : 'Verify Chain'}</button>}
                  </div>
                  {attenuated && lastLink && (
                    <div className="inset-well p-3 space-y-1.5 text-xs font-mono tabular-nums text-[var(--text-secondary)]">
                      <div>depth: {attenuated.links.length} &middot; read_only: {String(lastLink.caveat.read_only)} &middot; max_depth: {lastLink.caveat.max_delegation_depth}</div>
                      <div>prefix: {lastLink.caveat.allowed_command_prefix ?? 'none'} &middot; max_exp: {lastLink.caveat.max_expires_at}</div>
                    </div>
                  )}
                  {chainResult && (
                    <div className={`p-3 rounded-[var(--radius-md)] border text-xs font-mono tabular-nums ${chainResult.valid ? 'bg-[var(--status-success-bg)] border-[var(--status-success-border)] text-[var(--status-success-text)]' : 'bg-[var(--status-danger-bg)] border-[var(--status-danger-border)] text-[var(--status-danger-text)]'}`}>
                      Chain {chainResult.valid ? 'VALID' : 'INVALID'} &middot; depth {chainResult.depth} &middot; read_only={String(chainResult.effective_caveat.read_only)} &middot; exp={chainResult.effective_caveat.max_expires_at}
                    </div>
                  )}
                  {chainError && <div className="p-3 rounded-[var(--radius-md)] border bg-[var(--status-danger-bg)] border-[var(--status-danger-border)] text-[var(--status-danger-text)] text-xs font-mono">{chainError}</div>}
                </div>
              </div>
            )}
          </>
        ) : (
          <div className="hidden lg:block surface-card p-5">
            <div className="inset-well p-6 text-center space-y-1.5">
              <Shield size={18} className="mx-auto text-[var(--text-muted)]" />
              <p className="text-xs font-medium text-[var(--text-secondary)]">No active lease issued</p>
              <p className="text-[11px] text-[var(--text-muted)]">Select a policy preset or configure scope, principal, and TTL on the left to issue an OpenSSH certificate and attenuate sub-agent chains.</p>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

export default LeasePanel;
