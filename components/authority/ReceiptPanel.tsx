// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy
import type React from 'react';
import { useState } from 'react';
import { Check, Copy, Download, FileText, RefreshCw, Shield, Upload } from '../Icons';
import {
  coreVerifyReceiptLog,
  type SignedEvent,
  type VerifyReceiptLogResult,
} from '../../services/zenvCoreWasm';

interface ReceiptPanelProps {
  events: SignedEvent[];
  verifiedInfo?: VerifyReceiptLogResult | null;
  onVerified?: (result: VerifyReceiptLogResult) => void;
  onImportEvents?: (events: SignedEvent[], result: VerifyReceiptLogResult) => void;
  onError: (msg: string | null) => void;
}

function toHex(bytes: number[]): string {
  return bytes.map((b) => b.toString(16).padStart(2, '0')).join('');
}

function shortHex(hex: string, chars = 12): string {
  return hex.length <= chars ? hex : `${hex.slice(0, chars)}…`;
}

function asText(value: unknown, fallback = ''): string {
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    return String(value);
  }
  return fallback;
}

function summarizePayload(payload: unknown): { kind: string; detail: string } {
  if (!payload || typeof payload !== 'object') {
    return { kind: 'Event', detail: asText(payload) };
  }
  const rec = payload as Record<string, Record<string, unknown>>;
  if ('LeaseIssued' in rec) {
    const lease = rec.LeaseIssued?.lease as Record<string, unknown> | undefined;
    const scope = asText(lease?.authority_scope, 'lease');
    const audience = asText(lease?.audience);
    const principal = asText(lease?.scope);
    return {
      kind: 'LeaseIssued',
      detail: `${scope} · ${principal}${audience ? `@${audience}` : ''}`,
    };
  }
  if ('LeaseAttenuated' in rec) {
    const att = rec.LeaseAttenuated;
    return {
      kind: 'LeaseAttenuated',
      detail: `depth ${asText(att?.depth, '?')} · read_only=${asText(att?.read_only, 'true')}`,
    };
  }
  if ('EpochBumped' in rec) {
    const ep = rec.EpochBumped;
    return {
      kind: 'EpochBumped',
      detail: `${asText(ep?.authority_scope)} -> e${asText(ep?.new_epoch)}`,
    };
  }
  const [firstKey] = Object.keys(rec);
  return { kind: firstKey || 'Event', detail: 'Signed capability record' };
}

const ReceiptPanel: React.FC<ReceiptPanelProps> = ({
  events,
  verifiedInfo,
  onVerified,
  onImportEvents,
  onError,
}) => {
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  const [verifyResult, setVerifyResult] = useState<VerifyReceiptLogResult | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [showImport, setShowImport] = useState(false);
  const [importJson, setImportJson] = useState('');

  const activeVerifyResult = verifiedInfo ?? verifyResult;

  const handleVerify = async () => {
    if (busy || events.length === 0) return;
    onError(null);
    setVerifyError(null);
    setBusy(true);
    try {
      const res = await coreVerifyReceiptLog({ events });
      setVerifyResult(res);
      onVerified?.(res);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Merkle-DAG verification failed.';
      setVerifyResult(null);
      setVerifyError(msg);
      onError(msg);
    } finally {
      setBusy(false);
    }
  };

  const handleImportAndVerify = async () => {
    if (busy || !importJson.trim()) return;
    onError(null);
    setVerifyError(null);
    setBusy(true);
    try {
      const parsed: unknown = JSON.parse(importJson);
      if (!Array.isArray(parsed) || parsed.length === 0) {
        throw new Error('Receipt JSON must be a non-empty array of signed events.');
      }
      const imported = parsed as SignedEvent[];
      const res = await coreVerifyReceiptLog({ events: imported });
      setVerifyResult(res);
      onImportEvents?.(imported, res);
      onVerified?.(res);
      setImportJson('');
      setShowImport(false);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to import and verify receipt JSON.';
      setVerifyResult(null);
      setVerifyError(msg);
      onError(msg);
    } finally {
      setBusy(false);
    }
  };

  const copyReceiptJson = async () => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(events, null, 2));
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      onError('Clipboard unavailable.');
    }
  };

  const downloadReceiptJson = () => {
    const blob = new Blob([JSON.stringify(events, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'receipt.json';
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-4 lg:space-y-0 lg:grid lg:grid-cols-2 lg:gap-5 lg:items-start">
      <div className="surface-card p-5 space-y-4">
        <div className="flex items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-[var(--text-primary)]">Merkle-DAG Provenance</h3>
            <p className="text-xs text-[var(--text-muted)]">
              Tamper-evident Lamport log of issued and attenuated capability leases
            </p>
          </div>
          <span className="px-2 py-0.5 rounded-[var(--radius-sm)] bg-[var(--bg-subtle)] border border-[var(--border-default)] text-xs font-mono tabular-nums text-[var(--text-secondary)]">
            {events.length} {events.length === 1 ? 'event' : 'events'}
          </span>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => void handleVerify()}
            disabled={busy || events.length === 0}
            className="btn-primary h-9 px-3.5 text-xs font-semibold flex items-center gap-1.5 flex-1 justify-center"
          >
            {busy ? <RefreshCw size={14} className="animate-spin" /> : <Shield size={14} />}
            <span>{busy ? 'Verifying…' : 'Verify Merkle-DAG'}</span>
          </button>
          <button
            type="button"
            onClick={() => void copyReceiptJson()}
            disabled={events.length === 0}
            className="btn-secondary h-9 px-3 text-xs font-medium flex items-center gap-1.5"
          >
            {copied ? <Check size={13} /> : <Copy size={13} />}
            <span>{copied ? 'Copied' : 'Copy Receipt JSON'}</span>
          </button>
          <button
            type="button"
            onClick={downloadReceiptJson}
            disabled={events.length === 0}
            className="btn-secondary h-9 px-3 text-xs font-medium flex items-center gap-1.5"
          >
            <Download size={13} />
            <span>receipt.json</span>
          </button>
          <button
            type="button"
            onClick={() => setShowImport((v) => !v)}
            aria-expanded={showImport}
            className="btn-secondary h-9 px-3 text-xs font-medium flex items-center gap-1.5"
          >
            <Upload size={13} />
            <span>Import Receipt JSON</span>
          </button>
        </div>

        {showImport && (
          <div className="inset-well p-3 space-y-2.5 animate-fade-in">
            <label className="block text-[11px] uppercase tracking-wider text-[var(--text-muted)]">
              Import Receipt JSON
            </label>
            <textarea
              value={importJson}
              onChange={(e) => setImportJson(e.target.value)}
              rows={5}
              placeholder="Paste exported receipt.json array..."
              className="input-field w-full p-2.5 text-xs font-mono resize-y"
            />
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => {
                  setShowImport(false);
                  setImportJson('');
                }}
                className="btn-ghost h-8 px-3 text-xs text-[var(--text-secondary)]"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void handleImportAndVerify()}
                disabled={busy || !importJson.trim()}
                className="btn-primary h-8 px-3 text-xs font-semibold flex items-center gap-1.5"
              >
                {busy ? <RefreshCw size={12} className="animate-spin" /> : <Shield size={12} />}
                <span>Load &amp; Verify</span>
              </button>
            </div>
          </div>
        )}

        <div className="inset-well px-3 py-2 text-[11px] font-mono text-[var(--text-secondary)] break-all">
          zenv-agentd verify-receipt --receipt receipt.json
        </div>

        {activeVerifyResult && (
          <div
            className={`p-3 rounded-[var(--radius-md)] border text-xs font-mono tabular-nums space-y-1 ${
              activeVerifyResult.valid
                ? 'bg-[var(--status-success-bg)] border-[var(--status-success-border)] text-[var(--status-success-text)]'
                : 'bg-[var(--status-danger-bg)] border-[var(--status-danger-border)] text-[var(--status-danger-text)]'
            }`}
          >
            <div>
              {activeVerifyResult.valid ? 'VERIFIED' : 'INVALID'} &middot; {activeVerifyResult.count}{' '}
              {activeVerifyResult.count === 1 ? 'event' : 'events'}
            </div>
            {activeVerifyResult.head_ids_hex.length > 0 && (
              <div className="break-all opacity-90">
                heads: {activeVerifyResult.head_ids_hex.map((h) => shortHex(h, 16)).join(', ')}
              </div>
            )}
          </div>
        )}

        {verifyError && (
          <div className="p-3 rounded-[var(--radius-md)] border bg-[var(--status-danger-bg)] border-[var(--status-danger-border)] text-[var(--status-danger-text)] text-xs font-mono">
            {verifyError}
          </div>
        )}
      </div>

      {events.length === 0 ? (
        <div className="surface-card p-5">
          <div className="inset-well p-4 text-center space-y-1.5">
            <FileText size={18} className="mx-auto text-[var(--text-muted)]" />
            <p className="text-xs font-medium text-[var(--text-secondary)]">No provenance events yet</p>
            <p className="text-[11px] text-[var(--text-muted)]">
              Unlock your master key and issue or attenuate a lease to append signed Merkle-DAG receipts.
            </p>
          </div>
        </div>
      ) : (
        <div className="space-y-3">
          {events.map((ev) => {
            const eventIdHex = toHex(ev.id);
            const authorHex = toHex(ev.author);
            const summary = summarizePayload(ev.payload);
            return (
              <div key={eventIdHex} className="surface-card p-4 space-y-2.5 animate-fade-in">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-[var(--text-primary)]">{summary.kind}</span>
                  <span className="px-2 py-0.5 rounded-[var(--radius-sm)] bg-[var(--bg-subtle)] border border-[var(--border-default)] text-[11px] font-mono tabular-nums text-[var(--text-secondary)]">
                    lamport #{ev.lamport}
                  </span>
                </div>
                <p className="text-xs text-[var(--text-secondary)] font-mono">{summary.detail}</p>
                <div className="inset-well p-2.5 space-y-1 text-[11px] font-mono tabular-nums text-[var(--text-secondary)] break-all">
                  <div>event_id: {eventIdHex}</div>
                  <div>author: {shortHex(authorHex, 24)}</div>
                  <div>
                    parents:{' '}
                    {ev.parents.length === 0
                      ? 'genesis'
                      : ev.parents.map((p) => shortHex(toHex(p), 16)).join(', ')}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};

export default ReceiptPanel;
