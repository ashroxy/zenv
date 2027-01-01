// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy
import QRCode from 'qrcode';
import {
  coreAppendReceiptEvent,
  coreAttenuateLease,
  coreComputePlanHash,
  coreIssueLease,
  coreLockSession,
  coreVerifyAttenuatedLease,
  coreVerifyReceiptLog,
  type AttenuatedLease,
  type SignedEvent,
  type VerifyReceiptLogResult,
} from './zenvCoreWasm';

export interface IssuePassInput {
  mode: 'prepare' | 'oneshot';
  audience: string;
  principal: string;
  command: string;
  argsCanonical: string;
  ttlSecs: number;
  readOnly: boolean;
  allowedScope: string;
}

export interface IssuedPassRecord {
  leaseIdHex: string;
  authorityEpoch: number;
  authorityCaPublicKey: string;
  planHashHex: string;
  certificateOpenSsh: string | null;
  expiresAt: number;
  chain: AttenuatedLease;
  chainJson: string;
  compactChainJson: string;
  receiptEventIdHex: string | null;
}

export interface ZenvCoreBridge {
  isUnlocked: () => boolean;
  getEpoch: () => number;
  setMasterKey: (key: string) => void;
  lock: () => Promise<void>;
  computePlanHash: (target: string, principal: string, command: string, args: string) => Promise<string>;
  issuePass: (input: IssuePassInput) => Promise<IssuedPassRecord>;
  verifyChain: (chain: AttenuatedLease, expectedPlanHash?: string) => Promise<{ valid: boolean; depth: number; readOnly: boolean }>;
  revokeEpoch: (reason: string) => Promise<{ newEpoch: number; receiptEventIdHex: string | null }>;
  verifyReceiptLog: () => Promise<VerifyReceiptLogResult>;
  getReceiptEvents: () => SignedEvent[];
  getReceiptJson: () => string;
  renderQr: (host: HTMLElement, value: string, size?: number) => Promise<{ ok: boolean; bytes: number; error?: string }>;
}

declare global {
  interface Window {
    __zenvCore?: ZenvCoreBridge;
  }
}

const DEVICE_LABEL = 'zenv-web-authority';

function toHex(bytes: number[]): string {
  return bytes.map((b) => b.toString(16).padStart(2, '0')).join('');
}

function randomHex32(): string {
  const buf = new Uint8Array(32);
  globalThis.crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
}

let masterKey = '';
let authorityEpoch = 1;
let receiptEvents: SignedEvent[] = [];
let recordQueue: Promise<void> = Promise.resolve();
let sessionGeneration = 0;

/**
 * Stops a pass whose key was changed or locked away since `gen`. It would
 * belong to the old key, with no log left to note it in.
 */
function assertSameSession(gen: number): void {
  if (gen !== sessionGeneration) {
    throw new Error('The Master Key changed while this pass was being signed. Sign it again.');
  }
}

function enqueueReceipt(
  gen: number,
  fn: () => Promise<string | null>,
): Promise<string | null> {
  let resultId: string | null = null;
  const task = recordQueue.then(async () => {
    if (!masterKey || gen !== sessionGeneration) return;
    resultId = await fn();
  });
  recordQueue = task.catch(() => {});
  return task.then(() => resultId);
}

/** Signs `payload` into the log of session `gen`, or nowhere if that is over. */
async function appendSignedEvent(
  gen: number,
  payload: Record<string, unknown>,
): Promise<string | null> {
  return enqueueReceipt(gen, async () => {
    if (receiptEvents.length === 0) {
      const nowUnix = Math.floor(Date.now() / 1000);
      const genesisProbe = await coreIssueLease({
        master_secret: masterKey,
        authority_scope: DEVICE_LABEL,
        authority_epoch: 1,
        audience: 'genesis',
        scope: 'authority',
        ttl_secs: 60,
        now_unix: nowUnix,
      });
      if (gen !== sessionGeneration) return null;
      const authorPk = (genesisProbe.lease as { authority_public_key?: number[] }).authority_public_key;
      if (!authorPk || authorPk.length !== 32) {
        throw new Error('Could not derive device public key for Merkle-DAG genesis.');
      }
      const genesis = await coreAppendReceiptEvent({
        master_secret: masterKey,
        device_label: DEVICE_LABEL,
        parents_hex: [],
        lamport: 1,
        payload: { AuthorizeDevice: { device: authorPk, label: DEVICE_LABEL } },
      });
      if (gen !== sessionGeneration) return null;
      receiptEvents = [genesis.event];
    }

    const head = receiptEvents[receiptEvents.length - 1];
    const parentsHex = head ? [toHex(head.id)] : [];
    const appended = await coreAppendReceiptEvent({
      master_secret: masterKey,
      device_label: DEVICE_LABEL,
      parents_hex: parentsHex,
      lamport: receiptEvents.length + 1,
      payload,
    });
    if (gen !== sessionGeneration) return null;
    receiptEvents = [...receiptEvents, appended.event];
    return appended.event_id_hex;
  });
}

export function createZenvBridge(): ZenvCoreBridge {
  return {
    isUnlocked: () => masterKey.length > 0,
    getEpoch: () => authorityEpoch,
    setMasterKey(key: string) {
      const trimmed = key.trim();
      if (trimmed !== masterKey) {
        sessionGeneration += 1;
        receiptEvents = [];
        void coreLockSession().catch(() => {});
      }
      masterKey = trimmed;
    },
    async lock() {
      sessionGeneration += 1;
      masterKey = '';
      receiptEvents = [];
      await coreLockSession().catch(() => {});
    },
    async computePlanHash(target, principal, command, args) {
      const res = await coreComputePlanHash({
        target,
        principal,
        command,
        args_canonical: args,
      });
      return res.plan_hash_hex;
    },
    async issuePass(input) {
      if (!masterKey) {
        throw new Error('Enter your Master Key in the Console header to sign a pass.');
      }
      const gen = sessionGeneration;
      const nowUnix = Math.floor(Date.now() / 1000);
      const { plan_hash_hex: planHashHex } = await coreComputePlanHash({
        target: input.audience,
        principal: input.principal,
        command: input.command,
        args_canonical: input.argsCanonical,
      });
      assertSameSession(gen);

      const issued = await coreIssueLease({
        master_secret: masterKey,
        authority_scope: input.mode === 'oneshot' ? 'zenv-commit' : 'zenv-prepare',
        authority_epoch: authorityEpoch,
        audience: input.audience,
        scope: input.principal,
        ttl_secs: input.ttlSecs,
        plan_hash_hex: planHashHex,
        now_unix: nowUnix,
      });

      let chain: AttenuatedLease = { root: issued.lease, links: [] };
      if (input.readOnly || input.allowedScope.trim()) {
        chain = await coreAttenuateLease({
          chain,
          delegator_signing_key_hex: issued.subject_signing_key_hex,
          delegate_public_key_hex: randomHex32(),
          caveat: {
            allowed_audience: input.audience,
            allowed_command_prefix: input.command || null,
            plan_hash_hex: planHashHex,
            read_only: input.readOnly,
            max_expires_at: issued.expires_at,
            max_delegation_depth: 1,
          },
          now_unix: nowUnix,
        });
      }

      const eventId = await appendSignedEvent(gen, { LeaseIssued: { lease: issued.lease } });
      const lastLink = chain.links[chain.links.length - 1];
      const leaseId = (issued.lease as { lease_id?: number[] }).lease_id;
      if (lastLink && leaseId) {
        await appendSignedEvent(gen, {
          LeaseAttenuated: {
            lease_id: leaseId,
            depth: chain.links.length,
            delegate_pk: lastLink.delegate_public_key,
            read_only: lastLink.caveat.read_only,
          },
        });
      }
      assertSameSession(gen);

      return {
        leaseIdHex: issued.lease_id_hex,
        authorityEpoch: issued.revocation_epoch,
        authorityCaPublicKey: issued.authority_ca_public_key,
        planHashHex,
        certificateOpenSsh: issued.certificate_openssh,
        expiresAt: issued.expires_at,
        chain,
        chainJson: JSON.stringify(chain, null, 2),
        compactChainJson: JSON.stringify(chain),
        receiptEventIdHex: eventId,
      };
    },
    async verifyChain(chain, expectedPlanHash) {
      const res = await coreVerifyAttenuatedLease({
        chain,
        current_epoch: authorityEpoch,
        now_unix: Math.floor(Date.now() / 1000),
        expected_plan_hash: expectedPlanHash,
      });
      return {
        valid: res.valid,
        depth: res.depth,
        readOnly: res.effective_caveat.read_only,
      };
    },
    async revokeEpoch(reason) {
      authorityEpoch += 1;
      const eventId = masterKey
        ? await appendSignedEvent(sessionGeneration, {
            EpochBumped: {
              authority_scope: 'zenv-commit',
              new_epoch: authorityEpoch,
              reason,
            },
          })
        : null;
      return { newEpoch: authorityEpoch, receiptEventIdHex: eventId };
    },
    async verifyReceiptLog() {
      return coreVerifyReceiptLog({ events: receiptEvents });
    },
    getReceiptEvents: () => [...receiptEvents],
    getReceiptJson: () => JSON.stringify(receiptEvents, null, 2),
    async renderQr(host, value, size = 216) {
      host.innerHTML = '';
      const canvas = document.createElement('canvas');
      canvas.setAttribute('role', 'img');
      canvas.setAttribute('aria-label', 'ZenV signed capability pass QR code');
      canvas.style.borderRadius = '10px';
      host.appendChild(canvas);
      try {
        await QRCode.toCanvas(canvas, value, {
          width: size,
          margin: 2,
          errorCorrectionLevel: 'L',
          color: { dark: '#0a0a0c', light: '#f6f4f1' },
        });
        return { ok: true, bytes: value.length };
      } catch (err) {
        host.innerHTML = '';
        const msg = err instanceof Error ? err.message : 'Unable to encode QR code.';
        const fallback = document.createElement('p');
        fallback.style.fontSize = '12px';
        fallback.style.color = '#ff5c2e';
        fallback.style.textAlign = 'center';
        fallback.style.padding = '12px';
        fallback.textContent = msg.toLowerCase().includes('amount of data')
          ? `Payload (${value.length} B) exceeds QR capacity — use Download chain.json.`
          : msg;
        host.appendChild(fallback);
        return { ok: false, bytes: value.length, error: msg };
      }
    },
  };
}

export function installZenvBridge(): ZenvCoreBridge {
  const bridge = createZenvBridge();
  window.__zenvCore = bridge;
  return bridge;
}
