// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy

export interface WasmExports {
  memory: WebAssembly.Memory;
  zenv_alloc(len: number): number;
  zenv_free(ptr: number, len: number): void;
  zenv_dispatch(ptr: number, len: number): bigint;
}

export interface SshResult {
  public_openssh: string;
  private_openssh_pem: string;
  fingerprint_sha256: string;
}

export interface AgeResult {
  public_recipient: string;
  secret_identity: string;
}

export interface LeaseResult {
  lease_id_hex: string;
  authority_ca_public_key: string;
  subject_signing_key_hex: string;
  certificate_openssh: string | null;
  expires_at: number;
  revocation_epoch: number;
  lease: unknown;
}

export interface CapabilityCaveat {
  allowed_audience: string | null;
  allowed_command_prefix: string | null;
  plan_hash_hex: string | null;
  read_only: boolean;
  max_expires_at: number;
  max_delegation_depth: number;
}

export interface DelegationLink {
  link_id: number[];
  delegator_public_key: number[];
  delegate_public_key: number[];
  caveat: CapabilityCaveat;
  issued_at: number;
  signature: number[];
}

export interface AttenuatedLease {
  root: unknown;
  links: DelegationLink[];
}

export interface VerifyAttenuatedLeaseResult {
  valid: boolean;
  effective_caveat: CapabilityCaveat;
  depth: number;
}

export interface PasswordPolicy {
  length: number;
  lowercase: boolean;
  uppercase: boolean;
  numbers: boolean;
  special: boolean;
  version: number;
}

/** An opened recovery capsule. */
export interface PolicyCapsule {
  relying_party_id: string;
  account_hint: string;
  password_policy: PasswordPolicy;
  rotation_epoch: number;
  /** The profile in the salt of a v2 password, `null` for a v1 one. */
  profile_id: string | null;
}

export interface SealedCapsule {
  stable_id: number[];
  nonce: number[];
  ciphertext: number[];
}

export interface RecoveryShare {
  recovery_set_id: number[];
  threshold: number;
  total_shares: number;
  participant_id: number;
  share_generation_epoch: number;
  commitment_hash: number[];
  share_bytes: number[];
  issuer_pk: number[];
  issuer_signature: number[];
}

export interface RecoveryBundleResult {
  sealed_capsule: SealedCapsule;
  shares: RecoveryShare[];
}

export interface SignedEvent {
  id: number[];
  author: number[];
  parents: number[][];
  lamport: number;
  payload: unknown;
  signature: number[];
}

export interface AppendReceiptResult {
  event: SignedEvent;
  event_id_hex: string;
  author_hex: string;
}

export interface VerifyReceiptLogResult {
  valid: boolean;
  count: number;
  head_ids_hex: string[];
}

export interface PqHybridKeypair {
  x25519_public_hex: string;
  x25519_secret_hex: string;
  mlkem768_ek_hex: string;
  mlkem768_dk_hex: string;
}

export interface PqHybridEnvelope {
  version: number;
  x25519_ephemeral_pk: number[];
  mlkem768_ct: number[];
  nonce: number[];
  ciphertext: number[];
}

interface RpcEnvelope<T> {
  ok: boolean;
  data?: T;
  error?: string;
}

const ENC = new TextEncoder();
const DEC = new TextDecoder();

let instancePromise: Promise<WasmExports> | null = null;

async function loadWasmBytes(): Promise<BufferSource> {
  if (typeof window === 'undefined' && typeof process !== 'undefined') {
    const fs = await import('node:fs');
    const path = await import('node:path');
    const wasmPath = path.resolve(process.cwd(), 'public/zenv_wasm.wasm');
    return fs.readFileSync(wasmPath);
  }
  const resp = await fetch('./zenv_wasm.wasm');
  if (!resp.ok) {
    throw new Error(`Failed to load zenv_wasm.wasm (${resp.status})`);
  }
  return resp.arrayBuffer();
}

export async function getZenvWasm(): Promise<WasmExports> {
  if (!instancePromise) {
    instancePromise = (async () => {
      const bytes = await loadWasmBytes();
      let memoryRef: WebAssembly.Memory | null = null;

      const { instance } = await WebAssembly.instantiate(bytes, {
        env: {
          zenv_random_fill(ptr: number, len: number): number {
            if (!memoryRef || len <= 0) return 0;
            const view = new Uint8Array(memoryRef.buffer, ptr >>> 0, len >>> 0);
            globalThis.crypto.getRandomValues(view);
            return 0;
          },
        },
      });

      const exports = instance.exports as unknown as WasmExports;
      memoryRef = exports.memory;
      return exports;
    })();
  }
  return instancePromise;
}

export async function callCoreRpc<T>(payload: Record<string, unknown>): Promise<T> {
  const wasm = await getZenvWasm();
  const reqBytes = ENC.encode(JSON.stringify(payload));
  const reqPtr = wasm.zenv_alloc(reqBytes.length);
  if (reqPtr === 0) {
    throw new Error('WASM allocator returned null pointer');
  }

  let outPtr = 0;
  let outLen = 0;
  try {
    new Uint8Array(wasm.memory.buffer, reqPtr >>> 0, reqBytes.length).set(reqBytes);
    const packed = wasm.zenv_dispatch(reqPtr, reqBytes.length);
    outPtr = Number((packed >> 32n) & 0xffffffffn);
    outLen = Number(packed & 0xffffffffn);
    if (outPtr === 0 || outLen === 0) {
      throw new Error('Core returned empty RPC buffer');
    }

    const respBytes = new Uint8Array(wasm.memory.buffer, outPtr >>> 0, outLen);
    const parsed = JSON.parse(DEC.decode(respBytes)) as RpcEnvelope<T>;
    if (!parsed.ok || parsed.data === undefined) {
      throw new Error(parsed.error ?? 'Unknown core RPC error');
    }
    return parsed.data;
  } finally {
    wasm.zenv_free(reqPtr, reqBytes.length);
    if (outPtr !== 0 && outLen !== 0) {
      wasm.zenv_free(outPtr, outLen);
    }
  }
}

export const coreDeriveSsh = (params: {
  master_secret: string;
  label: string;
  epoch: number;
  memory_kib?: number;
  iterations?: number;
}) => callCoreRpc<SshResult>({ op: 'derive_ssh', ...params });

export const coreDeriveAge = (params: {
  master_secret: string;
  label: string;
  epoch: number;
  memory_kib?: number;
  iterations?: number;
}) => callCoreRpc<AgeResult>({ op: 'derive_age', ...params });

export const coreDeriveTotp = (params: {
  master_secret: string;
  issuer: string;
  account: string;
  epoch: number;
  unix_secs: number;
  period?: number;
  digits?: number;
  memory_kib?: number;
  iterations?: number;
}) =>
  callCoreRpc<{ code: string }>({
    op: 'derive_totp',
    period: 30,
    digits: 6,
    ...params,
  });

export const coreIssueLease = (params: {
  master_secret: string;
  authority_scope: string;
  authority_epoch: number;
  audience: string;
  scope: string;
  ttl_secs: number;
  force_command?: string;
  plan_hash_hex?: string;
  now_unix: number;
  memory_kib?: number;
  iterations?: number;
}) => callCoreRpc<LeaseResult>({ op: 'issue_lease', ...params });

export const coreVerifyLease = (params: {
  lease: unknown;
  current_epoch: number;
  now_unix: number;
}) => callCoreRpc<{ valid: boolean }>({ op: 'verify_lease', ...params });

export const coreComputePlanHash = (params: {
  target: string;
  principal: string;
  command: string;
  args_canonical: string;
}) => callCoreRpc<{ plan_hash_hex: string }>({ op: 'compute_plan_hash', ...params });

export const coreAttenuateLease = (params: {
  chain: AttenuatedLease;
  delegator_signing_key_hex: string;
  delegate_public_key_hex: string;
  caveat: CapabilityCaveat;
  now_unix: number;
}) => callCoreRpc<AttenuatedLease>({ op: 'attenuate_lease', ...params });

export const coreVerifyAttenuatedLease = (params: {
  chain: AttenuatedLease;
  current_epoch: number;
  now_unix: number;
  expected_plan_hash?: string;
}) => callCoreRpc<VerifyAttenuatedLeaseResult>({ op: 'verify_attenuated_lease', ...params });

export const coreCreateRecoveryBundle = (params: {
  relying_party_id: string;
  account_hint: string;
  rotation_epoch: number;
  threshold: number;
  total_shares: number;
  share_epoch: number;
  policy?: PasswordPolicy;
  profile_id?: string;
}) => callCoreRpc<RecoveryBundleResult>({ op: 'create_recovery_bundle', ...params });

export const coreRecoverFromShares = (params: {
  sealed_capsule: SealedCapsule;
  shares: RecoveryShare[];
}) => callCoreRpc<PolicyCapsule>({ op: 'recover_from_shares', ...params });

export const coreAppendReceiptEvent = (params: {
  master_secret: string;
  device_label: string;
  parents_hex: string[];
  lamport: number;
  payload: unknown;
  memory_kib?: number;
  iterations?: number;
}) => callCoreRpc<AppendReceiptResult>({ op: 'append_receipt_event', ...params });

export const coreVerifyReceiptLog = (params: {
  events: SignedEvent[];
}) => callCoreRpc<VerifyReceiptLogResult>({ op: 'verify_receipt_log', ...params });

export const coreGeneratePqKeypair = () =>
  callCoreRpc<PqHybridKeypair>({ op: 'generate_pq_keypair' });

export const coreHybridSealPq = (params: {
  x25519_public_hex: string;
  mlkem768_ek_hex: string;
  plaintext: string;
}) => callCoreRpc<PqHybridEnvelope>({ op: 'seal_pq_archive', ...params });

export const coreHybridOpenPq = (params: {
  x25519_secret_hex: string;
  mlkem768_dk_hex: string;
  envelope: PqHybridEnvelope;
}) => callCoreRpc<{ plaintext: string }>({ op: 'open_pq_archive', ...params });

export const coreLockSession = () =>
  callCoreRpc<{ locked: boolean }>({ op: 'lock_session' });
