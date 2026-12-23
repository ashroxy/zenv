// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy

import { generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  coreAppendReceiptEvent,
  coreAttenuateLease,
  coreComputePlanHash,
  coreCreateRecoveryBundle,
  coreDeriveAge,
  coreDeriveSsh,
  coreDeriveTotp,
  coreGeneratePqKeypair,
  coreHybridOpenPq,
  coreHybridSealPq,
  coreIssueLease,
  coreLockSession,
  coreRecoverFromShares,
  coreVerifyAttenuatedLease,
  coreVerifyLease,
  coreVerifyReceiptLog,
  type AttenuatedLease,
  type CapabilityCaveat,
} from './zenvCoreWasm';

const FAST_KDF = { memory_kib: 64, iterations: 1 };

describe('zenv-core WASM bridge', () => {
  it('derives deterministic SSH, Age, and TOTP credentials via Argon2id', async () => {
    const ssh = await coreDeriveSsh({
      master_secret: 'correct horse battery staple',
      label: 'github',
      epoch: 1,
      ...FAST_KDF,
    });
    expect(ssh.public_openssh.startsWith('ssh-ed25519 ')).toBe(true);
    expect(ssh.private_openssh_pem).toContain('OPENSSH PRIVATE KEY');

    const age = await coreDeriveAge({
      master_secret: 'correct horse battery staple',
      label: 'backups',
      epoch: 1,
      ...FAST_KDF,
    });
    expect(age.public_recipient.startsWith('age1')).toBe(true);
    expect(age.secret_identity.startsWith('AGE-SECRET-KEY-1')).toBe(true);

    const totp = await coreDeriveTotp({
      master_secret: 'correct horse battery staple',
      issuer: 'GitLab',
      account: 'ashroxy',
      epoch: 1,
      unix_secs: 1_700_000_000,
      ...FAST_KDF,
    });
    expect(totp.code).toMatch(/^\d{6}$/);
  });

  it('issues epoch-bound SSH capability leases and enforces expiry and epoch bumps', async () => {
    const now = 1_700_000_000;
    const issued = await coreIssueLease({
      master_secret: 'correct horse battery staple',
      authority_scope: 'prod-ssh',
      authority_epoch: 1,
      audience: 'bastion.internal',
      scope: 'deploy',
      ttl_secs: 600,
      force_command: 'git-receive-pack /srv/repo',
      now_unix: now,
      ...FAST_KDF,
    });

    expect(issued.certificate_openssh?.startsWith('ssh-ed25519-cert-v01@openssh.com ')).toBe(true);
    await expect(
      coreVerifyLease({ lease: issued.lease, current_epoch: 1, now_unix: now + 60 }),
    ).resolves.toEqual({ valid: true });

    await expect(
      coreVerifyLease({ lease: issued.lease, current_epoch: 1, now_unix: now + 600 }),
    ).rejects.toThrow(/expired/i);

    await expect(
      coreVerifyLease({ lease: issued.lease, current_epoch: 2, now_unix: now + 60 }),
    ).rejects.toThrow(/revoked/i);
  });

  it('splits and reconstructs recovery capsules via t-of-n verified shares', async () => {
    const bundle = await coreCreateRecoveryBundle({
      relying_party_id: 'github.com',
      account_hint: 'ashroxy',
      rotation_epoch: 3,
      threshold: 2,
      total_shares: 3,
      share_epoch: 1,
    });

    expect(bundle.shares).toHaveLength(3);
    const [s0, , s2] = bundle.shares;
    if (!s0 || !s2) throw new Error('Expected 3 shares');
    const recovered = await coreRecoverFromShares({
      sealed_capsule: bundle.sealed_capsule,
      shares: [s0, s2],
    });
    expect(recovered.relying_party_id).toBe('github.com');
    expect(recovered.rotation_epoch).toBe(3);
  });

  it('computes plan hashes, attenuates leases, and rejects privilege widening or plan mismatch', async () => {
    const now = 1_700_000_000;
    const { plan_hash_hex } = await coreComputePlanHash({
      target: 'bastion.internal',
      principal: 'deploy',
      command: 'git-receive-pack',
      args_canonical: '/srv/repo',
    });
    expect(plan_hash_hex).toMatch(/^[0-9a-f]{64}$/);

    const issued = await coreIssueLease({
      master_secret: 'correct horse battery staple',
      authority_scope: 'prod-ssh',
      authority_epoch: 1,
      audience: 'bastion.internal',
      scope: 'deploy',
      ttl_secs: 600,
      force_command: 'git-receive-pack /srv/repo',
      plan_hash_hex,
      now_unix: now,
      ...FAST_KDF,
    });
    expect(issued.subject_signing_key_hex).toMatch(/^[0-9a-f]{64}$/);

    const hop1Keys = generateKeyPairSync('ed25519');
    const hop1PubHex = hop1Keys.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('hex');
    const hop1PrivHex = hop1Keys.privateKey.export({ type: 'pkcs8', format: 'der' }).subarray(-32).toString('hex');

    const rootChain: AttenuatedLease = { root: issued.lease, links: [] };
    const hop1Caveat: CapabilityCaveat = {
      allowed_audience: 'bastion.internal',
      allowed_command_prefix: 'git-receive-pack',
      plan_hash_hex,
      read_only: true,
      max_expires_at: now + 300,
      max_delegation_depth: 2,
    };

    const attenuated = await coreAttenuateLease({
      chain: rootChain,
      delegator_signing_key_hex: issued.subject_signing_key_hex,
      delegate_public_key_hex: hop1PubHex,
      caveat: hop1Caveat,
      now_unix: now + 10,
    });

    const verified = await coreVerifyAttenuatedLease({
      chain: attenuated,
      current_epoch: 1,
      now_unix: now + 60,
      expected_plan_hash: plan_hash_hex,
    });
    expect(verified.valid).toBe(true);
    expect(verified.depth).toBe(1);
    expect(verified.effective_caveat.read_only).toBe(true);
    expect(verified.effective_caveat.max_expires_at).toBe(now + 300);

    await expect(
      coreVerifyAttenuatedLease({
        chain: attenuated,
        current_epoch: 1,
        now_unix: now + 60,
        expected_plan_hash: '0'.repeat(64),
      }),
    ).rejects.toThrow();

    const hop2PubHex = generateKeyPairSync('ed25519')
      .publicKey.export({ type: 'spki', format: 'der' })
      .subarray(-32)
      .toString('hex');

    await expect(
      coreAttenuateLease({
        chain: attenuated,
        delegator_signing_key_hex: hop1PrivHex,
        delegate_public_key_hex: hop2PubHex,
        caveat: { ...hop1Caveat, read_only: false },
        now_unix: now + 20,
      }),
    ).rejects.toThrow();
  });

  it('appends signed receipt events into a DAG, verifies the log, and rejects tampered events', async () => {
    const probe = await coreAppendReceiptEvent({
      master_secret: 'correct horse battery staple',
      device_label: 'workstation',
      parents_hex: [],
      lamport: 0,
      payload: {
        AuthorizeDevice: {
          device: new Array(32).fill(0),
          label: 'probe',
        },
      },
      ...FAST_KDF,
    });

    const ev1 = await coreAppendReceiptEvent({
      master_secret: 'correct horse battery staple',
      device_label: 'workstation',
      parents_hex: [],
      lamport: 1,
      payload: {
        AuthorizeDevice: {
          device: probe.event.author,
          label: 'workstation',
        },
      },
      ...FAST_KDF,
    });
    expect(ev1.event_id_hex).toMatch(/^[0-9a-f]{64}$/);
    expect(ev1.author_hex).toMatch(/^[0-9a-f]{64}$/);

    const ev2 = await coreAppendReceiptEvent({
      master_secret: 'correct horse battery staple',
      device_label: 'workstation',
      parents_hex: [ev1.event_id_hex],
      lamport: 2,
      payload: {
        EpochBumped: {
          authority_scope: 'prod-ssh',
          new_epoch: 2,
          reason: 'routine rotation',
        },
      },
      ...FAST_KDF,
    });

    const verified = await coreVerifyReceiptLog({ events: [ev1.event, ev2.event] });
    expect(verified.valid).toBe(true);
    expect(verified.count).toBe(2);
    expect(verified.head_ids_hex).toEqual([ev2.event_id_hex]);

    const tampered = {
      ...ev2.event,
      lamport: ev2.event.lamport + 1,
    };
    await expect(
      coreVerifyReceiptLog({ events: [ev1.event, tampered] }),
    ).rejects.toThrow();
  });

  it('seals and opens PQ hybrid archives and rejects tampered ciphertexts', async () => {
    const keypair = await coreGeneratePqKeypair();
    expect(keypair.x25519_public_hex).toMatch(/^[0-9a-f]{64}$/);
    expect(keypair.x25519_secret_hex).toMatch(/^[0-9a-f]{64}$/);
    expect(keypair.mlkem768_ek_hex.length).toBeGreaterThan(100);
    expect(keypair.mlkem768_dk_hex.length).toBeGreaterThan(100);

    const plaintext = JSON.stringify({ vault: 'prod', entries: ['ssh-key', 'age-key'] });
    const envelope = await coreHybridSealPq({
      x25519_public_hex: keypair.x25519_public_hex,
      mlkem768_ek_hex: keypair.mlkem768_ek_hex,
      plaintext,
    });
    expect(envelope.ciphertext.length).toBeGreaterThan(0);

    const opened = await coreHybridOpenPq({
      x25519_secret_hex: keypair.x25519_secret_hex,
      mlkem768_dk_hex: keypair.mlkem768_dk_hex,
      envelope,
    });
    expect(opened.plaintext).toBe(plaintext);

    const tamperedCiphertext = [...envelope.ciphertext];
    tamperedCiphertext[0] = (tamperedCiphertext[0] ?? 0) ^ 0xff;
    await expect(
      coreHybridOpenPq({
        x25519_secret_hex: keypair.x25519_secret_hex,
        mlkem768_dk_hex: keypair.mlkem768_dk_hex,
        envelope: {
          ...envelope,
          ciphertext: tamperedCiphertext,
        },
      }),
    ).rejects.toThrow();
  });

  it('bootstraps an AuthorizeDevice genesis event before LeaseIssued and verifies the receipt log', async () => {
    const now = 1_700_000_000;
    const bootstrapLease = await coreIssueLease({
      master_secret: 'correct horse battery staple',
      authority_scope: 'zenv-web-authority',
      authority_epoch: 1,
      audience: 'genesis',
      scope: 'authority',
      ttl_secs: 60,
      now_unix: now,
      ...FAST_KDF,
    });
    const authorityPublicKey = (
      bootstrapLease.lease as { authority_public_key?: number[] }
    )?.authority_public_key;
    expect(Array.isArray(authorityPublicKey)).toBe(true);
    expect(authorityPublicKey).toHaveLength(32);

    const genesis = await coreAppendReceiptEvent({
      master_secret: 'correct horse battery staple',
      device_label: 'zenv-web-authority',
      parents_hex: [],
      lamport: 1,
      payload: {
        AuthorizeDevice: {
          device: authorityPublicKey,
          label: 'zenv-web-authority',
        },
      },
      ...FAST_KDF,
    });

    const leaseEvent = await coreAppendReceiptEvent({
      master_secret: 'correct horse battery staple',
      device_label: 'zenv-web-authority',
      parents_hex: [genesis.event_id_hex],
      lamport: 2,
      payload: {
        LeaseIssued: {
          lease: bootstrapLease.lease,
        },
      },
      ...FAST_KDF,
    });

    const verified = await coreVerifyReceiptLog({
      events: [genesis.event, leaseEvent.event],
    });
    expect(verified.valid).toBe(true);
    expect(verified.count).toBe(2);
    expect(verified.head_ids_hex).toEqual([leaseEvent.event_id_hex]);
  });

  it('zeroizes cached session root on lock_session', async () => {
    const res = await coreLockSession();
    expect(res.locked).toBe(true);
  });
});
