// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy

import { describe, expect, it } from 'vitest';
import {
  coreCreateRecoveryBundle,
  coreDeriveAge,
  coreDeriveSsh,
  coreDeriveTotp,
  coreIssueLease,
  coreRecoverFromShares,
  coreVerifyLease,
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
});
