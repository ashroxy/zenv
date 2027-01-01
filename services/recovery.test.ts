// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy
import { beforeAll, describe, expect, it } from 'vitest';
import { DERIVATION_V1, DERIVATION_V2, type PasswordRecipe } from '../types';
import { deriveForRecipe } from './passwordGenerator';
import {
  capsuleContents,
  compareWithVault,
  exportCapsule,
  openCapsule,
  parseCapsule,
  parseShares,
  recipeInCapsule,
} from './recovery';
import { coreCreateRecoveryBundle, type RecoveryBundleResult, type RecoveryShare } from './zenvCoreWasm';

/** All of this runs on the real WASM core: shares are really signed and split. */
const MASTER_KEY = 'Tr0ub4dor-and-3-quick-brown-foxes';
const PROFILE = '5f0c2a9e-0000-4000-8000-000000000001';

const recipe = (over: Partial<PasswordRecipe> = {}): PasswordRecipe => ({
  id: 'r1',
  serviceName: 'github.com',
  username: 'alice@example.com',
  length: 14,
  counter: 3,
  color: '',
  useLowercase: true,
  useUppercase: true,
  useNumbers: true,
  useSpecial: false,
  derivationVersion: DERIVATION_V2,
  ...over,
});

const protect = (r: PasswordRecipe, threshold = 2, total_shares = 3) =>
  coreCreateRecoveryBundle({ ...capsuleContents(r, PROFILE), threshold, total_shares, share_epoch: 1 });

/** The way the panel copies them: one share per line. */
const lines = (shares: readonly (RecoveryShare | undefined)[]) => shares.map((s) => JSON.stringify(s)).join('\n');

describe('a recovery capsule', () => {
  it.each([
    ['a v2 recipe', recipe()],
    ['a v2 recipe from another profile', recipe({ profileId: 'the-old-phone' })],
    ['a v1 recipe', recipe({ derivationVersion: DERIVATION_V1 })],
    ['a recipe from before the versions', recipe({ derivationVersion: undefined, useSpecial: true, length: 64 })],
  ])('brings back the password of %s', async (_, saved) => {
    const { sealed_capsule, shares } = await protect(saved);

    const opened = await openCapsule(exportCapsule(sealed_capsule), lines([shares[2], shares[0]]));

    // Into a new vault, in a profile with another id.
    const recovered: PasswordRecipe = { id: 'new', color: '', ...recipeInCapsule(opened) };
    expect(await deriveForRecipe(recovered, MASTER_KEY, 'a-new-profile')).toBe(
      await deriveForRecipe(saved, MASTER_KEY, PROFILE),
    );
    expect(compareWithVault(opened, [saved], PROFILE)).toEqual({ state: 'same' });
  });

  it('is compared with what is saved now', async () => {
    const { sealed_capsule, shares } = await protect(recipe());
    const opened = await openCapsule(exportCapsule(sealed_capsule), lines(shares));
    const compare = (r: PasswordRecipe[]) => compareWithVault(opened, r, PROFILE);

    expect(compare([])).toEqual({ state: 'not-saved' });
    expect(compare([recipe({ username: 'bob' })])).toEqual({ state: 'not-saved' });
    // The names are compared like everywhere else in the vault.
    expect(compare([recipe({ id: 'x', serviceName: ' GitHub.com ', color: '#fff' })])).toEqual({ state: 'same' });
    expect(compare([recipe({ counter: 4, useSpecial: true })])).toEqual({
      state: 'changed',
      fields: ['counter', 'symbols'],
    });
    expect(compare([recipe({ profileId: 'the-old-phone' })])).toEqual({ state: 'changed', fields: ['profile'] });
    expect(compare([recipe({ derivationVersion: undefined })])).toEqual({
      state: 'changed',
      fields: ['derivation version', 'profile'],
    });
  });
});

describe('pasted shares', () => {
  let bundle: RecoveryBundleResult;
  let other: RecoveryBundleResult;
  let capsule: string;
  const share = (n: number, from = bundle) => {
    const found = from.shares[n - 1];
    if (!found) throw new Error(`Expected share #${n}`);
    return found;
  };

  beforeAll(async () => {
    [bundle, other] = await Promise.all([protect(recipe(), 3, 5), protect(recipe(), 3, 5)]);
    capsule = exportCapsule(bundle.sealed_capsule);
  });

  it('may be on lines, next to each other, with commas, or an array', () => {
    const [a, b] = [share(1), share(2)];
    const [x, y] = [JSON.stringify(a), JSON.stringify(b, null, 2)];
    for (const text of [`${x}\n${y}`, `\n ${x}${y}\r\n`, `${x},\n${y}`, `[${x}, ${y}]`]) {
      expect(parseShares(text)).toEqual([a, b]);
    }
  });

  it('open the capsule in any order, and more than needed is fine', async () => {
    for (const ids of [[5, 1, 3], [2, 3, 4], [1, 2, 3, 4, 5]]) {
      const opened = await openCapsule(capsule, lines(ids.map((n) => share(n))));
      expect(opened).toMatchObject({ relying_party_id: 'github.com', rotation_epoch: 3 });
    }
  });

  it('each mistake says what it is', async () => {
    const tampered = { ...share(3), share_bytes: share(3).share_bytes.map((b, i) => (i === 0 ? b ^ 1 : b)) };
    const lied = { ...share(1), threshold: 2 };
    const mistakes: [string, RegExp][] = [
      ['  ', /Paste the shares first/],
      ['[]', /Paste the shares first/],
      [lines([share(1)]), /^2 more shares needed: it takes 3 of the 5, and here is 1\.$/],
      [lines([share(1), share(2)]), /^1 more share needed: .* here are 2\.$/],
      [lines([share(1), share(2), share(2)]), /Share #2 is in there twice/],
      [lines([share(1), share(2), share(3, other)]), /different sets/],
      [lines([share(1), share(2), tampered]), /was changed since it was made/],
      [lines([lied, { ...share(2), threshold: 2 }]), /was changed since it was made/],
      [lines([share(1), share(2)]) + JSON.stringify(share(3)).slice(0, -9), /cut off/],
      ['{"hello": "world"}', /not a recovery share/],
      [`${lines([share(1), share(2)])}\n${JSON.stringify({ ...share(3), issuer_pk: [1] })}`, /not a recovery share/],
    ];
    for (const [text, message] of mistakes) {
      await expect(openCapsule(capsule, text), text.slice(0, 40)).rejects.toThrow(message);
    }
  });

  it('do not open the capsule of another set, or a changed one', async () => {
    const good = lines([share(1), share(2), share(3)]);
    await expect(openCapsule(exportCapsule(other.sealed_capsule), good)).rejects.toThrow(/another capsule/);

    const changed = structuredClone(bundle.sealed_capsule);
    changed.ciphertext[5] = (changed.ciphertext[5] ?? 0) ^ 1;
    await expect(openCapsule(exportCapsule(changed), good)).rejects.toThrow(/another capsule/);
  });

  it('are told apart from the capsule', () => {
    expect(parseCapsule(capsule)).toEqual(bundle.sealed_capsule);
    expect(parseCapsule(JSON.stringify(bundle.sealed_capsule))).toEqual(bundle.sealed_capsule);
    expect(() => parseCapsule(JSON.stringify(share(1)))).toThrow(/That is a share/);
    expect(() => parseCapsule(capsule.slice(0, -5))).toThrow(/cut off/);
    for (const text of ['""', 'null', '[]', '{}', '{"format":"zenv-recovery-capsule"}']) {
      expect(() => parseCapsule(text), text).toThrow(/not a recovery capsule/);
    }
  });
});
