// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy
/**
 * Recovery of one saved recipe, from a sealed capsule and the shares that open
 * it. A share or a capsule comes back as text that somebody pasted, maybe years
 * later, so everything that can be wrong with it is said in plain words here.
 */

import { DERIVATION_V1, DERIVATION_V2, type PasswordRecipe } from '../types';
import { identityKey, recipeDerivationVersion } from './passwordGenerator';
import {
  coreRecoverFromShares,
  type PolicyCapsule,
  type RecoveryShare,
  type SealedCapsule,
} from './zenvCoreWasm';

/** The version of `PasswordPolicy` that the core reads. */
const CORE_POLICY_VERSION = 2;

/** What marks an exported capsule, so the file still explains itself later. */
const CAPSULE_FORMAT = 'zenv-recovery-capsule';

/** Everything the password of `recipe` depends on, except the Master Key. */
export const capsuleContents = (recipe: PasswordRecipe, profileId: string) => ({
  relying_party_id: recipe.serviceName,
  account_hint: recipe.username,
  rotation_epoch: recipe.counter,
  policy: {
    length: recipe.length,
    lowercase: recipe.useLowercase,
    uppercase: recipe.useUppercase,
    numbers: recipe.useNumbers,
    special: recipe.useSpecial,
    version: CORE_POLICY_VERSION,
  },
  // A v1 password has no profile in it. That is also how the two are told
  // apart when the capsule is opened again.
  ...(recipeDerivationVersion(recipe) === DERIVATION_V1 ? {} : { profile_id: recipe.profileId ?? profileId }),
});

/** The recipe in an opened capsule, without what only the vault knows. */
export const recipeInCapsule = (capsule: PolicyCapsule): Omit<PasswordRecipe, 'id' | 'color'> => ({
  serviceName: capsule.relying_party_id,
  username: capsule.account_hint,
  counter: capsule.rotation_epoch,
  length: capsule.password_policy.length,
  useLowercase: capsule.password_policy.lowercase,
  useUppercase: capsule.password_policy.uppercase,
  useNumbers: capsule.password_policy.numbers,
  useSpecial: capsule.password_policy.special,
  derivationVersion: capsule.profile_id === null ? DERIVATION_V1 : DERIVATION_V2,
  ...(capsule.profile_id === null ? {} : { profileId: capsule.profile_id }),
});

export const exportCapsule = (sealed: SealedCapsule): string =>
  JSON.stringify({ format: CAPSULE_FORMAT, sealed_capsule: sealed });

const isObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

const isByteArray = (v: unknown, length?: number): v is number[] =>
  Array.isArray(v) &&
  (length === undefined || v.length === length) &&
  v.every((b) => Number.isInteger(b) && (b as number) >= 0 && (b as number) <= 255);

const isShare = (v: unknown): v is RecoveryShare =>
  isObject(v) &&
  isByteArray(v.recovery_set_id, 16) &&
  isByteArray(v.commitment_hash, 32) &&
  isByteArray(v.share_bytes) &&
  isByteArray(v.issuer_pk, 32) &&
  isByteArray(v.issuer_signature) &&
  [v.threshold, v.total_shares, v.participant_id, v.share_generation_epoch].every(Number.isInteger);

export const parseCapsule = (text: string): SealedCapsule => {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error('The capsule is cut off, or it is not a capsule. Paste the whole file.');
  }
  // The bare object is accepted too: it is what the core itself gives out.
  const sealed = isObject(parsed) && parsed.format === CAPSULE_FORMAT ? parsed.sealed_capsule : parsed;
  if (isShare(sealed)) throw new Error('That is a share. The capsule is the other file.');
  if (
    !isObject(sealed) ||
    !isByteArray(sealed.stable_id, 16) ||
    !isByteArray(sealed.nonce, 24) ||
    !isByteArray(sealed.ciphertext)
  ) {
    throw new Error('That is not a recovery capsule.');
  }
  return sealed as unknown as SealedCapsule;
};

/** Reads pasted shares: one after the other, on lines or not, or as an array. */
export const parseShares = (text: string): RecoveryShare[] => {
  if (!text.trim()) throw new Error('Paste the shares first.');
  let parsed: unknown;
  try {
    // A share has no object inside it, so `}{` is always between two of them.
    parsed = JSON.parse(`[${text.trim().replace(/\}\s*,?\s*\{/g, '},{')}]`);
  } catch {
    throw new Error('One of the shares is cut off. Copy it again, from { to }.');
  }
  const shares = (parsed as unknown[]).flat();
  if (!shares.every(isShare)) throw new Error('One of these is not a recovery share.');
  return shares;
};

const count = (n: number, noun: string) => `${n} ${noun}${n === 1 ? '' : 's'}`;

/** Finds what is wrong with a set of shares, before the core is asked. */
const assertUsable = (shares: readonly RecoveryShare[]): void => {
  const [first] = shares;
  if (!first) throw new Error('Paste the shares first.');
  if (shares.some((s) => s.recovery_set_id.join() !== first.recovery_set_id.join())) {
    throw new Error('These shares are from different sets. Only shares that were made together fit.');
  }
  const seen = new Set<number>();
  for (const { participant_id: id } of shares) {
    if (seen.has(id)) throw new Error(`Share #${id} is in there twice. It only counts once.`);
    seen.add(id);
  }
  if (shares.length < first.threshold) {
    const missing = first.threshold - shares.length;
    throw new Error(
      `${count(missing, 'more share')} needed: it takes ${first.threshold} of the ${first.total_shares}, ` +
        `and here ${shares.length === 1 ? 'is' : 'are'} ${shares.length}.`,
    );
  }
};

/** Opens a capsule with pasted shares. Throws an error that says what to fix. */
export const openCapsule = async (capsuleText: string, sharesText: string): Promise<PolicyCapsule> => {
  const shares = parseShares(sharesText);
  assertUsable(shares);
  const sealed_capsule = parseCapsule(capsuleText);
  try {
    return await coreRecoverFromShares({ sealed_capsule, shares });
  } catch (err) {
    const reason = err instanceof Error ? err.message : '';
    if (/signature/i.test(reason)) {
      throw new Error('One of the shares was changed since it was made, so none of them is trusted.', { cause: err });
    }
    if (/open-capsule/.test(reason)) {
      throw new Error('The shares are fine, but they belong to another capsule, or this one was changed.', { cause: err });
    }
    throw err;
  }
};

const FIELDS = [
  ['counter', 'counter'],
  ['length', 'length'],
  ['useLowercase', 'lowercase letters'],
  ['useUppercase', 'uppercase letters'],
  ['useNumbers', 'numbers'],
  ['useSpecial', 'symbols'],
  ['derivationVersion', 'derivation version'],
  ['profileId', 'profile'],
] as const;

export type CapsuleComparison =
  | { state: 'same' }
  | { state: 'not-saved' }
  | { state: 'changed'; fields: string[] };

/** Compares an opened capsule with the recipe that is saved for that account. */
export const compareWithVault = (
  capsule: PolicyCapsule,
  recipes: readonly PasswordRecipe[],
  profileId: string,
): CapsuleComparison => {
  const opened = recipeInCapsule(capsule);
  const key = identityKey(opened.serviceName, opened.username);
  const saved = recipes.find((r) => identityKey(r.serviceName, r.username) === key);
  if (!saved) return { state: 'not-saved' };
  const version = recipeDerivationVersion(saved);
  const now = {
    ...saved,
    derivationVersion: version,
    profileId: version === DERIVATION_V1 ? undefined : (saved.profileId ?? profileId),
  };
  const fields = FIELDS.filter(([field]) => opened[field] !== now[field]).map(([, name]) => name);
  return fields.length === 0 ? { state: 'same' } : { state: 'changed', fields };
};
