// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest';
import type { PasswordRecipe } from '../types';
import { CURRENT_DERIVATION_VERSION, DERIVATION_V1, DERIVATION_V2 } from '../types';
import { MAX_COUNTER, MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH } from './limits';
import { deriveLegacyPassword, MasterKeyTooWeakError } from './cryptoUtils';
import {
  deriveForRecipe,
  identityKey,
  isDuplicateOf,
  needsDerivationUpgrade,
  recipeDerivationVersion,
  toClasses,
  upgradeRecipe,
} from './passwordGenerator';

// Public synthetic fixtures, never real account credentials.
const TEST_KEY = 'Synthetic-only-Test-fixture-2027!';
const PROFILE = 'test-profile';
const baseRecipe: PasswordRecipe = {
  id: 'recipe-1',
  serviceName: 'service.example',
  username: 'user@example.invalid',
  length: 24,
  counter: 1,
  color: 'blue',
  useLowercase: true,
  useUppercase: true,
  useNumbers: true,
  useSpecial: true,
  derivationVersion: DERIVATION_V2,
};

const derive = (overrides: Partial<PasswordRecipe> = {}, key = TEST_KEY, profile = PROFILE) =>
  deriveForRecipe({ ...baseRecipe, ...overrides }, key, profile);

describe('deriveForRecipe', () => {
  it.each([DERIVATION_V1, DERIVATION_V2] as const)('is deterministic for identical v%i recipe inputs', async (version) => {
    const first = await derive({ derivationVersion: version });
    const second = await derive({ derivationVersion: version });
    expect(first).toHaveLength(baseRecipe.length);
    expect(second).toBe(first);
  });

  it('dispatches missing and explicit v1 versions to the legacy primitive', async () => {
    const legacy = await deriveLegacyPassword({
      masterKey: TEST_KEY,
      serviceName: baseRecipe.serviceName,
      username: baseRecipe.username,
      length: baseRecipe.length,
      counter: baseRecipe.counter,
      classes: { useLowercase: true, useUppercase: true, useNumbers: true, useSpecial: true },
    });
    expect(await derive({ derivationVersion: undefined })).toBe(legacy);
    expect(await derive({ derivationVersion: DERIVATION_V1 })).toBe(legacy);
    expect(await derive()).not.toBe(legacy);
  });

  it.each([
    ['counter', { counter: 2 }, TEST_KEY],
    ['charset', { useSpecial: false }, TEST_KEY],
    ['service', { serviceName: 'other.example' }, TEST_KEY],
    ['username', { username: 'other@example.invalid' }, TEST_KEY],
    ['master key', {}, TEST_KEY + '-second'],
  ] as const)('changes the v2 password when the %s changes', async (_field, overrides, key) => {
    expect(await derive(overrides, key)).not.toBe(await derive());
  });

  it('keeps the originating profile when a v2 recipe is restored into another profile', async () => {
    const original = await derive();
    const restored = await derive({ profileId: PROFILE }, TEST_KEY, 'different-profile');
    expect(restored).toBe(original);
    expect(await derive({}, TEST_KEY, 'different-profile')).not.toBe(original);
  });

  it.each([MIN_PASSWORD_LENGTH, MAX_PASSWORD_LENGTH])('honors length %i and includes every enabled class', async (length) => {
    const password = await derive({ length });
    expect(password).toHaveLength(length);
    expect(password).toMatch(/[a-z]/);
    expect(password).toMatch(/[A-Z]/);
    expect(password).toMatch(/[0-9]/);
    expect(password).toMatch(/[^A-Za-z0-9]/);
  });

  it.each([
    ['lowercase', { useLowercase: true, useUppercase: false, useNumbers: false, useSpecial: false }, /^[a-z]+$/],
    ['uppercase', { useLowercase: false, useUppercase: true, useNumbers: false, useSpecial: false }, /^[A-Z]+$/],
    ['numbers', { useLowercase: false, useUppercase: false, useNumbers: true, useSpecial: false }, /^[0-9]+$/],
    ['special', { useLowercase: false, useUppercase: false, useNumbers: false, useSpecial: true }, /^[!@#$%^&*()_+\-=[\]{}|;:,.<>?]+$/],
    ['fallback', { useLowercase: false, useUppercase: false, useNumbers: false, useSpecial: false }, /^[a-z0-9]+$/],
  ] as const)('uses only the requested %s pool', async (_label, classes, pattern) => {
    const password = await derive(classes);
    expect(password).toHaveLength(baseRecipe.length);
    expect(password).toMatch(pattern);
  });

  it('accepts the maximum rotation counter', async () => {
    expect(await derive({ counter: MAX_COUNTER })).toHaveLength(baseRecipe.length);
  });

  it.each([
    [{ length: MIN_PASSWORD_LENGTH - 1 }, /password length/i],
    [{ length: MAX_PASSWORD_LENGTH + 1 }, /password length/i],
    [{ length: 8.5 }, /password length/i],
    [{ counter: 0 }, /rotation counter/i],
    [{ counter: MAX_COUNTER + 1 }, /rotation counter/i],
    [{ counter: 1.5 }, /rotation counter/i],
    [{ profileId: '' }, /profileId/i],
  ] as const)('rejects invalid v2 recipe overrides %j', async (overrides, error) => {
    await expect(derive(overrides)).rejects.toThrow(error);
  });

  it('rejects missing and weak v2 master keys', async () => {
    await expect(derive({}, '')).rejects.toThrow(/master key is required/i);
    await expect(derive({}, 'aaaa')).rejects.toThrow(MasterKeyTooWeakError);
  });
});

describe('recipe helpers', () => {
  it('preserves legacy dispatch and returns a non-mutating upgrade', () => {
    const legacy = { ...baseRecipe, derivationVersion: undefined };
    expect(recipeDerivationVersion(legacy)).toBe(DERIVATION_V1);
    expect(needsDerivationUpgrade(legacy)).toBe(true);
    const upgraded = upgradeRecipe(legacy);
    expect(upgraded).toEqual({ ...legacy, derivationVersion: CURRENT_DERIVATION_VERSION });
    expect(upgraded).not.toBe(legacy);
    expect(legacy.derivationVersion).toBeUndefined();
    expect(needsDerivationUpgrade(upgraded)).toBe(false);
  });

  it('extracts exactly the four charset flags', () => {
    expect(toClasses({ ...baseRecipe, useSpecial: false, useUppercase: false })).toEqual({
      useLowercase: true, useUppercase: false, useNumbers: true, useSpecial: false,
    });
  });

  it('normalizes account identity for duplicate detection', () => {
    expect(identityKey('  ＳＥＲＶＩＣＥ.example ', ' USER@example.invalid '))
      .toBe(identityKey(baseRecipe.serviceName, baseRecipe.username));
    expect(identityKey('ab', 'c')).not.toBe(identityKey('a', 'bc'));
    const candidate = { serviceName: ' SERVICE.EXAMPLE ', username: 'USER@EXAMPLE.INVALID' };
    const other = { ...baseRecipe, id: 'recipe-2', username: 'other@example.invalid' };
    expect(isDuplicateOf(candidate, [other, baseRecipe])).toBe(baseRecipe);
    expect(isDuplicateOf(candidate, [other, baseRecipe], baseRecipe.id)).toBeUndefined();
  });
});
