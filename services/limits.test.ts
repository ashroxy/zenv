// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, it, expect } from 'vitest';
import {
  MAX_COUNTER, MAX_NOTES_LENGTH, MAX_PASSWORD_LENGTH, MAX_PROFILE_NAME,
  MAX_SERVICE_NAME, MAX_USERNAME, MIN_PASSWORD_LENGTH,
  MAX_BACKUP_BYTES, CLIPBOARD_CLEAR_TIMEOUT_MS, MIN_MASTER_KEY_BITS,
} from './limits';
import { isPasswordRecipe, isUserProfile } from './schema';

describe('recipe limits', () => {
  const recipe = {
    id: 'work', serviceName: 'Work', username: '', length: 16, counter: 1,
    useUppercase: true, useLowercase: true, useNumbers: true, useSpecial: false, color: 'red',
  };

  it.each([
    ['length', MIN_PASSWORD_LENGTH, MAX_PASSWORD_LENGTH],
    ['counter', 1, MAX_COUNTER],
  ] as const)('accepts both endpoints for %s', (field, min, max) => {
    const accepts = (value: number) => isPasswordRecipe({ ...recipe, [field]: value });
    expect(accepts(min - 1)).toBe(false);
    expect(accepts(min)).toBe(true);
    expect(accepts(max)).toBe(true);
    expect(accepts(max + 1)).toBe(false);
  });

  it.each([
    ['serviceName', MAX_SERVICE_NAME],
    ['username', MAX_USERNAME],
    ['additionalNotes', MAX_NOTES_LENGTH],
  ] as const)('caps %s at the published limit', (field, max) => {
    const value = 'x'.repeat(max);
    expect(isPasswordRecipe({ ...recipe, [field]: value })).toBe(true);
    expect(isPasswordRecipe({ ...recipe, [field]: value + 'x' })).toBe(false);
  });
});

it('accepts a full-length profile name and rejects one extra character', () => {
  const profile = { id: 'home', name: 'x'.repeat(MAX_PROFILE_NAME), created: 123 };
  expect(isUserProfile(profile)).toBe(true);
  expect(isUserProfile({ ...profile, name: profile.name + 'x' })).toBe(false);
});

it('keeps the 5 MiB backup cap, one-minute clipboard timeout and 64-bit minimum', () => {
  expect(MAX_BACKUP_BYTES).toBe(5 * 1024 ** 2);
  expect(CLIPBOARD_CLEAR_TIMEOUT_MS).toBe(60 * 1000);
  expect(MIN_MASTER_KEY_BITS).toBe(64);
});
