// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2025 ashroxy
import { describe, expect, it } from 'vitest';

import {
  DERIVATION_V1,
  DERIVATION_V2,
  RECIPE_SCHEMA_VERSION,
  type PasswordRecipe,
  type UserProfile,
} from '../types';
import {
  MAX_COUNTER,
  MAX_NOTES_LENGTH,
  MAX_PASSWORD_LENGTH,
  MIN_PASSWORD_LENGTH,
} from './limits';
import {
  isPasswordRecipe,
  isUserProfile,
  isUserProfileArray,
  parseBackupDocument,
  parseRecipeArray,
  ValidationError,
} from './schema';

const recipe = (overrides: Partial<PasswordRecipe> = {}): PasswordRecipe => ({
  id: 'recipe-1',
  serviceName: 'example.com',
  username: 'alice',
  length: MIN_PASSWORD_LENGTH,
  counter: 1,
  useUppercase: true,
  useLowercase: true,
  useNumbers: true,
  useSpecial: true,
  color: '#fff',
  additionalNotes: 'notes',
  derivationVersion: DERIVATION_V2,
  ...overrides,
});

const profile = (overrides: Partial<UserProfile> = {}): UserProfile => ({
  id: 'profile-1',
  name: 'Personal',
  created: 1_700_000_000_000,
  ...overrides,
});

describe('isPasswordRecipe', () => {
  it('accepts valid values at the supported boundaries', () => {
    expect(isPasswordRecipe(recipe())).toBe(true);
    expect(isPasswordRecipe(recipe({ length: MIN_PASSWORD_LENGTH, counter: 1 }))).toBe(true);
    expect(isPasswordRecipe(recipe({ length: MAX_PASSWORD_LENGTH, counter: MAX_COUNTER }))).toBe(true);
    expect(isPasswordRecipe(recipe({ derivationVersion: DERIVATION_V1 }))).toBe(true);
    expect(isPasswordRecipe(recipe({ additionalNotes: undefined }))).toBe(true);
  });

  it('rejects missing, malformed, and out-of-range fields', () => {
    const invalidValues: unknown[] = [
      null,
      [],
      recipe({ id: '' }),
      recipe({ id: 'i'.repeat(65) }),
      recipe({ serviceName: '   ' }),
      recipe({ serviceName: 's'.repeat(513) }),
      recipe({ username: 'u'.repeat(513) }),
      recipe({ length: MIN_PASSWORD_LENGTH - 1 }),
      recipe({ length: MAX_PASSWORD_LENGTH + 1 }),
      recipe({ length: MIN_PASSWORD_LENGTH + 0.5 }),
      recipe({ counter: 0 }),
      recipe({ counter: MAX_COUNTER + 1 }),
      recipe({ counter: 1.5 }),
      recipe({ useUppercase: 'true' as never }),
      recipe({ useLowercase: null as never }),
      recipe({ useNumbers: 1 as never }),
      recipe({ useSpecial: undefined as never }),
      recipe({ color: 'c'.repeat(33) }),
      recipe({ additionalNotes: 'n'.repeat(MAX_NOTES_LENGTH + 1) }),
      recipe({ derivationVersion: 3 as never }),
    ];

    for (const value of invalidValues) {
      expect(isPasswordRecipe(value)).toBe(false);
    }
  });
});

describe('profile validation', () => {
  it('accepts a valid profile and an array of valid profiles', () => {
    expect(isUserProfile(profile())).toBe(true);
    expect(isUserProfileArray([profile(), profile({ id: 'profile-2' })])).toBe(true);
    expect(isUserProfileArray([])).toBe(true);
  });

  it('rejects malformed profiles and profile arrays', () => {
    expect(isUserProfile(null)).toBe(false);
    expect(isUserProfile([])).toBe(false);
    expect(isUserProfile(profile({ id: '' }))).toBe(false);
    expect(isUserProfile(profile({ name: '  ' }))).toBe(false);
    expect(isUserProfile(profile({ name: 'n'.repeat(65) }))).toBe(false);
    expect(isUserProfile(profile({ created: Number.NaN }))).toBe(false);
    expect(isUserProfile(profile({ created: Infinity }))).toBe(false);
    expect(isUserProfileArray({})).toBe(false);
    expect(isUserProfileArray([profile(), { id: 'bad' }])).toBe(false);
  });
});

describe('recipe and backup parsing', () => {
  it('drops malformed recipes, reports the count, and deduplicates ids', () => {
    const first = recipe({ serviceName: 'first.example' });
    const duplicate = recipe({ serviceName: 'second.example' });
    const result = parseRecipeArray([first, duplicate, { id: 'broken' }]);

    expect(result.recipes).toEqual([first]);
    expect(result.rejected).toBe(1);
  });

  it('handles empty payloads according to allowEmpty', () => {
    expect(parseRecipeArray([], { allowEmpty: true })).toEqual({ recipes: [], rejected: 0 });
    expect(parseRecipeArray([{}], { allowEmpty: true })).toEqual({ recipes: [], rejected: 1 });
    expect(() => parseRecipeArray([])).toThrow(ValidationError);
    expect(() => parseRecipeArray({})).toThrow(/not an array/i);
  });

  it('validates backup versions and optional timestamps', () => {
    const valid = recipe();
    expect(parseBackupDocument({
      version: RECIPE_SCHEMA_VERSION,
      timestamp: 1_700_000_000_000,
      data: [valid],
    })).toEqual({
      version: RECIPE_SCHEMA_VERSION,
      timestamp: 1_700_000_000_000,
      recipes: [valid],
      rejected: 0,
    });
    expect(parseBackupDocument({ version: 1, timestamp: 'invalid', data: [valid] })).toEqual({
      version: 1,
      timestamp: undefined,
      recipes: [valid],
      rejected: 0,
    });
    expect(() => parseBackupDocument({ version: RECIPE_SCHEMA_VERSION + 1, data: [] }))
      .toThrow(/reads up to/i);
    expect(() => parseBackupDocument(null)).toThrow(ValidationError);
    expect(() => parseBackupDocument({ version: 1, data: [] })).toThrow(/no valid recipes/i);
  });
});
