// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, it, expect } from 'vitest';
import { DERIVATION_V1, DERIVATION_V2, RECIPE_SCHEMA_VERSION } from '../types';
import {
  isPasswordRecipe, isUserProfileArray, parseBackupDocument, parseRecipeArray, ValidationError,
} from './schema';

const recipe = {
  id: 'mail', serviceName: 'Mail', username: '', length: 16, counter: 1,
  useUppercase: true, useLowercase: true, useNumbers: true, useSpecial: false, color: 'blue',
};

describe('recipe validation', () => {
  it('accepts legacy recipes and both supported versions', () => {
    expect(isPasswordRecipe(recipe)).toBe(true);
    for (const derivationVersion of [DERIVATION_V1, DERIVATION_V2]) {
      expect(isPasswordRecipe({ ...recipe, derivationVersion })).toBe(true);
    }
  });

  it.each([
    { id: '' }, { serviceName: '  ' }, { username: null }, { useSpecial: 0 },
    { length: 12.5 }, { counter: NaN }, { counter: 1.5 }, { derivationVersion: 99 },
    { additionalNotes: [] }, { color: 'x'.repeat(33) },
  ])('rejects malformed fields: %j', (fields) => {
    expect(isPasswordRecipe({ ...recipe, ...fields })).toBe(false);
  });
});

describe('backup restore', () => {
  const version = RECIPE_SCHEMA_VERSION;

  it('keeps the first copy of each id and counts only malformed entries as rejected', () => {
    const other = { ...recipe, id: 'work' };
    const data = [recipe, null, { ...recipe, counter: 2 }, {}, other];
    expect(parseBackupDocument({ version, timestamp: 123, data })).toEqual({
      version, timestamp: 123, recipes: [recipe, other], rejected: 2,
    });
  });

  it('allows empty local storage but refuses a backup with no usable recipes', () => {
    expect(parseRecipeArray([], { allowEmpty: true })).toEqual({ recipes: [], rejected: 0 });
    expect(() => parseBackupDocument({ version, data: [] })).toThrow(ValidationError);
    expect(() => parseBackupDocument({ version, data: [null] })).toThrow(ValidationError);
  });

  it.each([null, [], { data: [recipe] }, { version: version + 1, data: [recipe] },
    { version, data: 'invalid' }])('rejects invalid documents: %j', (input) => {
    expect(() => parseBackupDocument(input)).toThrow(ValidationError);
  });
});

it('requires every profile to have a name and finite creation time', () => {
  const profile = { id: 'home', name: 'Home', created: 123 };
  expect(isUserProfileArray([profile])).toBe(true);
  expect(isUserProfileArray([profile, { ...profile, name: ' ' }])).toBe(false);
  expect(isUserProfileArray([{ ...profile, created: Infinity }])).toBe(false);
});
