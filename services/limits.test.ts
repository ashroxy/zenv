// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2025 ashroxy
import { describe, expect, it } from 'vitest';

import {
  CLIPBOARD_CLEAR_TIMEOUT_MS,
  MAX_BACKUP_BYTES,
  MAX_COUNTER,
  MAX_NOTES_LENGTH,
  MAX_PASSWORD_LENGTH,
  MAX_PROFILE_NAME,
  MAX_SERVICE_NAME,
  MAX_USERNAME,
  MIN_MASTER_KEY_BITS,
  MIN_PASSWORD_LENGTH,
} from './limits';

describe('validation limits', () => {
  it('keeps password and counter limits ordered', () => {
    expect(MIN_PASSWORD_LENGTH).toBeGreaterThan(0);
    expect(MAX_PASSWORD_LENGTH).toBeGreaterThanOrEqual(MIN_PASSWORD_LENGTH);
    expect(MAX_COUNTER).toBeGreaterThan(0);
  });

  it('exposes the documented field limits', () => {
    expect(MAX_PROFILE_NAME).toBe(64);
    expect(MAX_SERVICE_NAME).toBe(512);
    expect(MAX_USERNAME).toBe(512);
    expect(MAX_NOTES_LENGTH).toBe(10_000);
  });

  it('keeps backup and security limits positive', () => {
    expect(MAX_BACKUP_BYTES).toBe(5 * 1024 * 1024);
    expect(MIN_MASTER_KEY_BITS).toBe(64);
    expect(CLIPBOARD_CLEAR_TIMEOUT_MS).toBe(60_000);
  });
});
