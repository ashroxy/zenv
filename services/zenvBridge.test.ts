// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { IssuePassInput, ZenvCoreBridge } from './zenvBridge';
import { coreVerifyReceiptLog, type AttenuatedLease, type SignedEvent } from './zenvCoreWasm';

/**
 * The bridge on the real WASM core, so passes and receipts are really signed
 * and checked. Only the clock is fake.
 */
const NOW = 1_800_000_000;
const KEY = 'correct horse battery staple';
const OTHER_KEY = 'another master key';

const input = (changes: Partial<IssuePassInput> = {}): IssuePassInput => ({
  mode: 'oneshot',
  audience: 'bastion.internal',
  principal: 'deploy',
  command: 'git-receive-pack',
  argsCanonical: '/srv/repo',
  ttlSecs: 600,
  readOnly: false,
  allowedScope: '',
  ...changes,
});

const setSeconds = (seconds: number) => vi.setSystemTime(seconds * 1000);

/** What the receipts say, oldest first: `AuthorizeDevice`, `LeaseIssued`... */
const kinds = (events: SignedEvent[]) => events.map((e) => Object.keys(e.payload as object)[0]);

describe('zenvBridge', () => {
  let bridge: ZenvCoreBridge;

  beforeEach(async () => {
    vi.useFakeTimers({ toFake: ['Date'], now: NOW * 1000 });
    // The key, the epoch and the receipts belong to the module, not to the
    // object that createZenvBridge returns.
    vi.resetModules();
    bridge = (await import('./zenvBridge')).createZenvBridge();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  describe('locked', () => {
    it('signs no pass without a Master Key', async () => {
      expect(bridge.isUnlocked()).toBe(false);
      await expect(bridge.issuePass(input())).rejects.toThrow(/Enter your Master Key/);

      bridge.setMasterKey('   ');
      expect(bridge.isUnlocked()).toBe(false);
      await expect(bridge.issuePass(input())).rejects.toThrow(/Enter your Master Key/);
      expect(bridge.getReceiptEvents()).toEqual([]);
    });

    it('still revokes, but has no key to sign a receipt with', async () => {
      await expect(bridge.revokeEpoch('lost laptop')).resolves.toEqual({ newEpoch: 2, receiptEventIdHex: null });
      expect(bridge.getEpoch()).toBe(2);
      expect(bridge.getReceiptEvents()).toEqual([]);
    });

    it('forgets the key and the receipts on lock()', async () => {
      bridge.setMasterKey(KEY);
      await bridge.issuePass(input());
      expect(bridge.isUnlocked()).toBe(true);
      expect(bridge.getReceiptEvents()).not.toEqual([]);

      await bridge.lock();

      expect(bridge.isUnlocked()).toBe(false);
      expect(bridge.getReceiptEvents()).toEqual([]);
      await expect(bridge.issuePass(input())).rejects.toThrow(/Enter your Master Key/);
    });
  });

  describe('issuePass', () => {
    beforeEach(() => bridge.setMasterKey(KEY));

    it('returns a pass that verifies, and signs a receipt for it', async () => {
      const pass = await bridge.issuePass(input());

      expect(pass.authorityEpoch).toBe(1);
      expect(pass.expiresAt).toBe(NOW + 600);
      expect(pass.chain.links).toEqual([]);
      expect(JSON.parse(pass.chainJson)).toEqual(pass.chain);
      expect(JSON.parse(pass.compactChainJson)).toEqual(pass.chain);
      expect(pass.planHashHex).toBe(
        await bridge.computePlanHash('bastion.internal', 'deploy', 'git-receive-pack', '/srv/repo'),
      );
      await expect(bridge.verifyChain(pass.chain, pass.planHashHex)).resolves.toEqual({
        valid: true,
        depth: 0,
        readOnly: false,
      });

      const receipts = bridge.getReceiptEvents();
      expect(kinds(receipts)).toEqual(['AuthorizeDevice', 'LeaseIssued']);
      expect(pass.receiptEventIdHex).toBe(Buffer.from(receipts[1]?.id ?? []).toString('hex'));
    });

    it('puts read only into a caveat that nobody can take out again', async () => {
      const pass = await bridge.issuePass(input({ readOnly: true }));

      expect(pass.chain.links.map((link) => link.caveat)).toEqual([
        {
          allowed_audience: 'bastion.internal',
          allowed_command_prefix: 'git-receive-pack',
          plan_hash_hex: pass.planHashHex,
          read_only: true,
          max_expires_at: pass.expiresAt,
          max_delegation_depth: 1,
        },
      ]);
      await expect(bridge.verifyChain(pass.chain, pass.planHashHex)).resolves.toEqual({
        valid: true,
        depth: 1,
        readOnly: true,
      });
      expect(kinds(bridge.getReceiptEvents())).toEqual(['AuthorizeDevice', 'LeaseIssued', 'LeaseAttenuated']);

      const widened = JSON.parse(pass.chainJson) as AttenuatedLease;
      const link = widened.links[0];
      if (!link) throw new Error('Expected a link');
      link.caveat.read_only = false;
      await expect(bridge.verifyChain(widened)).rejects.toThrow();
    });

    it('is good for its own plan only', async () => {
      const pass = await bridge.issuePass(input());
      const other = await bridge.computePlanHash('bastion.internal', 'deploy', 'git-receive-pack', '/srv/other');
      await expect(bridge.verifyChain(pass.chain, other)).rejects.toThrow();
    });

    it('ends when its time is up', async () => {
      const pass = await bridge.issuePass(input({ ttlSecs: 60 }));

      setSeconds(NOW + 59);
      await expect(bridge.verifyChain(pass.chain)).resolves.toMatchObject({ valid: true });
      setSeconds(NOW + 60);
      await expect(bridge.verifyChain(pass.chain)).rejects.toThrow(/expired/i);
    });
  });

  describe('revokeEpoch', () => {
    it('ends every earlier pass, and the next one gets the new epoch', async () => {
      bridge.setMasterKey(KEY);
      const before = await bridge.issuePass(input());

      const revoked = await bridge.revokeEpoch('routine rotation');

      expect(revoked.newEpoch).toBe(2);
      expect(bridge.getEpoch()).toBe(2);
      const last = bridge.getReceiptEvents().at(-1);
      expect(last?.payload).toEqual({
        EpochBumped: { authority_scope: 'zenv-commit', new_epoch: 2, reason: 'routine rotation' },
      });
      expect(revoked.receiptEventIdHex).toBe(Buffer.from(last?.id ?? []).toString('hex'));

      await expect(bridge.verifyChain(before.chain)).rejects.toThrow(/revoked/i);
      const after = await bridge.issuePass(input());
      expect(after.authorityEpoch).toBe(2);
      await expect(bridge.verifyChain(after.chain)).resolves.toMatchObject({ valid: true });
    });
  });

  describe('another Master Key', () => {
    it('starts a new receipt log, and the same key keeps it', async () => {
      bridge.setMasterKey(KEY);
      await bridge.issuePass(input());
      const receipts = bridge.getReceiptEvents();

      bridge.setMasterKey(`  ${KEY} `);
      expect(bridge.getReceiptEvents()).toEqual(receipts);

      bridge.setMasterKey(OTHER_KEY);
      expect(bridge.getReceiptEvents()).toEqual([]);
      await bridge.issuePass(input());
      expect(bridge.getReceiptEvents()[0]?.author).not.toEqual(receipts[0]?.author);
    });

    it('never gets a receipt for a pass that the key before it was still signing', async () => {
      // The key changes a little later each time, until the pass is ready first.
      const outcomes = new Set<string>();
      for (let turns = 0; turns <= 40; turns += 2) {
        bridge.setMasterKey(KEY);
        const signing = bridge.issuePass(input({ readOnly: true })).then(
          (pass) => (pass.receiptEventIdHex ? 'signed' : 'signed without a receipt'),
          (err: Error) => err.message,
        );
        for (let i = 0; i < turns; i += 1) await Promise.resolve();
        bridge.setMasterKey(OTHER_KEY);

        outcomes.add(await signing);
        expect(bridge.getReceiptEvents(), `changed after ${turns} turns`).toEqual([]);
      }
      expect([...outcomes]).toEqual([expect.stringMatching(/Master Key changed/), 'signed']);

      const pass = await bridge.issuePass(input());
      const receipts = bridge.getReceiptEvents();
      expect(kinds(receipts)).toEqual(['AuthorizeDevice', 'LeaseIssued']);
      expect(receipts[1]?.payload).toEqual({ LeaseIssued: { lease: pass.chain.root } });
      await expect(bridge.verifyReceiptLog()).resolves.toMatchObject({ valid: true, count: 2 });
    });

    it('locking in the middle stops the pass too', async () => {
      bridge.setMasterKey(KEY);
      const signing = expect(bridge.issuePass(input())).rejects.toThrow(/Master Key changed/);
      await bridge.lock();
      await signing;
      expect(bridge.getReceiptEvents()).toEqual([]);
    });
  });

  describe('verifyReceiptLog', () => {
    beforeEach(async () => {
      bridge.setMasterKey(KEY);
      await bridge.issuePass(input({ readOnly: true }));
      await bridge.revokeEpoch('routine rotation');
    });

    it('accepts the log as it was written, also from the export', async () => {
      const log = await bridge.verifyReceiptLog();
      expect(log).toMatchObject({ valid: true, count: 4 });
      const events = JSON.parse(bridge.getReceiptJson()) as SignedEvent[];
      await expect(coreVerifyReceiptLog({ events })).resolves.toEqual(log);
    });

    it.each<[string, (events: SignedEvent[]) => void]>([
      ['a changed reason', (events) => Object.assign((events[3]?.payload as { EpochBumped: object }).EpochBumped, { reason: 'nothing' })],
      ['a changed order', (events) => Object.assign(events[2] ?? {}, { lamport: 9 })],
      ['a receipt that was taken out', (events) => events.splice(1, 1)],
    ])('finds %s', async (_, change) => {
      const events = JSON.parse(bridge.getReceiptJson()) as SignedEvent[];
      change(events);
      await expect(coreVerifyReceiptLog({ events })).rejects.toThrow();
    });

    it('finds a change in the log that the bridge holds', async () => {
      Object.assign(bridge.getReceiptEvents()[1] ?? {}, { lamport: 9 });
      await expect(bridge.verifyReceiptLog()).rejects.toThrow();
    });
  });
});
