// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2025 ashroxy
import type React from 'react';
import { useCallback, useEffect, useRef, useState } from 'react';
import type { PasswordRecipe, TabView, UserProfile } from './types';
import {
  getStoredRecipes,
  saveRecipes,
  getUsers,
  addUser,
  deleteUser,
  unlockStorage,
  lockStorage,
  wipeRecipes,
} from './services/storageService';
import { identityKey, isDuplicateOf } from './services/passwordGenerator';
import { clearClipboard } from './services/clipboard';

import Vault from './components/Vault';
import Generator from './components/Generator';
import SettingsPage from './components/Settings';
import Manual from './components/Manual';
import EditAccountModal from './components/EditAccountModal';
import Intro from './components/Intro';
import Authority from './components/Authority';
import UserSelect from './components/UserSelect';
import ErrorBoundary from './components/ErrorBoundary';
import { Shield, Key, Settings as SettingsIcon, BookOpen, EyeOff, Terminal, Lock } from './components/Icons';
import { useAutoLock } from './hooks/useAutoLock';
import {
  coreAppendReceiptEvent,
  coreIssueLease,
  coreLockSession,
  type SignedEvent,
  type VerifyReceiptLogResult,
} from './services/zenvCoreWasm';

const THEME_STORAGE_KEY = 'zenv_theme';

function toHex(bytes: number[]): string {
  return bytes.map((b) => b.toString(16).padStart(2, '0')).join('');
}

const NAV_ITEMS: Array<{ id: TabView; icon: typeof Terminal; label: string }> = [
  { id: 'authority', icon: Terminal, label: 'Auth' },
  { id: 'vault', icon: Shield, label: 'Vault' },
  { id: 'generator', icon: Key, label: 'Gen' },
  { id: 'manual', icon: BookOpen, label: 'Guide' },
  { id: 'settings', icon: SettingsIcon, label: 'Settings' },
];

/** Debounce before deriving a key from the master-key field, so a fast typist
 *  triggers one PBKDF2 run instead of one per keystroke. */
const UNLOCK_DEBOUNCE_MS = 250;

const App: React.FC = () => {
  const [showIntro, setShowIntro] = useState(true);
  const [currentUser, setCurrentUser] = useState<UserProfile | null>(null);
  const [allUsers, setAllUsers] = useState<UserProfile[]>([]);

  const [activeTab, setActiveTab] = useState<TabView>('authority');
  const [recipes, setRecipes] = useState<PasswordRecipe[]>([]);
  const [masterKey, setMasterKey] = useState('');
  const [isModalOpen, setIsModalOpen] = useState(false);
  const [editingRecipe, setEditingRecipe] = useState<PasswordRecipe | null>(null);
  const [vaultError, setVaultError] = useState<string | null>(null);
  const [receiptEvents, setReceiptEvents] = useState<SignedEvent[]>([]);
  const [verifiedInfo, setVerifiedInfo] = useState<VerifyReceiptLogResult | null>(null);
  const receiptEventsRef = useRef<SignedEvent[]>([]);
  const recordQueueRef = useRef<Promise<void>>(Promise.resolve());
  const sessionGenerationRef = useRef(0);


  /**
   * Guards against a stale async load overwriting newer state.
   *
   * The previous version had two effects that both wrote recipes: one on
   * profile change, one on every recipe change. Switching profiles fast enough
   * let the first profile's load resolve after the second, showing one
   * profile's secrets under another's name.
   */
  const loadToken = useRef(0);
  const profileId = currentUser?.id ?? null;

  /**
   * The profile whose recipes are currently in `recipes` and safe to persist.
   *
   * This must be set only when a load for `profileId` has *completed*. Setting
   * it in an effect keyed on `profileId` (as before) ran in the same commit as
   * the load effect, so the save effect below passed its guard while `recipes`
   * still held the PREVIOUS profile's array and wrote that array into the new
   * profile's slot.
   */
  const loadedFor = useRef<string | null>(null);
  /** Set when the last load failed because the vault is locked/undecryptable. */
  const needsUnlock = useRef(false);
  /** Bumped to re-open the vault after a successful unlock. */
  const [reloadToken, setReloadToken] = useState(0);
  const previousProfileId = useRef<string | null>(null);
  useEffect(() => {
    try {
      const saved = localStorage.getItem(THEME_STORAGE_KEY);
      document.documentElement.classList.toggle('dark', saved !== 'light');
    } catch {
      document.documentElement.classList.add('dark');
    }
    setAllUsers(getUsers());
  }, []);

  // Reset session state when the profile really changes. Deliberately separate
  // from the load effect so that a plain reload (after unlock) does not wipe
  // the master key the user just typed.
  useEffect(() => {
    if (previousProfileId.current === profileId) return;
    previousProfileId.current = profileId;
    sessionGenerationRef.current += 1;
    lockStorage();
    void coreLockSession().catch(() => {});
    loadedFor.current = null;
    needsUnlock.current = false;
    setMasterKey('');
    setRecipes([]);
    setActiveTab('authority');
    setVaultError(null);
    receiptEventsRef.current = [];
    setReceiptEvents([]);
    setVerifiedInfo(null);
  }, [profileId]);
  useEffect(() => {
    const token = ++loadToken.current;
    let cancelled = false;

    if (!profileId) return;

    void (async () => {
      try {
        const loaded = await getStoredRecipes(profileId);
        if (cancelled || token !== loadToken.current) return;
        // Only now is the vault open: publishing the id to the save gate and
        // the array together keeps the next persist effect a no-op rewrite.
        loadedFor.current = profileId;
        needsUnlock.current = false;
        setVaultError(null);
        setRecipes(loaded);
      } catch (err) {
        if (cancelled || token !== loadToken.current) return;
        const message = err instanceof Error ? err.message : 'Could not open this vault.';
        // A decryption failure must be visible, never an empty vault.
        needsUnlock.current = /locked|cannot be decrypted|master key/i.test(message);
        loadedFor.current = null;
        setVaultError(message);
      }
    })();

    return () => { cancelled = true; };
  }, [profileId, reloadToken]);

  // Persist on change, but only once a load has completed. Writing the empty
  // initial state would have wiped a vault whose recipes were still loading.
  useEffect(() => {
    if (!profileId) return;
    if (loadedFor.current !== profileId) return;
    void saveRecipes(profileId, recipes);
  }, [recipes, profileId]);

  // Install the at-rest key whenever the master key changes, and re-open the
  // vault once it is actually installed.
  useEffect(() => {
    if (!profileId || !masterKey) {
      lockStorage();
      return;
    }

    let cancelled = false;
    const timer = window.setTimeout(() => {
      void unlockStorage(masterKey)
        .then(() => {
          if (cancelled) return;
          // The vault could not be read without a key (or was just locked), so
          // this unlock is what makes it readable again.
          if (needsUnlock.current) setReloadToken((n) => n + 1);
        })
        .catch((err: unknown) => {
          if (cancelled) return;
          // A rejected derivation (e.g. below the entropy floor) must surface,
          // not vanish as an unhandled rejection.
          setVaultError(err instanceof Error ? err.message : 'That master key was rejected.');
        });
    }, UNLOCK_DEBOUNCE_MS);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [masterKey, profileId]);
  const handleCreateUser = (name: string) => {
    const newUser = addUser(name);
    setAllUsers(prev => [...prev, newUser]);
    setCurrentUser(newUser); // Auto login
  };

  const handleDeleteUser = (id: string) => {
    deleteUser(id);
    setAllUsers(prev => prev.filter(u => u.id !== id));
    if (currentUser?.id === id) {
      setCurrentUser(null);
    }
  };

  const handleSwitchUser = () => {
      setMasterKey('');
      setCurrentUser(null);
      setActiveTab('authority');
  };

  // Lock: drop the key, the at-rest key, and every plaintext in child state.
  const lock = useCallback(() => {
    sessionGenerationRef.current += 1;
    setMasterKey('');
    lockStorage();
    void coreLockSession().catch(() => {});
    void clearClipboard();
    setRecipes([]); // re-read on next unlock
    receiptEventsRef.current = [];
    setReceiptEvents([]);
    setVerifiedInfo(null);
    loadedFor.current = null;
    // The vault is now genuinely unreadable, so the next successful unlock must
    // trigger a reload. Without this the emptied vault stayed empty forever.
    needsUnlock.current = true;
  }, []);

  const handleRecordEvent = useCallback(
    (payload: Record<string, unknown>) => {
      if (!masterKey) return Promise.resolve();
      const gen = sessionGenerationRef.current;
      const task = recordQueueRef.current.then(async () => {
        if (gen !== sessionGenerationRef.current) return;
        let working = receiptEventsRef.current;
        if (working.length === 0) {
          const bootstrapLease = await coreIssueLease({
            master_secret: masterKey,
            authority_scope: 'zenv-web-authority',
            authority_epoch: 1,
            audience: 'genesis',
            scope: 'authority',
            ttl_secs: 60,
            now_unix: Math.floor(Date.now() / 1000),
          });
          const authorityPublicKey = (
            bootstrapLease.lease as { authority_public_key?: number[] }
          )?.authority_public_key;
          if (!Array.isArray(authorityPublicKey) || authorityPublicKey.length !== 32) {
            throw new Error('Failed to derive authority genesis public key.');
          }
          const genesis = await coreAppendReceiptEvent({
            master_secret: masterKey,
            device_label: 'zenv-web-authority',
            parents_hex: [],
            lamport: 1,
            payload: {
              AuthorizeDevice: {
                device: authorityPublicKey,
                label: 'zenv-web-authority',
              },
            },
          });
          working = [genesis.event];
        }

        const head = working[working.length - 1];
        const res = await coreAppendReceiptEvent({
          master_secret: masterKey,
          device_label: 'zenv-web-authority',
          parents_hex: head ? [toHex(head.id)] : [],
          lamport: working.length + 1,
          payload,
        });
        if (gen !== sessionGenerationRef.current) return;
        const next = [...working, res.event];
        receiptEventsRef.current = next;
        setReceiptEvents(next);
        setVerifiedInfo(null);
      });
      recordQueueRef.current = task.catch((err: unknown) => {
        if (gen === sessionGenerationRef.current) {
          setVaultError(err instanceof Error ? err.message : 'Failed to append receipt event.');
        }
      });
      return recordQueueRef.current;
    },
    [masterKey],
  );

  const handleImportEvents = useCallback((events: SignedEvent[], result: VerifyReceiptLogResult) => {
    receiptEventsRef.current = events;
    setReceiptEvents(events);
    setVerifiedInfo(result);
  }, []);

  const { isPrivacyActive, dismissPrivacy } = useAutoLock({
    masterKey,
    showIntro,
    setShowIntro,
    onLock: lock,
  });

  const handleAddAccount = (recipe: PasswordRecipe) => {
    if (editingRecipe) {
      setRecipes(prev => prev.map(r => r.id === recipe.id ? recipe : r));
    } else {
      setRecipes(prev => [...prev, recipe]);
    }
  };

  const handleSaveFromGenerator = (recipe: PasswordRecipe) => {
    // Identity duplicates were only checked in the edit modal, so saving the
    // same service+username twice from the Generator produced two entries that
    // the dedupe logic could never merge.
    const clash = isDuplicateOf(recipe, recipes);
    if (clash) {
      setVaultError(
        `${recipe.serviceName} / ${recipe.username} already exists as entry ${clash.counter}. ` +
          'Edit that entry instead of adding a second one.',
      );
      setIsModalOpen(true);
      setEditingRecipe(clash);
      return;
    }
    setRecipes(prev => [...prev, recipe]);
    setActiveTab('vault');
  };

  const handleDeleteAccount = (id: string) => {
    setRecipes(prev => prev.filter(r => r.id !== id));
  };

  const handleWipe = async () => {
    if (!profileId) return;
    await wipeRecipes(profileId);
    setRecipes([]);
    lock();
  };

  const handleImport = (incoming: PasswordRecipe[], rejected: number) => {
    let identitySkipped = 0;
    setRecipes(prev => {
      // Merge by id: importing a backup must not silently drop local entries
      // and must not resurrect entries the user just deleted.
      const byId = new Map(prev.map(r => [r.id, r]));
      for (const r of incoming) byId.set(r.id, r);

      // A backup from another device can carry a different id for the same
      // service+username, so id-merging alone reintroduces identity duplicates.
      // First entry per identity wins; the later one is reported, not dropped
      // silently.
      const seen = new Set<string>();
      const merged: PasswordRecipe[] = [];
      for (const r of byId.values()) {
        const key = identityKey(r.serviceName, r.username);
        if (seen.has(key)) {
          identitySkipped++;
          continue;
        }
        seen.add(key);
        merged.push(r);
      }
      return merged;
    });

    if (identitySkipped > 0) {
      setVaultError(
        `Imported ${incoming.length - identitySkipped} new entries; ` +
          `${identitySkipped} duplicate ${identitySkipped === 1 ? 'entry was' : 'entries were'} ` +
          'skipped because that service and username already exist.',
      );
    } else if (rejected > 0) {
      setVaultError(`Imported with ${rejected} invalid ${rejected === 1 ? 'entry' : 'entries'} skipped.`);
    }
  };

  return (
    <div className="h-full w-full flex flex-col md:flex-row bg-[var(--bg-canvas)] text-[var(--text-primary)] overflow-hidden relative pt-safe">
      {showIntro && <Intro onComplete={() => setShowIntro(false)} />}
      {isPrivacyActive && !showIntro && (
          <div
            className="fixed inset-0 z-[100] bg-[var(--bg-canvas)] flex flex-col items-center justify-center text-center p-8 animate-fade-in cursor-pointer"
            onClick={dismissPrivacy}
          >
              <div className="p-6 surface-card mb-6">
                  <EyeOff size={40} className="text-[var(--text-primary)]" />
              </div>
              <h2 className="text-2xl font-bold text-[var(--text-primary)] mb-2 tracking-tight">Locked</h2>
              <p className="text-[var(--text-secondary)] text-sm">Tap to resume session</p>
          </div>
      )}
      {currentUser && !showIntro && (
        <aside
          aria-label="Primary navigation"
          className={`hidden md:flex md:w-[220px] md:shrink-0 md:flex-col border-r border-[var(--border-default)] bg-[var(--bg-surface)] p-4 justify-between transition-opacity duration-150 ${
            isPrivacyActive ? 'opacity-0 pointer-events-none' : 'opacity-100'
          }`}
        >
          <div className="space-y-6">
            <div className="px-2 pt-2">
              <div className="text-lg font-bold tracking-tight text-[var(--text-primary)]">ZenV</div>
              <p className="text-xs text-[var(--text-muted)] truncate mt-0.5">{currentUser.name}</p>
            </div>
            <nav className="space-y-1">
              {NAV_ITEMS.map((item) => {
                const active = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setActiveTab(item.id)}
                    aria-current={active ? 'page' : undefined}
                    className={`w-full flex items-center gap-3 px-3 h-10 text-sm font-medium rounded-[var(--radius-md)] ${
                      active
                        ? 'btn-primary'
                        : 'btn-ghost text-[var(--text-secondary)] justify-start'
                    }`}
                  >
                    <item.icon size={17} strokeWidth={active ? 2.25 : 1.75} />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
          </div>
          <div className="inset-well px-3 py-2.5 flex items-center gap-2 text-[11px] font-mono text-[var(--text-secondary)]">
            <Lock size={13} className="shrink-0 text-[var(--text-muted)]" />
            <span className="truncate">Offline &middot; No INTERNET</span>
          </div>
        </aside>
      )}
      <main className={`flex-1 overflow-hidden relative z-10 transition-opacity duration-150 ${isPrivacyActive ? 'opacity-0' : 'opacity-100'}`}>
        <div className="h-full w-full md:max-w-5xl md:mx-auto">
        {!currentUser && !showIntro ? (
            <UserSelect
                users={allUsers}
                onSelect={setCurrentUser}
                onCreate={handleCreateUser}
                onDelete={handleDeleteUser}
            />
        ) : currentUser ? (
            <>
                {vaultError && (
                  <div role="alert" className="mx-4 sm:mx-6 mt-4 surface-card border-[var(--status-danger-border)] px-4 py-3 text-sm text-[var(--status-danger-text)] flex items-start gap-2">
                    <span className="flex-1">{vaultError}</span>
                    <button onClick={() => setVaultError(null)} className="opacity-75 hover:opacity-100 transition-opacity duration-150" aria-label="Dismiss">&times;</button>
                  </div>
                )}
                {activeTab === 'vault' && (
                <ErrorBoundary>
                  <Vault
                    recipes={recipes}
                    onAdd={() => { setEditingRecipe(null); setIsModalOpen(true); }}
                    onEdit={(r) => { setEditingRecipe(r); setIsModalOpen(true); }}
                    onDelete={handleDeleteAccount}
                    masterKey={masterKey}
                    setMasterKey={setMasterKey}
                    userProfile={currentUser}
                  />
                </ErrorBoundary>
                )}
                {activeTab === 'generator' && (
                <ErrorBoundary>
                  <Generator
                    masterKey={masterKey}
                    setMasterKey={setMasterKey}
                    userProfile={currentUser}
                    onSaveToVault={handleSaveFromGenerator}
                  />
                </ErrorBoundary>
                )}
                {activeTab === 'authority' && (
                <ErrorBoundary>
                  <Authority
                    masterKey={masterKey}
                    setMasterKey={setMasterKey}
                    recipes={recipes}
                    profileId={currentUser.id}
                    receiptEvents={receiptEvents}
                    verifiedInfo={verifiedInfo}
                    onRecordEvent={handleRecordEvent}
                    onVerified={setVerifiedInfo}
                    onImportEvents={handleImportEvents}
                  />
                </ErrorBoundary>
                )}
                {activeTab === 'manual' && <Manual />}
                {activeTab === 'settings' && (
                <ErrorBoundary>
                  <SettingsPage
                    recipes={recipes}
                    onImport={handleImport}
                    onWipe={handleWipe}
                    onLock={lock}
                    onSwitchUser={handleSwitchUser}
                    currentUser={currentUser}
                  />
                </ErrorBoundary>
                )}
            </>
        ) : null}
        </div>
      </main>
      {currentUser && !showIntro && (
        <div className={`md:hidden fixed bottom-0 left-0 right-0 z-50 px-4 pt-3 pb-[calc(1rem+env(safe-area-inset-bottom))] transition-[transform,opacity] duration-150 ${isPrivacyActive ? 'translate-y-full opacity-0' : 'translate-y-0 opacity-100'}`}>
            <nav className="mx-auto max-w-md glass-dock rounded-[var(--radius-lg)] flex justify-between items-center gap-1 p-1.5">
                {NAV_ITEMS.map((item) => {
                    const active = activeTab === item.id;
                    return (
                        <button
                            key={item.id}
                            onClick={() => setActiveTab(item.id)}
                            aria-current={active ? 'page' : undefined}
                            className={`flex-1 flex flex-col items-center justify-center gap-1 py-2 ${
                                active
                                ? 'btn-primary'
                                : 'btn-secondary border-transparent shadow-none bg-transparent text-[var(--text-muted)]'
                            }`}
                        >
                        <item.icon size={18} strokeWidth={active ? 2.25 : 1.75} />
                        <span className="text-[11px] font-medium tracking-tight">{item.label}</span>
                        </button>
                    );
                })}
            </nav>
        </div>
      )}
      {currentUser && (
          <EditAccountModal
            isOpen={isModalOpen}
            onClose={() => setIsModalOpen(false)}
            onSave={handleAddAccount}
            initialData={editingRecipe}
            existingRecipes={recipes}
            profileId={currentUser.id}
            masterKey={masterKey}
          />
      )}
    </div>
  );
};

export default App;
