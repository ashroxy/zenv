// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2025 ashroxy
import type React from 'react';
import { useCallback, useEffect, useRef, useState } from 'react';
import type { PasswordRecipe, UserProfile } from '../types';
import { Plus, Search, Copy, Eye, EyeOff, Shield, Trash2, Key } from './Icons';
import { deriveForRecipe, needsDerivationUpgrade } from '../services/passwordGenerator';
import { copySecret } from '../services/clipboard';

interface VaultProps {
  recipes: PasswordRecipe[];
  onAdd: () => void;
  onDelete: (id: string) => void;
  onEdit: (recipe: PasswordRecipe) => void;
  masterKey: string;
  setMasterKey?: (key: string) => void;
  userProfile: UserProfile;
}

/** How long a revealed password stays on screen before it is hidden again. */
const REVEAL_TIMEOUT_MS = 30_000;

const Vault: React.FC<VaultProps> = ({ recipes, onAdd, onDelete, onEdit, masterKey, setMasterKey, userProfile }) => {
  const searchInput = useRef<HTMLInputElement>(null);
  const [search, setSearch] = useState('');
  const [quickKey, setQuickKey] = useState('');
  const [showQuickKey, setShowQuickKey] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [revealedPasswords, setRevealedPasswords] = useState<Record<string, string>>({});
  const [message, setMessage] = useState<string | null>(null);

  // Timers are refs so a pending timeout survives re-render but is always
  // cancellable; leaving them in component state caused "setState on an
  // unmounted component" warnings and, worse, a stale timer could re-hide a
  // password that had just been re-revealed.
  const timers = useRef<Set<number>>(new Set());

  const later = useCallback((fn: () => void, ms: number): void => {
    const id = window.setTimeout(() => {
      timers.current.delete(id);
      fn();
    }, ms);
    timers.current.add(id);
  }, []);

  const cancelAll = useCallback((): void => {
    for (const id of timers.current) window.clearTimeout(id);
    timers.current.clear();
  }, []);

  const showMessage = useCallback((msg: string): void => {
    setMessage(msg);
    later(() => setMessage(null), 2500);
  }, [later]);

  // SECURITY: plaintext passwords must not outlive the session that revealed
  // them. The original code left every revealed password in component state
  // forever, so they survived profile switch, auto-lock and lock-screen.
  useEffect(() => {
    setRevealedPasswords({});
    cancelAll();
  }, [userProfile.id, masterKey, cancelAll]);

  // Cancel pending timers on unmount and whenever the vault is torn down.
  useEffect(() => cancelAll, [cancelAll]);

  useEffect(() => {
    const focusSearch = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.isComposing || event.altKey || event.shiftKey) return;
      if (!(event.ctrlKey || event.metaKey) || event.key.toLowerCase() !== 'k') return;

      event.preventDefault();
      searchInput.current?.focus();
    };

    window.addEventListener('keydown', focusSearch);
    return () => window.removeEventListener('keydown', focusSearch);
  }, []);

  const trimmedSearch = search.trim().toLowerCase();
  const filtered = recipes.filter(r =>
    r.serviceName.toLowerCase().includes(trimmedSearch) ||
    r.username.toLowerCase().includes(trimmedSearch)
  );

  // Read through a local so TypeScript can narrow `undefined` away. The previous
  // inline `recipes[0] as PasswordRecipe` silenced the compiler while still
  // passing `undefined` at runtime, which threw on the empty vault rendered
  // right after a profile switch or a lock.
  const firstRecipe: PasswordRecipe | undefined = recipes[0];

  const derive = useCallback(
    async (recipe: PasswordRecipe): Promise<string> =>
      deriveForRecipe(recipe, masterKey, userProfile.id),
    [masterKey, userProfile.id],
  );

  const handleCopy = async (e: React.MouseEvent, recipe: PasswordRecipe) => {
    e.stopPropagation();
    if (!masterKey) return showMessage('Unlock Required: Enter Master Key in Generator');

    try {
      const pwd = await derive(recipe);
      await copySecret(pwd);
      if (navigator.vibrate) navigator.vibrate(10);
      setCopiedId(recipe.id);
      later(() => setCopiedId(null), 2000);
    } catch (err) {
      showMessage(err instanceof Error ? err.message : 'Could not copy password');
    }
  };

  const handleReveal = async (e: React.MouseEvent, recipe: PasswordRecipe) => {
    e.stopPropagation();
    if (revealedPasswords[recipe.id]) {
      setRevealedPasswords(prev => {
        const next = { ...prev };
        delete next[recipe.id];
        return next;
      });
      return;
    }

    if (!masterKey) return showMessage('Unlock Required: Enter Master Key in Generator');

    try {
      const pwd = await derive(recipe);
      setRevealedPasswords(prev => ({ ...prev, [recipe.id]: pwd }));
      // Auto-hide: an unattended unlocked screen should not keep plaintext
      // visible indefinitely.
      later(() => {
        setRevealedPasswords(prev => {
          const next = { ...prev };
          delete next[recipe.id];
          return next;
        });
      }, REVEAL_TIMEOUT_MS);
    } catch (err) {
      showMessage(err instanceof Error ? err.message : 'Could not reveal password');
    }
  };

  const handleDelete = (e: React.MouseEvent, recipe: PasswordRecipe) => {
    e.stopPropagation();
    setRevealedPasswords(prev => {
      const next = { ...prev };
      delete next[recipe.id];
      return next;
    });
    onDelete(recipe.id);
  };

  // Generate a deterministic accent swatch based on the service name
  const getAvatarStyle = (name: string) => {
    let hash = 0;
    for (let i = 0; i < name.length; i++) hash = name.charCodeAt(i) + ((hash << 5) - hash);
    const h1 = Math.abs(hash % 360);
    const h2 = (h1 + 36) % 360;
    return {
      background: `linear-gradient(135deg, hsl(${h1}, 62%, 44%), hsl(${h2}, 70%, 36%))`,
    };
  };

  const getInitials = (name: string) => name.substring(0, 2).toUpperCase();

  return (
    <div className="flex flex-col h-full font-sans">
      {message && (
          <div role="status" className="fixed top-8 left-1/2 -translate-x-1/2 z-50 px-4 py-2 glass-sheet rounded-[var(--radius-md)] animate-fade-in">
              <span className="text-sm text-[var(--text-primary)]">{message}</span>
          </div>
      )}
      <div className="px-6 pt-8 pb-4 sticky top-0 z-20 bg-[var(--bg-canvas)] border-b border-[var(--border-default)]">
        <div className="flex justify-between items-start mb-5">
            <div>
                <h1 className="text-3xl font-bold tracking-tight text-[var(--text-primary)] mb-1">
                    {userProfile.name}&apos;s <span className="text-[var(--text-muted)]">Vault</span>
                </h1>
                <p className="text-sm text-[var(--text-secondary)] font-medium tabular-nums">
                    {recipes.length} Secure Items
                    {firstRecipe !== undefined && needsDerivationUpgrade(firstRecipe) && (
                        <span className="ml-2 inline-flex items-center px-1.5 py-0.5 text-xs font-medium bg-[var(--status-warning-bg)] border border-[var(--status-warning-border)] text-[var(--status-warning-text)] rounded-[var(--radius-sm)]">
                            legacy derivation
                        </span>
                    )}
                </p>
            </div>
            <button
                type="button"
                onClick={() => { if(navigator.vibrate) navigator.vibrate(10); onAdd(); }}
                className="btn-primary h-9 w-9 inline-flex items-center justify-center"
                aria-label="Add account"
            >
                <Plus size={18} strokeWidth={2.5} />
            </button>
        </div>
        <div className="inset-well focus-within:border-[var(--border-strong)] h-9 flex items-center px-3 transition-[border-color] duration-150">
            <Search className="text-[var(--text-muted)] mr-2.5 shrink-0" size={16} />
            <input
                type="text"
                ref={searchInput}
                aria-keyshortcuts="Control+K Meta+K"
                placeholder="Search accounts..."
                value={search}
                onChange={e => setSearch(e.target.value)}
                aria-label="Search accounts"
                className="bg-transparent w-full focus:outline-none text-[var(--text-primary)] placeholder:text-[var(--text-muted)] text-sm font-medium"
            />
        </div>
      </div>
      <div className="flex-1 overflow-y-auto px-4 pt-4 pb-40 space-y-3">
        {!masterKey && setMasterKey && (
          <div className="surface-card p-5 mb-2 space-y-4">
            <div className="flex items-center gap-3">
              <div className="inset-well p-2.5 text-[var(--text-primary)]"><Key size={18} /></div>
              <div>
                <h3 className="font-semibold text-[var(--text-primary)]">Vault is Locked</h3>
                <p className="text-[var(--text-secondary)] text-xs">Enter your Master Key to decrypt your accounts</p>
              </div>
            </div>
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (quickKey) {
                  setMasterKey(quickKey);
                  setQuickKey('');
                }
              }}
              className="flex gap-2"
            >
              <div className="relative flex-1">
                <input
                  type={showQuickKey ? 'text' : 'password'}
                  value={quickKey}
                  onChange={(e) => setQuickKey(e.target.value)}
                  placeholder="Enter Master Key..."
                  aria-label="Master key to unlock vault"
                  autoComplete="off"
                  spellCheck={false}
                  className="input-field w-full h-9 pl-3 pr-9 text-sm font-mono"
                />
                <button
                  type="button"
                  onClick={() => setShowQuickKey(!showQuickKey)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[var(--text-muted)] hover:text-[var(--text-primary)] transition-colors duration-150"
                  aria-label={showQuickKey ? 'Hide master key' : 'Show master key'}
                >
                  {showQuickKey ? <EyeOff size={16} /> : <Eye size={16} />}
                </button>
              </div>
              <button
                type="submit"
                disabled={!quickKey}
                className="btn-primary h-9 px-4 font-semibold text-sm"
              >
                Unlock
              </button>
            </form>
          </div>
        )}

        {filtered.length === 0 ? (
            <div className="flex flex-col items-center justify-center h-64 text-[var(--text-muted)] space-y-4">
                <div className="surface-card p-5">
                    {search ? <Search size={28} className="opacity-60" /> : <Shield size={28} className="opacity-60" />}
                </div>
                {search ? (
                  <div className="text-center space-y-2">
                    <p className="font-medium text-[var(--text-secondary)] text-sm">No accounts matching &ldquo;{search}&rdquo;</p>
                    <button
                      type="button"
                      onClick={() => setSearch('')}
                      className="btn-secondary h-9 px-4 text-xs font-medium"
                    >
                      Clear search
                    </button>
                  </div>
                ) : !masterKey ? (
                  <p className="font-medium text-sm text-[var(--text-secondary)] max-w-xs text-center">
                    Enter your Master Key above to view and decrypt your saved accounts.
                  </p>
                ) : (
                  <p className="font-medium text-sm text-[var(--text-secondary)]">No items in vault</p>
                )}
            </div>
        ) : (
            filtered.map((recipe) => {
                const revealed = revealedPasswords[recipe.id];
                const legacy = needsDerivationUpgrade(recipe);
                return (
                <div
                    key={recipe.id}
                    onClick={() => onEdit(recipe)}
                    className="surface-card group relative p-4 hover:border-[var(--border-strong)] transition-[border-color,transform] duration-150 active:scale-[0.99] cursor-pointer"
                >
                    <div className="flex items-center gap-3.5">
                        <div
                            className="w-10 h-10 rounded-[var(--radius-md)] flex items-center justify-center text-white font-bold text-xs tracking-widest shrink-0"
                            style={getAvatarStyle(recipe.serviceName)}
                        >
                            {getInitials(recipe.serviceName)}
                        </div>
                        <div className="flex-1 min-w-0">
                            <h3 className="font-semibold text-[var(--text-primary)] text-sm truncate">
                                {recipe.serviceName}
                            </h3>
                            <p className="text-[var(--text-secondary)] text-xs truncate font-mono mt-0.5">
                                {recipe.username}
                            </p>
                        </div>
                        <div className="flex items-center gap-1.5">
                             {revealed && (
                                <div className="inset-well absolute inset-0 rounded-[var(--radius-lg)] border-[var(--border-strong)] z-10 flex items-center justify-between px-4 gap-2 animate-fade-in">
                                    <span className="font-mono text-[var(--text-primary)] text-sm tracking-wider select-all break-all">{revealed}</span>
                                    <div className="flex gap-1.5 shrink-0">
                                        <button
                                            type="button"
                                            onClick={(e) => handleDelete(e, recipe)}
                                            className="h-9 w-9 inline-flex items-center justify-center rounded-[var(--radius-md)] bg-[var(--status-danger-bg)] border border-[var(--status-danger-border)] text-[var(--status-danger-text)] shadow-[var(--shadow-skeuo-key)] hover:opacity-90 transition-opacity duration-150"
                                            aria-label={`Delete ${recipe.serviceName}`}
                                        >
                                            <Trash2 size={16} />
                                        </button>
                                        <button
                                            type="button"
                                            onClick={(e) => { e.stopPropagation(); void handleReveal(e, recipe); }}
                                            className="btn-secondary h-9 w-9 inline-flex items-center justify-center"
                                            aria-label="Hide password"
                                        >
                                            <EyeOff size={16} />
                                        </button>
                                    </div>
                                </div>
                             )}

                            {legacy && !revealed && (
                                <span
                                    className="self-center text-[10px] font-medium tabular-nums bg-[var(--status-warning-bg)] border border-[var(--status-warning-border)] text-[var(--status-warning-text)] rounded-[var(--radius-sm)] px-1.5 py-0.5"
                                    title="Created before the salt fix. Its password cannot be upgraded without changing it."
                                >
                                    v1
                                </span>
                            )}

                            <button
                                type="button"
                                onClick={(e) => void handleReveal(e, recipe)}
                                className="h-9 w-9 inline-flex items-center justify-center rounded-[var(--radius-md)] hover:bg-[var(--bg-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition-[background-color,color] duration-150"
                                aria-label={revealed ? `Hide ${recipe.serviceName} password` : `Reveal ${recipe.serviceName} password`}
                            >
                                {revealed ? <EyeOff size={18} /> : <Eye size={18} />}
                            </button>
                            <button
                                type="button"
                                onClick={(e) => void handleCopy(e, recipe)}
                                className={`h-9 w-9 inline-flex items-center justify-center rounded-[var(--radius-md)] transition-[background-color,color] duration-150 ${
                                    copiedId === recipe.id
                                      ? 'bg-[var(--status-success-bg)] text-[var(--status-success-text)]'
                                      : 'hover:bg-[var(--bg-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                                }`}
                                aria-label={`Copy ${recipe.serviceName} password`}
                            >
                                <Copy size={18} />
                            </button>
                        </div>
                    </div>
                </div>
                );
            })
        )}
      </div>
    </div>
  );
};

export default Vault;
