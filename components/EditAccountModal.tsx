// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2025 ashroxy
import type React from 'react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { CURRENT_DERIVATION_VERSION } from '../types';
import type { PasswordRecipe } from '../types';
import { Check, AlertTriangle, Key, Eye, EyeOff, Copy } from './Icons';
import { generateDeterministicPassword, MasterKeyTooWeakError } from '../services/cryptoUtils';
import { isDuplicateOf, recipeDerivationVersion } from '../services/passwordGenerator';
import { MAX_NOTES_LENGTH, MIN_PASSWORD_LENGTH, MAX_PASSWORD_LENGTH, MAX_COUNTER } from '../services/limits';
import { copySecret } from '../services/clipboard';

interface ModalProps {
    isOpen: boolean;
    onClose: () => void;
    onSave: (recipe: PasswordRecipe) => void;
    initialData?: PasswordRecipe | null;
    existingRecipes?: PasswordRecipe[];
    /** The profile the recipe belongs to; part of the v2 derivation salt. */
    profileId: string;
    /** Master key if already entered in session. */
    masterKey?: string;
}

const EditAccountModal: React.FC<ModalProps> = ({ isOpen, onClose, onSave, initialData, existingRecipes = [], profileId, masterKey = '' }) => {
    const [serviceName, setServiceName] = useState('');
    const [username, setUsername] = useState('');
    const [length, setLength] = useState(16);
    const [counter, setCounter] = useState(1);
    const [useLowercase, setUseLower] = useState(true);
    const [useUppercase, setUseUpper] = useState(true);
    const [useNumbers, setUseNumber] = useState(true);
    const [useSpecial, setUseSpecial] = useState(true);
    const [notes, setNotes] = useState('');
    const [formError, setFormError] = useState<string | null>(null);
    const [decryptKey, setDecryptKey] = useState('');
    const [showDecryptKey, setShowDecryptKey] = useState(false);
    const [decryptedPassword, setDecryptedPassword] = useState('');
    const [isDecrypting, setIsDecrypting] = useState(false);
    const [justCopied, setJustCopied] = useState(false);
    const [revealError, setRevealError] = useState<string | null>(null);

    const timers = useRef<Set<number>>(new Set());
    const later = useCallback((fn: () => void, ms: number): void => {
        const id = window.setTimeout(() => { timers.current.delete(id); fn(); }, ms);
        timers.current.add(id);
    }, []);
    useEffect(() => () => {
        for (const id of timers.current) window.clearTimeout(id);
        timers.current.clear();
    }, []);

    // A v1 recipe must keep deriving with v1 parameters, otherwise editing it
    // would silently rotate the password to a different value.
    const preservedVersion = initialData ? recipeDerivationVersion(initialData) : CURRENT_DERIVATION_VERSION;
    const isLegacy = preservedVersion === 1;

    useEffect(() => {
        if (initialData) {
            setServiceName(initialData.serviceName);
            setUsername(initialData.username);
            setLength(initialData.length);
            setCounter(initialData.counter);
            setUseLower(initialData.useLowercase);
            setUseUpper(initialData.useUppercase);
            setUseNumber(initialData.useNumbers);
            setUseSpecial(initialData.useSpecial);
            setNotes(initialData.additionalNotes || '');
        } else {
            setServiceName(''); setUsername(''); setLength(16); setCounter(1);
            setUseLower(true); setUseUpper(true); setUseNumber(true); setUseSpecial(true); setNotes('');
        }
        setDecryptKey(masterKey || '');
        setDecryptedPassword('');
        setShowDecryptKey(false);
        setFormError(null);
        setRevealError(null);
    }, [initialData, isOpen, masterKey]);

    // SECURITY: the decrypted password must not survive the modal closing or
    // the recipe changing underneath it.
    useEffect(() => () => setDecryptedPassword(''), [initialData, isOpen]);

    // Navigating away clears the key, which must also drop the plaintext.
    useEffect(() => {
        if (decryptKey) setDecryptedPassword('');
    }, [decryptKey]);

    useEffect(() => {
        if (!isOpen) return;
        const onKeyDown = (e: KeyboardEvent) => {
            if (e.key === 'Escape') onClose();
        };
        window.addEventListener('keydown', onKeyDown);
        return () => window.removeEventListener('keydown', onKeyDown);
    }, [isOpen, onClose]);

    if (!isOpen) return null;

    const handleSave = () => {
        setFormError(null);

        if (!serviceName.trim() || !username.trim()) {
            setFormError('Website and username are both required.');
            return;
        }
        const duplicate = isDuplicateOf({ serviceName, username }, existingRecipes, initialData?.id);
        if (duplicate) {
            // Previously two recipes could share an identity; the v2 salt makes
            // them derive different passwords, so the vault looked like it had
            // two entries for the same account with unrelated secrets.
            setFormError(
                `A "${duplicate.serviceName}" / ${duplicate.username} entry already exists. ` +
                'Duplicate entries derive different passwords for the same account.',
            );
            return;
        }
        if (notes.length > MAX_NOTES_LENGTH) {
            setFormError(`Notes must be ${MAX_NOTES_LENGTH} characters or fewer.`);
            return;
        }

        const newRecipe: PasswordRecipe = {
            id: initialData?.id || crypto.randomUUID(),
            serviceName: serviceName.trim(),
            username: username.trim(),
            length,
            counter,
            color: initialData?.color ?? '',
            useLowercase, useUppercase, useNumbers, useSpecial,
            additionalNotes: notes,
            // Preserve an existing v1 recipe's version; new entries are v2.
            derivationVersion: preservedVersion,
            profileId: initialData?.profileId,
        };
        onSave(newRecipe);
        onClose();
    };

    const handleDecrypt = async () => {
        if (!decryptKey) return;
        setRevealError(null);
        setIsDecrypting(true);
        try {
            const pwd = await generateDeterministicPassword({
                masterKey: decryptKey,
                serviceName,
                username,
                profileId: initialData?.profileId ?? profileId,
                length,
                counter,
                classes: { useLowercase, useUppercase, useNumbers, useSpecial },
                derivationVersion: preservedVersion,
            });
            setDecryptedPassword(pwd);
        } catch (error) {
            setRevealError(
                error instanceof MasterKeyTooWeakError
                    ? `That key is too weak to be a master key (${error.bits} of ${error.required} bits).`
                    : error instanceof Error ? error.message : 'Could not derive a password.',
            );
        } finally {
            setIsDecrypting(false);
        }
    };

    const copyToClipboard = async () => {
        if (!decryptedPassword) return;
        try {
            await copySecret(decryptedPassword);
            setJustCopied(true);
            later(() => setJustCopied(false), 2000);
        } catch {
            setRevealError('Clipboard unavailable. Select the password and copy it manually.');
        }
    };

    const toggleClass = (current: boolean, setter: (v: boolean) => void) => {
        const activeCount = [useUppercase, useLowercase, useNumbers, useSpecial].filter(Boolean).length;
        if (current && activeCount <= 1) return; // Keep at least one class active
        setter(!current);
    };

    const classes = [
        { l: 'AZ', v: useUppercase, s: setUseUpper, name: 'uppercase' },
        { l: 'az', v: useLowercase, s: setUseLower, name: 'lowercase' },
        { l: '09', v: useNumbers, s: setUseNumber, name: 'numbers' },
        { l: '#!', v: useSpecial, s: setUseSpecial, name: 'symbols' },
    ];

    return (
        <div className="fixed inset-0 z-[60] flex items-end sm:items-center justify-center sm:p-4 bg-black/75 animate-fade-in">
            <div
                role="dialog"
                aria-modal="true"
                aria-labelledby="edit-account-modal-title"
                className="glass-sheet w-full sm:max-w-lg rounded-t-[var(--radius-lg)] sm:rounded-[var(--radius-lg)] overflow-hidden animate-slide-up"
            >

                <div className="p-5 border-b border-[var(--border-default)] flex justify-between items-center">
                    <h3 id="edit-account-modal-title" className="text-lg font-bold text-[var(--text-primary)]">{initialData ? 'Edit Item' : 'New Item'}</h3>
                    <button
                        type="button"
                        onClick={onClose}
                        className="h-9 w-9 inline-flex items-center justify-center rounded-[var(--radius-md)] text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-subtle)] text-xl leading-none transition-[background-color,color] duration-150"
                        aria-label="Close"
                    >
                        &times;
                    </button>
                </div>

                <div className="p-5 space-y-4 max-h-[70vh] overflow-y-auto">
                    {isLegacy && (
                        <p className="flex items-start gap-2 text-xs bg-[var(--status-warning-bg)] border border-[var(--status-warning-border)] text-[var(--status-warning-text)] rounded-[var(--radius-md)] px-3.5 py-2.5">
                            <AlertTriangle size={14} className="mt-0.5 shrink-0" />
                            <span>
                                Created before the salt fix. Its password cannot change without breaking the
                                existing account, so it keeps the legacy derivation.
                            </span>
                        </p>
                    )}

                    <input
                        value={serviceName} onChange={e => setServiceName(e.target.value)}
                        placeholder="Website"
                        aria-label="Website"
                        className="input-field w-full h-9 px-3 text-sm"
                    />
                    <input
                        value={username} onChange={e => setUsername(e.target.value)}
                        placeholder="Username"
                        aria-label="Username"
                        autoCapitalize="none"
                        autoCorrect="off"
                        spellCheck={false}
                        className="input-field w-full h-9 px-3 text-sm"
                    />
                    <textarea
                        value={notes} onChange={e => setNotes(e.target.value)}
                        placeholder="Notes (Optional)"
                        aria-label="Notes"
                        maxLength={MAX_NOTES_LENGTH}
                        className="input-field w-full px-3 py-2.5 text-sm resize-none h-24"
                    />

                    <div className="surface-card p-4 space-y-4">
                        <div className="flex justify-between items-center text-sm text-[var(--text-secondary)] tabular-nums">
                            <span>Length: {length}</span>
                            <div className="flex items-center gap-2">
                                <span>Version: {counter}</span>
                                <div className="flex gap-1">
                                    <button
                                        type="button"
                                        onClick={() => setCounter(Math.max(1, counter - 1))}
                                        disabled={counter <= 1}
                                        aria-label="Decrease version"
                                        className="btn-secondary w-7 h-7 text-xs flex items-center justify-center"
                                    >-</button>
                                    <button
                                        type="button"
                                        onClick={() => setCounter(Math.min(MAX_COUNTER, counter + 1))}
                                        disabled={counter >= MAX_COUNTER}
                                        aria-label="Increase version"
                                        className="btn-secondary w-7 h-7 text-xs flex items-center justify-center"
                                    >+</button>
                                </div>
                            </div>
                        </div>
                        <input
                            type="range" min={MIN_PASSWORD_LENGTH} max={MAX_PASSWORD_LENGTH}
                            value={length}
                            onChange={e => setLength(parseInt(e.target.value, 10))}
                            aria-label="Password length"
                            className="w-full accent-[var(--accent-primary)]"
                        />
                        <div className="flex gap-2">
                             {classes.map((o) => (
                                 <button
                                     key={o.name}
                                     type="button"
                                     onClick={() => toggleClass(o.v, o.s)}
                                     aria-pressed={o.v}
                                     aria-label={`Toggle ${o.name}`}
                                     className={`flex-1 h-9 text-xs font-bold ${
                                         o.v ? 'btn-primary' : 'btn-secondary text-[var(--text-secondary)]'
                                     }`}
                                 >{o.l}</button>
                             ))}
                        </div>
                    </div>
                    <div className="surface-card p-4 space-y-3">
                        <h4 className="text-xs font-bold text-[var(--text-secondary)] uppercase tracking-wider flex items-center gap-2">
                            <Key size={12} /> Master Reveal
                        </h4>
                        <div className="flex gap-2">
                            <div className="relative flex-1">
                                <input
                                    type={showDecryptKey ? 'text' : 'password'}
                                    value={decryptKey}
                                    onChange={e => setDecryptKey(e.target.value)}
                                    placeholder="Enter Master Key"
                                    aria-label="Master key to reveal"
                                    autoComplete="off"
                                    spellCheck={false}
                                    className="input-field w-full h-9 pl-3 pr-9 text-sm font-mono"
                                />
                                <button
                                    type="button"
                                    onClick={() => setShowDecryptKey(!showDecryptKey)}
                                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[var(--text-muted)] hover:text-[var(--text-primary)] transition-colors duration-150"
                                    aria-label={showDecryptKey ? 'Hide master key' : 'Show master key'}
                                >
                                    {showDecryptKey ? <EyeOff size={16} /> : <Eye size={16} />}
                                </button>
                            </div>
                            <button
                                type="button"
                                onClick={() => void handleDecrypt()}
                                disabled={!decryptKey || isDecrypting}
                                className="btn-secondary h-9 px-4 text-xs font-semibold"
                            >
                                {isDecrypting ? '...' : 'Reveal'}
                            </button>
                        </div>
                        {revealError && (
                            <p role="alert" className="text-xs bg-[var(--status-danger-bg)] border border-[var(--status-danger-border)] text-[var(--status-danger-text)] rounded-[var(--radius-md)] px-3 py-2">{revealError}</p>
                        )}
                        {decryptedPassword && (
                            <div className="inset-well p-3 flex items-center justify-between animate-fade-in">
                                <span className="font-mono text-[var(--text-primary)] text-sm break-all select-all">{decryptedPassword}</span>
                                <button
                                    type="button"
                                    onClick={copyToClipboard}
                                    className={`ml-2 h-9 w-9 inline-flex items-center justify-center rounded-[var(--radius-md)] transition-[background-color,color] duration-150 shrink-0 ${
                                        justCopied
                                          ? 'bg-[var(--status-success-bg)] text-[var(--status-success-text)]'
                                          : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-subtle)]'
                                    }`}
                                    aria-label="Copy password"
                                >
                                    {justCopied ? <Check size={16} /> : <Copy size={16} />}
                                </button>
                            </div>
                        )}
                    </div>
                </div>

                <div className="p-5 pt-3 border-t border-[var(--border-default)] z-10 relative space-y-3">
                    {formError && (
                        <p role="alert" className="flex items-start gap-2 text-sm bg-[var(--status-danger-bg)] border border-[var(--status-danger-border)] text-[var(--status-danger-text)] rounded-[var(--radius-md)] px-3.5 py-2.5">
                            <AlertTriangle size={16} className="mt-0.5 shrink-0" />
                            <span>{formError}</span>
                        </p>
                    )}
                    <button
                        type="button"
                        onClick={handleSave}
                        className="btn-primary w-full h-10 font-semibold text-sm"
                    >
                        Save Item
                    </button>
                </div>
            </div>
        </div>
    );
};

export default EditAccountModal;
