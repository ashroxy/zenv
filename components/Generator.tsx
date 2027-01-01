// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2025 ashroxy
import type React from 'react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { Eye, EyeOff, Copy, Check, AlertTriangle } from './Icons';
import { generateDeterministicPassword, estimateEntropyBits } from '../services/cryptoUtils';
import { CURRENT_DERIVATION_VERSION } from '../types';
import type { PasswordRecipe, UserProfile } from '../types';
import { MAX_COUNTER, MIN_MASTER_KEY_BITS, MIN_PASSWORD_LENGTH, MAX_PASSWORD_LENGTH } from '../services/limits';
import { copySecret } from '../services/clipboard';

interface GeneratorProps {
  masterKey: string;
  setMasterKey: (key: string) => void;
  userProfile: UserProfile;
  onSaveToVault?: (recipe: PasswordRecipe) => void;
}

/** Strength is derived from the master key's estimated entropy, not its length. */
const STRENGTH_STEPS = 5;
const strengthFromBits = (bits: number): number => {
  if (bits <= 0) return 0;
  const ratio = Math.min(1, bits / (MIN_MASTER_KEY_BITS * 1.5));
  return Math.max(1, Math.ceil(ratio * STRENGTH_STEPS));
};

const Generator: React.FC<GeneratorProps> = ({ masterKey, setMasterKey, userProfile, onSaveToVault }) => {
  const [showMaster, setShowMaster] = useState(false);
  const [service, setService] = useState('');
  const [username, setUsername] = useState('');
  const [length, setLength] = useState(16);
  const [generated, setGenerated] = useState('');
  const [displayPassword, setDisplayPassword] = useState('');
  const [copied, setCopied] = useState(false);
  const [counter, setCounter] = useState(1);
  const [isGenerating, setIsGenerating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [useUppercase, setUseUpper] = useState(true);
  const [useLowercase, setUseLower] = useState(true);
  const [useNumbers, setUseNumber] = useState(true);
  const [useSpecial, setUseSpecial] = useState(true);

  const toggleClass = (current: boolean, setter: (v: boolean) => void) => {
    const activeCount = [useUppercase, useLowercase, useNumbers, useSpecial].filter(Boolean).length;
    if (current && activeCount <= 1) return; // Keep at least one class active
    setter(!current);
  };

  const timers = useRef<Set<number>>(new Set());
  const later = useCallback((fn: () => void, ms: number): void => {
    const id = window.setTimeout(() => { timers.current.delete(id); fn(); }, ms);
    timers.current.add(id);
  }, []);
  useEffect(() => () => {
    for (const id of timers.current) window.clearTimeout(id);
    timers.current.clear();
  }, []);

  const keyBits = estimateEntropyBits(masterKey);
  const strength = strengthFromBits(keyBits);
  const keyTooWeak = masterKey.length > 0 && keyBits < MIN_MASTER_KEY_BITS;

  // Typing the master key must never leave a derived password on screen.
  useEffect(() => {
    setGenerated('');
    setDisplayPassword('');
  }, [masterKey, userProfile.id]);

  // Scramble reveal animation.
  useEffect(() => {
    if (!generated) {
        setDisplayPassword('');
        return;
    }
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*';
    let iterations = 0;
    const interval = window.setInterval(() => {
        setDisplayPassword(generated.split('').map((_, i) =>
            i < iterations ? generated[i] : chars[Math.floor(Math.random() * chars.length)]).join('')
        );
        if (iterations >= generated.length) window.clearInterval(interval);
        iterations += 1;
    }, 30);
    return () => window.clearInterval(interval);
  }, [generated]);

  const requestGeneration = async () => {
    if (!masterKey || !service || !username) return;
    setError(null);
    setIsGenerating(true);
    try {
        // No artificial delay: PBKDF2 is the slow part and the spinner already
        // covers it. The previous 500ms sleep was added on top of real work.
        const pwd = await generateDeterministicPassword({
            masterKey,
            serviceName: service,
            username,
            profileId: userProfile.id,
            length,
            counter,
            classes: { useUppercase, useLowercase, useNumbers, useSpecial },
        });
        setGenerated(pwd);
        if (navigator.vibrate) navigator.vibrate(20);
    } catch (e) {
        setError(e instanceof Error ? e.message : 'Could not generate a password.');
    } finally {
        setIsGenerating(false);
    }
  };

  const handleCopy = async () => {
    if (!generated) return;
    try {
      await copySecret(generated);
      setCopied(true);
      later(() => setCopied(false), 2000);
    } catch {
      setError('Clipboard unavailable. Reveal the password and copy it manually.');
    }
  };

  const handleSave = () => {
      if (!onSaveToVault) return;
      onSaveToVault({
          id: crypto.randomUUID(),
          serviceName: service,
          username,
          length,
          counter,
          color: '#fff',
          useLowercase,
          useUppercase,
          useNumbers,
          useSpecial,
          derivationVersion: CURRENT_DERIVATION_VERSION,
      });
  };

  return (
    <div className="h-full flex flex-col font-sans px-6 pt-8 pb-40 overflow-y-auto">

      <h1 className="text-3xl font-bold tracking-tight text-[var(--text-primary)] mb-6">
          Generate <span className="text-[var(--text-muted)]">Pass</span>
      </h1>

      <div className="space-y-5">
        <div className="surface-card p-5">
            <div className="flex justify-between items-center mb-3">
                <span className="text-xs font-semibold text-[var(--text-secondary)] uppercase tracking-wider">Master Key</span>
                {masterKey && (
                     <div className="flex gap-1" role="meter" aria-valuenow={strength} aria-valuemin={0} aria-valuemax={STRENGTH_STEPS} aria-label="Master key strength">
                         {[1,2,3,4,5].map(i => (
                             <div key={i} className={`h-1.5 w-4 rounded-[var(--radius-sm)] transition-colors duration-150 ${i <= strength ? 'bg-[var(--accent-primary)]' : 'bg-[var(--bg-subtle)]'}`}></div>
                         ))}
                     </div>
                )}
            </div>
            <div className="relative">
                <input
                    type={showMaster ? 'text' : 'password'}
                    value={masterKey}
                    onChange={(e) => setMasterKey(e.target.value)}
                    placeholder="Enter key..."
                    aria-label="Master key"
                    aria-invalid={keyTooWeak}
                    autoComplete="off"
                    spellCheck={false}
                    className="input-field w-full h-9 pl-3 pr-9 text-sm font-mono tracking-wider"
                />
                <button
                    type="button"
                    onClick={() => setShowMaster(!showMaster)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[var(--text-muted)] hover:text-[var(--text-primary)] transition-colors duration-150"
                    aria-label={showMaster ? 'Hide master key' : 'Show master key'}
                >
                    {showMaster ? <EyeOff size={16} /> : <Eye size={16} />}
                </button>
            </div>
            {keyTooWeak && (
                <p className="mt-3 flex items-start gap-2 text-xs bg-[var(--status-warning-bg)] border border-[var(--status-warning-border)] text-[var(--status-warning-text)] rounded-[var(--radius-md)] px-3 py-2 tabular-nums">
                    <AlertTriangle size={14} className="mt-0.5 shrink-0" />
                    <span>
                        Too weak: about {keyBits} bits of entropy, {MIN_MASTER_KEY_BITS} required.
                        Lengthen it or add characters from more classes.
                    </span>
                </p>
            )}
        </div>
        <div className="space-y-3">
             <div className="relative">
                 <input
                    value={service}
                    onChange={e => setService(e.target.value)}
                    placeholder="Website (e.g. google.com)"
                    aria-label="Website or service name"
                    className="input-field w-full h-9 px-3 text-sm"
                 />
             </div>
             <div className="relative">
                 <input
                    value={username}
                    onChange={e => setUsername(e.target.value)}
                    placeholder="Username / Email"
                    aria-label="Username or email"
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                    className="input-field w-full h-9 px-3 text-sm"
                 />
             </div>
        </div>
        <div className="surface-card p-5 space-y-5">
            <div className="flex justify-between items-center">
                <span className="text-sm font-medium text-[var(--text-secondary)] tabular-nums">Length: {length}</span>
                <input
                    type="range"
                    min={MIN_PASSWORD_LENGTH}
                    max={MAX_PASSWORD_LENGTH}
                    value={length}
                    onChange={e => setLength(parseInt(e.target.value, 10))}
                    aria-label="Password length"
                    className="w-1/2 accent-[var(--accent-primary)]"
                />
            </div>
            <div className="flex justify-between items-center">
                <span className="text-sm font-medium text-[var(--text-secondary)] tabular-nums">Version: {counter}</span>
                <div className="flex gap-2">
                    <button
                        type="button"
                        onClick={() => setCounter(Math.max(1, counter-1))}
                        disabled={counter <= 1}
                        aria-label="Decrease version"
                        className="btn-secondary w-9 h-9 flex items-center justify-center"
                    >-</button>
                    <button
                        type="button"
                        onClick={() => setCounter(Math.min(MAX_COUNTER, counter+1))}
                        disabled={counter >= MAX_COUNTER}
                        aria-label="Increase version"
                        className="btn-secondary w-9 h-9 flex items-center justify-center"
                    >+</button>
                </div>
            </div>
            <div className="flex justify-between gap-2">
                {[
                    { l: 'ABC', v: useUppercase, s: setUseUpper, name: 'uppercase' },
                    { l: 'abc', v: useLowercase, s: setUseLower, name: 'lowercase' },
                    { l: '123', v: useNumbers, s: setUseNumber, name: 'numbers' },
                    { l: '#!?', v: useSpecial, s: setUseSpecial, name: 'symbols' },
                ].map((opt) => (
                    <button
                        key={opt.name}
                        type="button"
                        onClick={() => toggleClass(opt.v, opt.s)}
                        aria-pressed={opt.v}
                        aria-label={`Toggle ${opt.name}`}
                        className={`flex-1 h-9 text-xs font-bold ${
                            opt.v ? 'btn-primary' : 'btn-secondary text-[var(--text-secondary)]'
                        }`}
                    >
                        {opt.l}
                    </button>
                ))}
            </div>
        </div>
        <button
            type="button"
            onClick={requestGeneration}
            disabled={!masterKey || !service || !username || isGenerating || keyTooWeak}
            className="btn-primary w-full h-11 font-semibold text-sm tracking-wide"
        >
            {isGenerating ? 'Computing...' : 'Generate Password'}
        </button>

        {error && (
            <p role="alert" className="flex items-start gap-2 text-sm bg-[var(--status-danger-bg)] border border-[var(--status-danger-border)] text-[var(--status-danger-text)] rounded-[var(--radius-md)] px-4 py-3">
                <AlertTriangle size={16} className="mt-0.5 shrink-0" />
                <span>{error}</span>
            </p>
        )}
        {generated && (
             <div className="surface-card mt-2 p-5 text-center animate-fade-in">
                 <div className="inset-well px-4 py-3 mb-4 font-mono text-xl text-[var(--text-primary)] break-all select-all">{displayPassword}</div>
                 <div className="flex justify-center gap-3">
                     <button
                        type="button"
                        onClick={() => void handleCopy()}
                        className={`h-9 inline-flex items-center gap-2 px-4 text-sm font-medium ${
                            copied
                              ? 'rounded-[var(--radius-md)] border bg-[var(--status-success-bg)] border-[var(--status-success-border)] text-[var(--status-success-text)]'
                              : 'btn-secondary'
                        }`}
                     >
                        {copied ? <Check size={16}/> : <Copy size={16}/>} {copied ? 'Copied' : 'Copy'}
                     </button>
                     <button
                        type="button"
                        onClick={handleSave}
                        className="btn-secondary h-9 inline-flex items-center gap-2 px-4 text-sm font-medium"
                     >
                        Save
                     </button>
                 </div>
             </div>
        )}
      </div>
    </div>
  );
};

export default Generator;
