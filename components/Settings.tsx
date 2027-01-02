// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2025 ashroxy
import type React from 'react';
import { useEffect, useRef, useState } from 'react';
import { Download, Upload, Trash2, Lock, ArrowRight, Check, AlertTriangle, User, FileText, Moon, Sun } from './Icons';
import type { PasswordRecipe, UserProfile } from '../types';
import { adoptRecipes, exportData, buildBackupFileName } from '../services/storageService';
import { encryptExport, decryptImport } from '../services/cryptoUtils';
import { parseBackupDocument } from '../services/schema';
import { MAX_BACKUP_BYTES } from '../services/limits';
import { useModalDialog } from '../hooks/useModalDialog';

// Native save targets. Capacitor requires `recursive: true` when a parent
// directory may not exist yet; Directory.Documents is app-scoped on Android.
import { Filesystem, Directory, Encoding } from '@capacitor/filesystem';
import { Capacitor } from '@capacitor/core';

interface SettingsProps {
  recipes: PasswordRecipe[];
  /** `rejected` counts entries that failed schema validation and were skipped. */
  onImport: (data: PasswordRecipe[], rejected: number) => void;
  onWipe: () => void | Promise<void>;
  onLock: () => void;
  onSwitchUser: () => void;
  currentUser: UserProfile;
}

const SettingsPage: React.FC<SettingsProps> = ({ recipes, onImport, onWipe, onLock, onSwitchUser, currentUser }) => {
  const [passphrase, setPassphrase] = useState('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [status, setStatus] = useState<string | null>(null);
  const [statusIsError, setStatusIsError] = useState(false);

  const timers = useRef<Set<number>>(new Set());
  useEffect(() => () => {
    for (const id of timers.current) window.clearTimeout(id);
    timers.current.clear();
  }, []);

  const report = (msg: string, isError = false): void => {
    setStatus(msg);
    setStatusIsError(isError);
  };

  const [isPreparing, setIsPreparing] = useState(false);
  const [encryptedBackup, setEncryptedBackup] = useState<string | null>(null);
  const [backupFileName, setBackupFileName] = useState<string>('');

  const [isImporting, setIsImporting] = useState(false);

  const [showDeleteConfirm, setShowDeleteConfirm] = useState(false);
  const [showLegalModal, setShowLegalModal] = useState(false);

  const deleteDialogRef = useModalDialog(showDeleteConfirm, () => setShowDeleteConfirm(false));
  const legalDialogRef = useModalDialog(showLegalModal, () => setShowLegalModal(false));
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    try {
      return localStorage.getItem('zenv_theme') === 'light' ? 'light' : 'dark';
    } catch {
      return 'dark';
    }
  });

  const handleSelectTheme = (next: 'dark' | 'light') => {
    setTheme(next);
    document.documentElement.classList.toggle('dark', next === 'dark');
    try {
      localStorage.setItem('zenv_theme', next);
    } catch {
      report('Theme applied for this session; storage unavailable.', true);
    }
  };

  const handlePrepareBackup = async () => {
    if (!passphrase) return report('Encryption Password Required', true);
    setIsPreparing(true);
    setEncryptedBackup(null);

    try {
        // No artificial delay: PBKDF2 at 310k iterations dominates and the
        // button already shows a spinner.
        const raw = exportData(recipes, currentUser.id);
        const encrypted = await encryptExport(raw, passphrase);

        // The profile name reaches a native filesystem API as a path segment.
        // Sanitise it here rather than interpolating it raw.
        setEncryptedBackup(encrypted);
        setBackupFileName(buildBackupFileName(currentUser.name));
        report('Backup Encrypted & Ready');
    } catch (e) {
        report(e instanceof Error ? e.message : 'Encryption Failed', true);
    } finally {
        setIsPreparing(false);
    }
  };

  const handleSave = async () => {
      if (!encryptedBackup || !backupFileName) {
          report('Error: No backup data found.', true);
          return;
      }

      report('Saving...');

      try {
        if (Capacitor.isNativePlatform()) {
            try {
                const result = await Filesystem.writeFile({
                    path: backupFileName,
                    data: encryptedBackup,
                    directory: Directory.Documents,
                    encoding: Encoding.UTF8,
                    recursive: true
                });
                report('Saved to Documents: ' + result.uri);
            } catch {
                // Directory.Documents can be unavailable on some Android
                // configurations; fall back to shared external storage.
                try {
                    await Filesystem.writeFile({
                        path: backupFileName,
                        data: encryptedBackup,
                        directory: Directory.External,
                        encoding: Encoding.UTF8,
                        recursive: true
                    });
                    report('Saved to Device Storage!');
                } catch (extError) {
                    report(
                        'External Storage failed: ' +
                        (extError instanceof Error ? extError.message : 'unknown error'),
                        true,
                    );
                }
            }
        } else {
            const blob = new Blob([encryptedBackup], { type: 'text/plain' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = backupFileName;
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            URL.revokeObjectURL(url);
            report('File Downloaded!');
        }

        resetExport();
      } catch (e) {
          report('Save Failed: ' + (e instanceof Error ? e.message : 'unknown error'), true);
      }
  };

  const resetExport = () => {
      const id = window.setTimeout(() => {
          timers.current.delete(id);
          setEncryptedBackup(null);
          setPassphrase('');
          setBackupFileName('');
      }, 3000);
      timers.current.add(id);
  };

  const handleImport = () => {
      if (!selectedFile) return report('Please select a .cvx file', true);
      if (!passphrase) return report('Decryption Password Required', true);

      // Guard the size before allocating: a large file here is a memory
      // exhaustion vector on a mobile device, and this file is decrypted
      // with AES-GCM which is not streamable.
      if (selectedFile.size > MAX_BACKUP_BYTES) {
        return report(
          `File is too large (${Math.round(selectedFile.size / 1024 / 1024)} MB). ` +
          `Limit is ${Math.round(MAX_BACKUP_BYTES / 1024 / 1024)} MB.`,
          true,
        );
      }

      setIsImporting(true);
      const reader = new FileReader();

      reader.onload = async (e) => {
          try {
            const content = e.target?.result as string;
            const decrypted = await decryptImport(content, passphrase);

            // Schema-validate instead of trusting the shape. The old code
            // checked `Array.isArray(parsed.data)` only, so a hand-edited file
            // could inject arbitrary objects into the vault.
            const backup = parseBackupDocument(JSON.parse(decrypted));
            const { rejected } = backup;
            const { recipes: imported, unknownOrigin } = adoptRecipes(backup, currentUser.id, recipes);

            onImport(imported, rejected);
            report(
              `Restored ${imported.length} ${imported.length === 1 ? 'item' : 'items'}` +
              (rejected > 0 ? `, skipped ${rejected} invalid.` : '.') +
              // Said out loud: a wrong password that looks right is worse.
              (unknownOrigin > 0
                ? ` This older backup doesn't say which profile it was made in. If it wasn't this one, ` +
                  `${unknownOrigin} of the passwords ${unknownOrigin === 1 ? 'is' : 'are'} different now.`
                : ''),
              rejected > 0 || unknownOrigin > 0,
            );
            setPassphrase('');
            setSelectedFile(null);
            if (fileInputRef.current) fileInputRef.current.value = '';
          } catch (err) {
            // Surface the specific reason: a malformed file and a wrong
            // passphrase need different user actions.
            report(err instanceof Error ? err.message : 'Restore Failed.', true);
          } finally {
            setIsImporting(false);
          }
      };

      reader.onerror = () => {
          report('Error reading file', true);
          setIsImporting(false);
      };

      reader.readAsText(selectedFile);
  };

  const handleFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
      if (e.target.files && e.target.files[0]) {
          setSelectedFile(e.target.files[0]);
          report('');
      }
  };

  return (
    <div className="h-full px-6 pt-8 pb-40 font-sans overflow-y-auto bg-[var(--bg-canvas)] text-[var(--text-primary)]">
      <div className="flex items-center justify-between mb-6">
        <h1 className="text-2xl font-bold text-[var(--text-primary)] tracking-tight">System</h1>
        <div className="inset-well px-2.5 py-1 text-xs font-mono text-[var(--text-secondary)]">
            {currentUser.name}
        </div>
      </div>

      {status && (
          <div
            role="status"
            className={`mb-5 px-4 py-3 rounded-[var(--radius-lg)] text-sm font-medium flex items-center justify-between border ${
              statusIsError
                ? 'bg-[var(--status-danger-bg)] text-[var(--status-danger-text)] border-[var(--status-danger-border)]'
                : 'bg-[var(--status-success-bg)] text-[var(--status-success-text)] border-[var(--status-success-border)]'
            }`}
          >
              <span>{status}</span>
              <button type="button" onClick={() => setStatus(null)} className="ml-4 opacity-75 hover:opacity-100 text-lg leading-none transition-opacity duration-150" aria-label="Dismiss">&times;</button>
          </div>
      )}

      <div className="space-y-3">
        <div className="surface-card p-4 space-y-3">
            <div>
                <h3 className="text-sm font-semibold text-[var(--text-primary)]">Appearance</h3>
                <p className="text-[var(--text-muted)] text-xs">Switch between Obsidian Carbon and Swiss Industrial</p>
            </div>
            <div className="inset-well grid grid-cols-2 gap-1.5 p-1">
                <button
                    type="button"
                    onClick={() => handleSelectTheme('dark')}
                    aria-pressed={theme === 'dark'}
                    className={`h-9 rounded-[var(--radius-sm)] text-xs font-medium flex items-center justify-center gap-2 transition-[background-color,color] duration-150 ${
                        theme === 'dark'
                            ? 'bg-[var(--accent-primary)] text-[var(--accent-foreground)] shadow-[var(--shadow-skeuo-key)]'
                            : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                    }`}
                >
                    <Moon size={14} />
                    <span>Obsidian Carbon (Dark)</span>
                </button>
                <button
                    type="button"
                    onClick={() => handleSelectTheme('light')}
                    aria-pressed={theme === 'light'}
                    className={`h-9 rounded-[var(--radius-sm)] text-xs font-medium flex items-center justify-center gap-2 transition-[background-color,color] duration-150 ${
                        theme === 'light'
                            ? 'bg-[var(--accent-primary)] text-[var(--accent-foreground)] shadow-[var(--shadow-skeuo-key)]'
                            : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                    }`}
                >
                    <Sun size={14} />
                    <span>Swiss Industrial (Light)</span>
                </button>
            </div>
        </div>

        <button
            type="button"
            className="surface-card w-full text-left p-4 flex items-center justify-between hover:border-[var(--border-strong)] transition-[border-color,transform] duration-150 active:translate-y-px"
            onClick={onSwitchUser}
        >
            <div className="flex items-center gap-3.5">
                <div className="inset-well h-9 w-9 flex items-center justify-center text-[var(--text-primary)]"><User size={16} /></div>
                <div>
                    <h3 className="text-sm font-semibold text-[var(--text-primary)]">Switch Profile</h3>
                    <p className="text-[var(--text-muted)] text-xs">Log out and change user</p>
                </div>
            </div>
            <ArrowRight size={16} className="text-[var(--text-muted)]" />
        </button>

        <button
            type="button"
            className="surface-card w-full text-left p-4 flex items-center justify-between hover:border-[var(--border-strong)] transition-[border-color,transform] duration-150 active:translate-y-px"
            onClick={() => { onLock(); report('Memory Flushed'); }}
        >
            <div className="flex items-center gap-3.5">
                <div className="inset-well h-9 w-9 flex items-center justify-center text-[var(--text-primary)]"><Lock size={16} /></div>
                <div>
                    <h3 className="text-sm font-semibold text-[var(--text-primary)]">Flush Memory</h3>
                    <p className="text-[var(--text-muted)] text-xs">Lock vault immediately</p>
                </div>
            </div>
            <ArrowRight size={16} className="text-[var(--text-muted)]" />
        </button>

        <div className="surface-card p-4 space-y-3">
            <div className="flex items-center gap-3.5">
                <div className="inset-well h-9 w-9 flex items-center justify-center text-[var(--text-primary)]"><Download size={16} /></div>
                <div>
                    <h3 className="text-sm font-semibold text-[var(--text-primary)]">Backup Data</h3>
                    <p className="text-[var(--text-muted)] text-xs">Export encrypted .cvx file</p>
                </div>
            </div>

            {!encryptedBackup ? (
                <div className="flex items-center gap-2">
                    <input
                        type="password"
                        value={passphrase}
                        onChange={e => setPassphrase(e.target.value)}
                        placeholder="Set Encryption Password"
                        aria-label="Backup encryption password"
                        className="input-field h-9 flex-1 px-3 text-sm"
                    />
                    <button
                        type="button"
                        onClick={() => void handlePrepareBackup()}
                        disabled={isPreparing}
                        aria-label="Encrypt backup"
                        className="btn-primary h-9 px-3.5 flex items-center justify-center"
                    >
                        {isPreparing ? <div className="w-4 h-4 border-2 border-current border-t-transparent rounded-full animate-spin"></div> : <ArrowRight size={16} />}
                    </button>
                </div>
            ) : (
                <div className="space-y-2.5">
                    <div className="px-3 py-2 bg-[var(--status-success-bg)] border border-[var(--status-success-border)] rounded-[var(--radius-md)] text-[var(--status-success-text)] text-xs font-mono break-all">
                        Ready: {backupFileName}
                    </div>

                    <button
                        type="button"
                        onClick={() => void handleSave()}
                        className="btn-primary w-full h-9 font-semibold text-sm flex items-center justify-center gap-2"
                    >
                        <Download size={16} />
                        <span>Save Backup File</span>
                    </button>

                    <button type="button" onClick={() => setEncryptedBackup(null)} className="btn-ghost w-full h-9 text-xs">
                        Cancel
                    </button>
                </div>
            )}
        </div>

        <div className="surface-card p-4 space-y-3">
            <div className="flex items-center gap-3.5">
                <div className="inset-well h-9 w-9 flex items-center justify-center text-[var(--text-primary)]"><Upload size={16} /></div>
                <div>
                    <h3 className="text-sm font-semibold text-[var(--text-primary)]">Restore Data</h3>
                    <p className="text-[var(--text-muted)] text-xs">Import from backup</p>
                </div>
            </div>

            <div className="relative">
                <input
                    type="file"
                    ref={fileInputRef}
                    onChange={handleFileSelect}
                    accept=".cvx,application/json,text/plain,*/*"
                    aria-label="Backup file to restore"
                    onClick={(e) => (e.currentTarget.value = '')}
                    className="peer absolute inset-0 w-full h-full opacity-0 cursor-pointer z-10"
                />
                <div className={`inset-well h-9 px-3 flex items-center gap-2.5 peer-focus-visible:outline-2 peer-focus-visible:outline-offset-2 peer-focus-visible:outline-[var(--accent-primary)] ${selectedFile ? 'text-[var(--text-primary)]' : 'text-[var(--text-muted)]'}`}>
                    {selectedFile ? <Check size={14} className="text-[var(--status-success-text)] shrink-0"/> : <Upload size={14} className="shrink-0" />}
                    <span className="text-xs truncate font-mono">
                        {selectedFile ? selectedFile.name : 'Select backup file...'}
                    </span>
                </div>
            </div>

            {selectedFile && (
                <div className="flex items-center gap-2">
                    <input
                        type="password"
                        value={passphrase}
                        onChange={e => setPassphrase(e.target.value)}
                        placeholder="Enter Decryption Password"
                        aria-label="Backup decryption password"
                        className="input-field h-9 flex-1 px-3 text-sm"
                    />
                    <button
                        type="button"
                        onClick={() => void handleImport()}
                        disabled={isImporting}
                        aria-label="Restore backup"
                        className="btn-primary h-9 px-3.5 flex items-center justify-center"
                    >
                        {isImporting ? <div className="w-4 h-4 border-2 border-current border-t-transparent rounded-full animate-spin"></div> : <Check size={16} />}
                    </button>
                </div>
            )}
        </div>

        <button
            type="button"
            className="surface-card w-full text-left p-4 flex items-center justify-between hover:border-[var(--border-strong)] transition-[border-color,transform] duration-150 active:translate-y-px"
            onClick={() => setShowLegalModal(true)}
        >
            <div className="flex items-center gap-3.5">
                <div className="inset-well h-9 w-9 flex items-center justify-center text-[var(--text-primary)]"><FileText size={16} /></div>
                <div>
                    <h3 className="text-sm font-semibold text-[var(--text-primary)]">Legal & Open Source</h3>
                    <p className="text-[var(--text-muted)] text-xs">Attributions, font licenses & offline guarantee</p>
                </div>
            </div>
            <ArrowRight size={16} className="text-[var(--text-muted)]" />
        </button>

        <button
            type="button"
            className="w-full text-left bg-[var(--status-danger-bg)] rounded-[var(--radius-lg)] p-4 border border-[var(--status-danger-border)] flex items-center justify-between hover:opacity-90 transition-opacity duration-150"
            onClick={() => { if(!showDeleteConfirm) setShowDeleteConfirm(true); }}
        >
            <div className="flex items-center gap-3.5">
                <div className="h-9 w-9 bg-[var(--bg-surface)] border border-[var(--status-danger-border)] rounded-[var(--radius-md)] flex items-center justify-center text-[var(--status-danger-text)]"><Trash2 size={16} /></div>
                <div>
                    <h3 className="text-sm font-semibold text-[var(--status-danger-text)]">Profile Reset</h3>
                    <p className="text-[var(--status-danger-text)] opacity-80 text-xs">Delete data for {currentUser.name}</p>
                </div>
            </div>
            <AlertTriangle size={16} className="text-[var(--status-danger-text)]" />
        </button>

        {showDeleteConfirm && (
            <div className="fixed inset-0 z-[200] bg-black/75 flex flex-col items-center justify-center p-6 animate-fade-in">
                <div ref={deleteDialogRef} tabIndex={-1} role="dialog" aria-modal="true" aria-labelledby="settings-delete-title" aria-describedby="settings-delete-description" className="glass-sheet border-[var(--status-danger-border)] rounded-[var(--radius-lg)] p-6 w-full max-w-sm">
                    <h3 id="settings-delete-title" className="text-lg font-bold text-[var(--status-danger-text)] mb-2 text-center">Delete All Data?</h3>
                    <p id="settings-delete-description" className="text-[var(--text-secondary)] text-sm mb-5 text-center">This will permanently delete all passwords for {currentUser.name}. This cannot be undone.</p>
                    <div className="flex gap-2.5">
                        <button type="button" onClick={() => setShowDeleteConfirm(false)} className="btn-secondary flex-1 h-9 text-sm font-medium">
                            Cancel
                        </button>
                        <button type="button" onClick={() => { setShowDeleteConfirm(false); void Promise.resolve(onWipe()); }} className="flex-1 h-9 bg-[var(--status-danger-bg)] border border-[var(--status-danger-border)] text-[var(--status-danger-text)] rounded-[var(--radius-md)] shadow-[var(--shadow-skeuo-key)] text-sm font-semibold hover:opacity-90 transition-opacity duration-150">
                            Delete
                        </button>
                    </div>
                </div>
            </div>
        )}

        {showLegalModal && (
            <div className="fixed inset-0 z-[200] bg-black/75 flex flex-col items-center justify-center p-6 animate-fade-in">
                <div ref={legalDialogRef} tabIndex={-1} role="dialog" aria-modal="true" aria-labelledby="legal-title" className="glass-sheet rounded-[var(--radius-lg)] p-5 w-full max-w-md max-h-[85vh] flex flex-col">
                    <div className="flex items-center justify-between pb-3.5 border-b border-[var(--border-default)] mb-4">
                        <div>
                            <h3 id="legal-title" className="text-base font-bold text-[var(--text-primary)]">Legal & Attribution</h3>
                            <p className="text-[var(--text-muted)] text-xs">100% Offline & Open Source</p>
                        </div>
                        <button
                            type="button"
                            onClick={() => setShowLegalModal(false)}
                            className="btn-ghost h-9 w-9 flex items-center justify-center text-lg"
                            aria-label="Close legal modal"
                        >
                            &times;
                        </button>
                    </div>

                    <div className="overflow-y-auto space-y-3 pr-1 text-xs text-[var(--text-secondary)] leading-relaxed">
                        <div className="inset-well p-3.5 space-y-1">
                            <h4 className="font-semibold text-[var(--text-primary)] text-sm">ZenV Core</h4>
                            <p>Copyright &copy; 2025 ashroxy. Licensed under the MIT License.</p>
                        </div>

                        <div className="inset-well p-3.5 space-y-1">
                            <h4 className="font-semibold text-[var(--text-primary)] text-sm">Vendored Typography</h4>
                            <p className="font-medium text-[var(--text-primary)]">Inter</p>
                            <p>Copyright &copy; 2016 The Inter Project Authors. SIL Open Font License 1.1.</p>
                            <p className="font-medium text-[var(--text-primary)] pt-1.5">JetBrains Mono</p>
                            <p>Copyright &copy; 2020 The JetBrains Mono Project Authors. SIL Open Font License 1.1.</p>
                        </div>

                        <div className="inset-well p-3.5 space-y-1">
                            <h4 className="font-semibold text-[var(--text-primary)] text-sm">Icons & Runtime</h4>
                            <p><strong>Lucide Icons:</strong> ISC License (Lucide Authors)</p>
                            <p><strong>React / React DOM:</strong> BSD-3-Clause (Meta Platforms, Inc.)</p>
                            <p><strong>Capacitor:</strong> MIT License (Ionic)</p>
                        </div>

                        <div className="inset-well p-3.5 space-y-1">
                            <h4 className="font-semibold text-[var(--text-primary)] text-sm">Privacy & Zero Network Claim</h4>
                            <p>
                                ZenV does not connect to any servers, cloud services, or external APIs. No telemetry or analytics are collected.
                                Release builds omit the Android INTERNET permission to guarantee offline operation at the OS level.
                            </p>
                        </div>
                    </div>

                    <div className="pt-4 border-t border-[var(--border-default)] mt-4">
                        <button
                            type="button"
                            onClick={() => setShowLegalModal(false)}
                            className="btn-primary w-full h-9 text-sm font-semibold"
                        >
                            Close
                        </button>
                    </div>
                </div>
            </div>
        )}

      </div>
    </div>
  );
};

export default SettingsPage;
