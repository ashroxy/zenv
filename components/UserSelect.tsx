// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2025 ashroxy
import type React from 'react';
import { useEffect, useState } from 'react';
import type { UserProfile } from '../types';
import { Plus, User, Trash2, ArrowRight, AlertTriangle } from './Icons';

interface UserSelectProps {
  users: UserProfile[];
  onSelect: (user: UserProfile) => void;
  onCreate: (name: string) => void;
  onDelete: (id: string) => void;
}

const UserSelect: React.FC<UserSelectProps> = ({ users, onSelect, onCreate, onDelete }) => {
  const [isCreating, setIsCreating] = useState(false);
  const [newName, setNewName] = useState('');
  const [createError, setCreateError] = useState<string | null>(null);
  const [deleteConfirm, setDeleteConfirm] = useState<{show: boolean; user: UserProfile | null}>({show: false, user: null});

  useEffect(() => {
    if (!deleteConfirm.show) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setDeleteConfirm({ show: false, user: null });
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [deleteConfirm.show]);

  const handleCreate = (e: React.FormEvent) => {
    e.preventDefault();
    setCreateError(null);
    const trimmed = newName.trim();
    if (!trimmed) {
      setCreateError('Profile name cannot be empty.');
      return;
    }
    try {
      onCreate(trimmed);
      setNewName('');
      setIsCreating(false);
    } catch (err) {
      setCreateError(err instanceof Error ? err.message : 'Could not create profile.');
    }
  };

  const getAvatarGradient = (name: string) => {
    let hash = 0;
    for (let i = 0; i < name.length; i++) hash = name.charCodeAt(i) + ((hash << 5) - hash);
    const h = Math.abs(hash % 360);
    return `linear-gradient(135deg, hsl(${h}, 60%, 28%), hsl(${h + 40}, 60%, 18%))`;
  };

  return (
    <div className="h-full w-full flex flex-col items-center justify-center p-6 animate-fade-in relative z-20">
      <div className="text-center mb-10">
        <h1 className="text-4xl font-bold text-[var(--text-primary)] mb-2 tracking-tight">Who is this?</h1>
        <p className="text-[var(--text-secondary)] text-sm">Select a secure profile to continue</p>
      </div>

      <div className="w-full max-w-sm space-y-3">
        {users.map(user => (
          <div
            key={user.id}
            onClick={() => onSelect(user)}
            className="surface-card group relative p-4 hover:border-[var(--border-strong)] transition-[border-color,transform] duration-150 active:scale-[0.99] cursor-pointer flex items-center gap-3.5 overflow-hidden"
          >
            <div
              className="w-10 h-10 rounded-[var(--radius-md)] flex items-center justify-center text-white border border-[var(--border-default)] shadow-[var(--shadow-xs)] shrink-0"
              style={{ background: getAvatarGradient(user.name) }}
            >
              <User size={18} />
            </div>
            <div className="flex-1 min-w-0">
              <h3 className="text-[var(--text-primary)] font-medium text-base truncate">{user.name}</h3>
              <p className="text-[var(--text-muted)] text-xs">Profile</p>
            </div>
            <div className="flex items-center gap-1.5">
              <ArrowRight size={18} className="text-[var(--text-muted)] group-hover:text-[var(--text-primary)] transition-colors duration-150" />
              {users.length > 1 && (
                <button
                  type="button"
                  onClick={(e) => { e.stopPropagation(); setDeleteConfirm({show: true, user}); }}
                  aria-label={`Delete ${user.name}`}
                  className="h-9 w-9 inline-flex items-center justify-center rounded-[var(--radius-md)] text-[var(--text-muted)] hover:text-[var(--status-danger-text)] hover:bg-[var(--status-danger-bg)] transition-[background-color,color] duration-150 z-10"
                >
                  <Trash2 size={16} />
                </button>
              )}
            </div>
          </div>
        ))}
        {isCreating ? (
          <div className="space-y-2 animate-slide-up">
            <form onSubmit={handleCreate} className="surface-card border-[var(--border-strong)] p-2 flex items-center gap-1">
              <input
                autoFocus
                type="text"
                value={newName}
                onChange={e => { setNewName(e.target.value); setCreateError(null); }}
                placeholder="Profile Name (e.g. Office)"
                aria-label="New profile name"
                className="input-field flex-1 h-9 px-3 text-sm"
              />
              <button
                type="button"
                onClick={() => { setIsCreating(false); setNewName(''); setCreateError(null); }}
                className="btn-ghost h-9 px-3 text-xs font-medium"
                aria-label="Cancel creating profile"
              >
                Cancel
              </button>
              <button
                type="submit"
                aria-label="Save profile"
                className="btn-primary h-9 w-9 inline-flex items-center justify-center"
              >
                <ArrowRight size={18} />
              </button>
            </form>
            {createError && (
              <p role="alert" className="flex items-center gap-1.5 text-xs bg-[var(--status-danger-bg)] border border-[var(--status-danger-border)] text-[var(--status-danger-text)] rounded-[var(--radius-md)] px-3 py-2">
                <AlertTriangle size={14} className="shrink-0" />
                <span>{createError}</span>
              </p>
            )}
          </div>
        ) : (
          <button
            type="button"
            onClick={() => { setIsCreating(true); setCreateError(null); }}
            className="btn-secondary w-full h-11 rounded-[var(--radius-lg)] border-dashed border-[var(--border-strong)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] flex items-center justify-center gap-2 text-sm font-medium"
          >
            <Plus size={18} />
            <span>Add Profile</span>
          </button>
        )}
      </div>

      {deleteConfirm.show && deleteConfirm.user && (
        <div className="fixed inset-0 z-[200] bg-black/75 flex flex-col items-center justify-center p-6 animate-fade-in">
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="delete-profile-title"
            className="glass-sheet border-[var(--status-danger-border)] rounded-[var(--radius-lg)] p-6 w-full max-w-sm"
          >
            <h3 id="delete-profile-title" className="text-lg font-bold text-[var(--status-danger-text)] mb-2 text-center">Delete Profile?</h3>
            <p className="text-[var(--text-secondary)] text-sm mb-6 text-center">This will permanently delete &ldquo;{deleteConfirm.user.name}&rdquo; and all its passwords.</p>
            <div className="flex gap-3">
              <button
                type="button"
                onClick={() => setDeleteConfirm({show: false, user: null})}
                className="btn-secondary flex-1 h-9 text-sm font-medium"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => { onDelete(deleteConfirm.user!.id); setDeleteConfirm({show: false, user: null}); }}
                className="flex-1 h-9 bg-[var(--status-danger-bg)] border border-[var(--status-danger-border)] text-[var(--status-danger-text)] shadow-[var(--shadow-skeuo-key)] hover:opacity-90 rounded-[var(--radius-md)] text-sm font-medium transition-opacity duration-150"
              >
                Delete
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default UserSelect;
