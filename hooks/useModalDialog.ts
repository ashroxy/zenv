// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy
import { useEffect, useRef } from 'react';

const FOCUSABLE = 'a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled)';

/**
 * Keyboard behaviour for a modal dialog: Escape closes it, focus moves into it
 * on open, stays inside while it is open, and returns to the opener on close.
 *
 * Put the returned ref on the `role="dialog"` element, with `tabIndex={-1}`.
 * The dialog itself takes the initial focus: a screen reader then announces its
 * title, no on-screen keyboard pops up, and a stray Enter cannot delete anything.
 */
export const useModalDialog = (isOpen: boolean, onClose: () => void) => {
  const dialogRef = useRef<HTMLDivElement>(null);

  // Kept apart from the key handler, which re-subscribes whenever `onClose`
  // changes: that must not pull focus back to the start of the dialog.
  useEffect(() => {
    const dialog = dialogRef.current;
    if (!isOpen || !dialog) return;

    const opener = document.activeElement;
    dialog.focus();

    // Other shortcuts, such as Ctrl+K for the vault search, can move focus too.
    const onFocusIn = (e: FocusEvent) => {
      if (!dialog.contains(e.target as Node)) dialog.focus();
    };
    document.addEventListener('focusin', onFocusIn);
    return () => {
      document.removeEventListener('focusin', onFocusIn);
      if (opener instanceof HTMLElement && opener.isConnected) opener.focus();
    };
  }, [isOpen]);

  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      // While composing text, Escape belongs to the input method.
      if (e.key === 'Escape' && !e.isComposing) {
        onClose();
        return;
      }
      const dialog = dialogRef.current;
      if (e.key !== 'Tab' || !dialog) return;

      const focusable = dialog.querySelectorAll<HTMLElement>(FOCUSABLE);
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      const active = document.activeElement;
      // Focus falls back to the page when the focused button becomes disabled.
      const atStart = active === first || active === dialog || !dialog.contains(active);
      const atEnd = active === last || !dialog.contains(active);
      if (e.shiftKey ? atStart : atEnd) {
        e.preventDefault();
        (e.shiftKey ? last : first)?.focus();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isOpen, onClose]);

  return dialogRef;
};
