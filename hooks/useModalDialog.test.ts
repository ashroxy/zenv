// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy
/** @vitest-environment jsdom */

import { act, createElement, useState, type ReactElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import EditAccountModal from '../components/EditAccountModal';
import SettingsPage from '../components/Settings';
import UserSelect from '../components/UserSelect';

Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });

const alice = { id: 'a', name: 'Alice', created: 0 };
const bob = { id: 'b', name: 'Bob', created: 0 };
const onWipe = vi.fn();
const onDelete = vi.fn();

// Like App, this passes a new `onClose` on every render.
function EditAccountPage() {
  const [isOpen, setIsOpen] = useState(false);
  return createElement(
    'div',
    null,
    createElement('button', { type: 'button', onClick: () => setIsOpen(true) }, 'Add account'),
    createElement('input', { id: 'outside' }),
    createElement(EditAccountModal, { isOpen, onClose: () => setIsOpen(false), onSave: vi.fn(), profileId: 'a' }),
  );
}

const settingsPage = () =>
  createElement(SettingsPage, {
    recipes: [], onImport: vi.fn(), onWipe, onLock: vi.fn(), onSwitchUser: vi.fn(), currentUser: alice,
  });
const userSelect = () =>
  createElement(UserSelect, { users: [alice, bob], onSelect: vi.fn(), onCreate: vi.fn(), onDelete });

interface DialogCase {
  title: string;
  page: () => ReactElement;
  opener: string;
  first: string;
  last: string;
}

const DIALOGS: DialogCase[] = [
  { title: 'New Item', page: () => createElement(EditAccountPage), opener: 'Add account', first: 'Close', last: 'Save Item' },
  { title: 'Delete All Data?', page: settingsPage, opener: 'Profile Reset', first: 'Cancel', last: 'Delete' },
  { title: 'Legal & Attribution', page: settingsPage, opener: 'Legal & Open Source', first: 'Close legal modal', last: 'Close' },
  { title: 'Delete Profile?', page: userSelect, opener: 'Delete Alice', first: 'Cancel', last: 'Delete' },
];

let root: Root;
let container: HTMLDivElement;

const nameOf = (el: Element | null) => el?.getAttribute('aria-label') ?? el?.textContent ?? '';
const findDialog = () => document.querySelector<HTMLElement>('[role="dialog"]');
const button = (name: string, scope: ParentNode = document) => {
  const found = [...scope.querySelectorAll('button')].find((b) => nameOf(b).startsWith(name));
  if (!found) throw new Error(`No button named ${name}`);
  return found;
};
/** Returns false when the page handled the key itself, as with a trapped Tab. */
const press = (key: string, init: KeyboardEventInit = {}) => {
  let browserDefault = true;
  act(() => {
    browserDefault = (document.activeElement ?? document.body).dispatchEvent(
      new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true, ...init }),
    );
  });
  return browserDefault;
};
const open = ({ page, opener }: Pick<DialogCase, 'page' | 'opener'>) => {
  act(() => root.render(page()));
  const trigger = button(opener);
  act(() => {
    trigger.focus();
    trigger.click();
  });
  return { trigger, dialog: findDialog()! };
};

beforeEach(() => {
  container = document.body.appendChild(document.createElement('div'));
  root = createRoot(container);
});

afterEach(() => {
  act(() => root.unmount());
  container.remove();
  vi.clearAllMocks();
});

describe.each(DIALOGS)('modal dialog: $title', (dialogCase) => {
  const { title, first, last } = dialogCase;

  it('is a labelled modal that takes focus when it opens', () => {
    const { dialog } = open(dialogCase);
    expect(dialog.getAttribute('aria-modal')).toBe('true');
    expect(document.getElementById(dialog.getAttribute('aria-labelledby')!)?.textContent).toBe(title);
    expect(document.activeElement).toBe(dialog);
  });

  it('closes on Escape and returns focus to the opener', () => {
    const { trigger } = open(dialogCase);
    press('Escape');
    expect(findDialog()).toBeNull();
    expect(document.activeElement).toBe(trigger);
  });

  it('keeps Tab and Shift+Tab inside', () => {
    const { dialog } = open(dialogCase);
    expect(press('Tab', { shiftKey: true })).toBe(false);
    expect(nameOf(document.activeElement)).toBe(last);
    expect(press('Tab')).toBe(false);
    expect(document.activeElement).toBe(button(first, dialog));
    expect(press('Tab')).toBe(true); // the browser moves on by itself
    expect(press('Tab', { shiftKey: true })).toBe(false);
    expect(nameOf(document.activeElement)).toBe(last);
  });

  it('gives every control a name', () => {
    const { dialog } = open(dialogCase);
    for (const control of dialog.querySelectorAll('button, input, textarea')) {
      expect(nameOf(control)).toMatch(/[a-z]{2}/i);
    }
  });
});

describe('useModalDialog', () => {
  const editCase = DIALOGS[0]!;

  it('does not move focus when the dialog re-renders', () => {
    const { dialog } = open(editCase);
    const increase = button('Increase version', dialog);
    act(() => {
      increase.focus();
      increase.click();
    });
    act(() => root.render(editCase.page()));
    expect(document.activeElement).toBe(increase);
  });

  it('brings focus back when something else takes it', () => {
    const { dialog } = open(editCase);
    act(() => document.getElementById('outside')!.focus());
    expect(document.activeElement).toBe(dialog);
  });

  it('recovers when the focused control disappears', () => {
    const { dialog } = open(editCase);
    act(() => (document.activeElement as HTMLElement).blur());
    expect(document.activeElement).toBe(document.body);
    expect(press('Tab')).toBe(false);
    expect(document.activeElement).toBe(button('Close', dialog));
  });

  it('leaves Escape to the input method while text is being composed', () => {
    open(editCase);
    press('Escape', { isComposing: true });
    expect(findDialog()).not.toBeNull();
  });

  it('never confirms a deletion on Escape', () => {
    open(DIALOGS[1]!);
    press('Escape');
    open(DIALOGS[3]!);
    press('Escape');
    expect(onWipe).not.toHaveBeenCalled();
    expect(onDelete).not.toHaveBeenCalled();
  });
});
