
/** @vitest-environment jsdom */

import { act, createElement, useEffect } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { useAutoLock } from './useAutoLock';

Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });

type Options = {
  masterKey: string;
  showIntro: boolean;
  setShowIntro: (show: boolean) => void;
  onLock: () => void;
};

type HookResult = ReturnType<typeof useAutoLock>;

let result: HookResult;
let root: Root | undefined;
let container: HTMLDivElement | undefined;

function Harness({
  options,
  onResult,
}: {
  options: Options;
  onResult: (value: HookResult) => void;
}) {
  const hookResult = useAutoLock(options);

  useEffect(() => {
    onResult(hookResult);
  }, [hookResult, onResult]);

  return null;
}

function mountHook(masterKey = 'test-key') {
  const options: Options = {
    masterKey,
    showIntro: false,
    setShowIntro: vi.fn(),
    onLock: vi.fn(),
  };

  container = document.createElement('div');
  document.body.appendChild(container);
  root = createRoot(container);

  const onResult = (value: HookResult) => {
    result = value;
  };

  act(() => {
    root!.render(createElement(Harness, { options, onResult }));
  });

  return { options, getResult: () => result };
}

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(new Date('2026-12-30T00:00:00Z'));
});

afterEach(() => {
  if (root) {
    act(() => root!.unmount());
    root = undefined;
  }

  container?.remove();
  container = undefined;

  Object.defineProperty(document, 'visibilityState', {
    configurable: true,
    value: 'visible',
  });
  Object.defineProperty(document, 'hidden', {
    configurable: true,
    value: false,
  });

  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe('useAutoLock', () => {
  it('locks after the idle timeout', async () => {
    const { options } = mountHook();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(130_000);
    });

    expect(options.onLock).toHaveBeenCalled();
  });

  it('resets the idle timeout after user activity', async () => {
    const { options } = mountHook();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(110_000);
    });

    act(() => {
      window.dispatchEvent(new Event('mousemove'));
    });

    await act(async () => {
      await vi.advanceTimersByTimeAsync(120_000);
    });

    expect(options.onLock).not.toHaveBeenCalled();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(10_000);
    });

    expect(options.onLock).toHaveBeenCalled();
  });

  it('does not auto-lock when the master key is empty', async () => {
    const { options } = mountHook('');

    await act(async () => {
      await vi.advanceTimersByTimeAsync(180_000);
    });

    expect(options.onLock).not.toHaveBeenCalled();
  });

  it('activates and dismisses the privacy screen', () => {
    const { getResult } = mountHook();

    act(() => {
      window.dispatchEvent(new Event('blur'));
    });

    expect(getResult().isPrivacyActive).toBe(true);

    act(() => {
      getResult().dismissPrivacy();
    });

    expect(getResult().isPrivacyActive).toBe(false);
  });

  it('locks and activates privacy when the document becomes hidden', () => {
    const { options, getResult } = mountHook();

    Object.defineProperty(document, 'visibilityState', {
      configurable: true,
      value: 'hidden',
    });
    Object.defineProperty(document, 'hidden', {
      configurable: true,
      value: true,
    });

    act(() => {
      document.dispatchEvent(new Event('visibilitychange'));
    });

    expect(options.onLock).toHaveBeenCalledTimes(1);
    expect(getResult().isPrivacyActive).toBe(true);
  });

  it('restores the intro and dismisses privacy when the document becomes visible', () => {
    const { options, getResult } = mountHook();

    Object.defineProperty(document, 'visibilityState', {
      configurable: true,
      value: 'hidden',
    });
    Object.defineProperty(document, 'hidden', {
      configurable: true,
      value: true,
    });

    act(() => {
      document.dispatchEvent(new Event('visibilitychange'));
    });

    expect(getResult().isPrivacyActive).toBe(true);

    Object.defineProperty(document, 'visibilityState', {
      configurable: true,
      value: 'visible',
    });
    Object.defineProperty(document, 'hidden', {
      configurable: true,
      value: false,
    });

    act(() => {
      document.dispatchEvent(new Event('visibilitychange'));
    });

    expect(options.setShowIntro).toHaveBeenCalledWith(true);
    expect(getResult().isPrivacyActive).toBe(false);
  });
  it('clears the idle timer when unmounted', async () => {
    const { options } = mountHook();

    act(() => {
      root!.unmount();
    });
    root = undefined;

    await act(async () => {
      await vi.advanceTimersByTimeAsync(180_000);
    });

    expect(options.onLock).not.toHaveBeenCalled();
  });
});
