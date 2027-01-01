// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2025 ashroxy
import type React from 'react';
import { useEffect, useState } from 'react';
import { Shield, Lock } from './Icons';

interface IntroProps {
  onComplete: () => void;
}

const Intro: React.FC<IntroProps> = ({ onComplete }) => {
  const [displayText, setDisplayText] = useState('');
  const [opacity, setOpacity] = useState(1);
  const targetText = 'ZENV';

  useEffect(() => {
    const chars = 'XYZ010101#@!&$';
    let iteration = 0;
    let interval: ReturnType<typeof setInterval> | null = null;
    const startTimeout = setTimeout(() => {
      interval = setInterval(() => {
        setDisplayText(
          targetText
            .split('')
            .map((_, index) => {
              if (index < iteration) {
                return targetText[index];
              }
              return chars[Math.floor(Math.random() * chars.length)];
            })
            .join('')
        );

        if (iteration >= targetText.length) {
          if (interval !== null) clearInterval(interval);
          setTimeout(() => {
            setOpacity(0);
            setTimeout(onComplete, 800);
          }, 1000);
        }

        iteration += 1 / 4;
      }, 50);
    }, 300);

    return () => {
      clearTimeout(startTimeout);
      if (interval !== null) clearInterval(interval);
    };
  }, [onComplete]);

  return (
    <div
      onClick={onComplete}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ' || e.key === 'Escape') {
          e.preventDefault();
          onComplete();
        }
      }}
      role="button"
      tabIndex={0}
      aria-label="Skip introduction"
      className="fixed inset-0 z-[100] bg-[var(--bg-canvas)] flex flex-col items-center justify-center transition-opacity duration-700 ease-out cursor-pointer select-none"
      style={{ opacity }}
    >
      <div className="relative z-10 flex flex-col items-center px-6 text-center">
        <div className="surface-card mb-8 relative p-4">
          <Shield size={56} className="text-[var(--text-primary)]" strokeWidth={1.5} />
          <div className="inset-well absolute -bottom-2 -right-2 text-[var(--text-primary)] p-1.5 border-[var(--border-strong)]">
            <Lock size={14} />
          </div>
        </div>

        <h1 className="text-5xl font-black text-[var(--text-primary)] tracking-[0.2em] font-mono mb-2">
          {displayText || '....'}
        </h1>

        <div className="inset-well h-1 w-36 overflow-hidden mt-5">
          <div className="h-full bg-[var(--accent-primary)] animate-[loading_2s_ease-in-out_forwards] w-full origin-left scale-x-0"></div>
        </div>

        <p className="mt-4 max-w-md text-xs text-[var(--text-muted)] font-mono tracking-wider uppercase leading-relaxed">
          Airgapped Capability Authority &middot; Attenuatable Agent Leases &middot; Merkle-DAG &amp; ML-KEM-768
        </p>
      </div>
    </div>
  );
};

export default Intro;
