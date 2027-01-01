// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy
import type React from 'react';
import { useEffect, useRef, useState } from 'react';
import QRCode from 'qrcode';

interface QrCodeCanvasProps {
  value: string;
  size?: number;
  className?: string;
}

const QrCodeCanvas: React.FC<QrCodeCanvasProps> = ({ value, size = 216, className = '' }) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas || !value) return;
    let cancelled = false;
    setError(null);

    void QRCode.toCanvas(canvas, value, {
      width: size,
      margin: 2,
      errorCorrectionLevel: 'L',
      color: { dark: '#111110', light: '#FFFFFF' },
    }).catch((err: unknown) => {
      if (cancelled) return;
      const msg = err instanceof Error ? err.message : '';
      setError(msg.toLowerCase().includes('amount of data')
        ? 'Chain payload exceeds QR capacity. Use Copy Chain JSON or Download chain.json.'
        : msg || 'Unable to render QR code for this payload.');
    });

    return () => { cancelled = true; };
  }, [value, size]);

  return (
    <div className={`flex flex-col items-center justify-center ${className}`}>
      <canvas
        ref={canvasRef}
        aria-label="Capability lease chain QR code"
        className={error ? 'hidden' : 'rounded-[var(--radius-sm)] bg-white'}
      />
      {error && (
        <p className="text-xs text-[var(--status-warning-text)] text-center px-3 py-2">
          {error}
        </p>
      )}
    </div>
  );
};

export default QrCodeCanvas;
