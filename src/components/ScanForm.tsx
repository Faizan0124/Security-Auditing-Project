'use client';

import React, { useState } from 'react';
import { ScanResult } from '@/lib/types';

interface ScanFormProps {
  onScanStart?: () => void;
  onScanComplete?: (result: ScanResult) => void;
  onError?: (errorMessage: string) => void;
}

export const ScanForm: React.FC<ScanFormProps> = ({ onScanStart, onScanComplete, onError }) => {
  const [url, setUrl] = useState('');
  const [isLoading, setIsLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!url.trim() || isLoading) return;

    setIsLoading(true);
    onScanStart?.();

    try {
      const res = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: url.trim() })
      });

      const data = await res.json();

      if (!res.ok) {
        throw new Error(data.error || 'Security scan failed.');
      }

      onScanComplete?.(data as ScanResult);
    } catch (err: any) {
      onError?.(err.message || 'Could not connect to scanner API.');
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <form onSubmit={handleSubmit} className="w-full max-w-2xl mx-auto">
      <div className="relative flex items-center bg-zinc-900 border border-zinc-700/80 rounded-2xl p-1.5 shadow-2xl focus-within:border-zinc-500 transition-colors">
        <div className="pl-3.5 pr-2 text-zinc-500 font-mono text-sm select-none">
          https://
        </div>

        <input
          type="text"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          placeholder="example.com or your-domain.site"
          disabled={isLoading}
          required
          className="w-full bg-transparent text-sm text-zinc-100 placeholder-zinc-500 focus:outline-none disabled:opacity-50 font-mono py-2"
        />

        <button
          type="submit"
          disabled={isLoading || !url.trim()}
          className="shrink-0 bg-white hover:bg-zinc-200 text-zinc-950 font-semibold px-5 py-2.5 rounded-xl text-sm transition-all disabled:opacity-40 disabled:cursor-not-allowed flex items-center gap-2 shadow-sm"
        >
          {isLoading ? (
            <>
              <span className="w-4 h-4 border-2 border-zinc-950/20 border-t-zinc-950 rounded-full animate-spin" />
              <span>Scanning...</span>
            </>
          ) : (
            <span>Run Audit</span>
          )}
        </button>
      </div>
    </form>
  );
};
