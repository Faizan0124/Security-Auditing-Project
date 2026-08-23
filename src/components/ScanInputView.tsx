'use client';

import React, { useState } from 'react';

interface ScanInputViewProps {
  onStartScan: (targetUrl: string) => void;
}

export const ScanInputView: React.FC<ScanInputViewProps> = ({ onStartScan }) => {
  const [url, setUrl] = useState('');

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (url.trim()) onStartScan(url.trim());
  };

  return (
    <div className="max-w-[1280px] mx-auto px-5 sm:px-8 lg:px-16 w-full flex flex-col items-center justify-center min-h-[calc(100vh-80px)]">
      <section className="flex flex-col items-center gap-8 w-full max-w-[640px] -mt-20">
        <div className="flex flex-col items-center gap-3 text-center">
          <h1 className="font-['Space_Grotesk'] text-3xl sm:text-4xl lg:text-5xl font-bold tracking-tight text-white">
            Web Security Scanner
          </h1>
          <p className="text-[14px] sm:text-[15px] text-[#8a8a8e] max-w-[500px]">
            Instant web security posture audit — headers, TLS, exposed dotfiles, leaked tokens.
          </p>
        </div>

        <div className="flex flex-col items-center gap-4 w-full">
          <form
            onSubmit={handleSubmit}
            className="flex items-center bg-[#1c1c1e] rounded-full pl-6 pr-2 py-2 w-full shadow-lg border border-white/5 focus-within:border-white/20 transition-colors"
          >
            <span className="font-['Space_Grotesk'] text-[14px] text-[#8a8a8e] shrink-0">https://</span>
            <input
              type="text"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="target-domain.com"
              className="flex-1 min-w-0 bg-transparent border-none outline-none font-['Space_Grotesk'] text-[14px] text-white px-3 py-3 placeholder-[#8a8a8e]"
            />
            <button
              type="submit"
              className="shrink-0 inline-flex items-center gap-2 bg-[#3d5afe] hover:bg-[#4b65ff] text-white font-semibold text-[14px] px-8 py-3.5 rounded-full transition-colors"
            >
              Run Audit
            </button>
          </form>

          <div className="flex items-center justify-center gap-3 flex-wrap">
            <button
              type="button"
              onClick={() => setUrl('example.com')}
              className="text-xs font-medium text-[#8a8a8e] hover:text-white bg-[#1c1c1e] hover:bg-[#2c2c2e] px-4 py-2 rounded-full transition"
            >
              Test with example.com
            </button>
            <button
              type="button"
              onClick={() => setUrl('staging.io')}
              className="text-xs font-medium text-[#8a8a8e] hover:text-white bg-[#1c1c1e] hover:bg-[#2c2c2e] px-4 py-2 rounded-full transition"
            >
              Test with staging.io
            </button>
          </div>
        </div>
      </section>
    </div>
  );
};
