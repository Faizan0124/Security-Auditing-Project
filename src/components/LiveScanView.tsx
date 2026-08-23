'use client';

import React from 'react';

interface LiveScanViewProps {
  targetUrl: string;
  onCancel: () => void;
}

export const LiveScanView: React.FC<LiveScanViewProps> = ({ targetUrl, onCancel }) => {
  return (
    <div className="max-w-[1280px] mx-auto px-5 sm:px-8 lg:px-16 w-full flex flex-col gap-0">
      <section className="py-8 pb-6 flex flex-col gap-4">
        <div className="flex items-start justify-between gap-6 flex-wrap">
          <div className="flex flex-col gap-2">
            <h1 className="font-['Space_Grotesk'] text-2xl sm:text-3xl font-bold tracking-tight text-white">
              Auditing {targetUrl}
            </h1>
            <p className="text-[13px] text-[#8a8a8e]">
              Passive DAST in progress — headers, TLS, exposed dotfiles, and leaked token detection.
            </p>
          </div>
          <div className="inline-flex items-center gap-2 bg-[#1c1c1e] px-4 py-2 rounded-full">
            <span className="font-['Space_Grotesk'] text-[13px] text-white">{targetUrl}</span>
          </div>
        </div>

        <div className="flex items-center gap-6 flex-wrap py-1">
          <span className="inline-flex items-center gap-2 text-xs font-semibold text-[#10b981] bg-[#10b981]/15 px-3 py-1 rounded-full">
            <span className="w-1.5 h-1.5 rounded-full bg-[#10b981] animate-pulse" />
            Scan in progress
          </span>
          <div className="flex items-center gap-2 text-xs text-[#8a8a8e]">
            <span>Scan ID:</span>
            <span className="font-['Space_Grotesk'] text-white font-semibold">SA-9941-DK1</span>
          </div>
        </div>
      </section>

      <section className="flex flex-col gap-6 pb-16">
        <div className="bg-[#3f4d80] rounded-3xl p-6 sm:p-10 grid grid-cols-1 md:grid-cols-[300px_1fr] gap-10 items-center">
          <div className="flex flex-col items-center justify-center gap-4 text-center">
            <div className="relative w-48 h-48">
              <svg className="w-full h-full -rotate-90" viewBox="0 0 200 200">
                <circle cx="100" cy="100" r="86" fill="none" stroke="rgba(255,255,255,0.08)" strokeWidth="14" />
                <circle
                  cx="100"
                  cy="100"
                  r="86"
                  fill="none"
                  stroke="#3d5afe"
                  strokeWidth="14"
                  strokeDasharray="540.35"
                  strokeDashoffset={540.35 * (1 - 0.64)}
                  strokeLinecap="round"
                />
              </svg>
              <div className="absolute inset-0 flex flex-col items-center justify-center">
                <span className="font-['Space_Grotesk'] text-4xl font-bold text-[#3d5afe]">64%</span>
                <span className="text-[13px] text-[#8a8a8e]">Complete</span>
              </div>
            </div>
            <div className="flex items-center justify-between w-48 text-[11px] text-[#8a8a8e] uppercase tracking-wider">
              <span>Start</span>
              <span>Done</span>
            </div>
          </div>

          <div className="flex flex-col gap-4 min-w-0">
            <div className="flex items-center justify-between gap-4 flex-wrap">
              <div>
                <span className="text-[11px] font-bold tracking-wider uppercase text-[#8a8a8e]">Live Probe Log</span>
                <div className="font-['Space_Grotesk'] text-xl font-bold text-white">00:03.4 elapsed</div>
              </div>
              <button
                onClick={onCancel}
                className="inline-flex items-center gap-2 text-xs font-semibold text-[#8a8a8e] hover:text-white bg-white/5 hover:bg-white/10 px-4 py-2 rounded-full transition"
              >
                Cancel scan
              </button>
            </div>

            <div className="bg-[#080808] rounded-2xl p-5 flex flex-col gap-3 min-h-[220px]">
              <div className="flex items-center gap-3 font-['Space_Grotesk'] text-[13px] text-white">
                <span className="text-[#10b981]">✓</span>
                <span className="flex-1">[+] Probing HTTP security headers...</span>
                <span className="text-[11px] text-[#8a8a8e]">118ms</span>
              </div>
              <div className="flex items-center gap-3 font-['Space_Grotesk'] text-[13px] text-white">
                <span className="text-[#10b981]">✓</span>
                <span className="flex-1">[+] Handshaking TLS / SSL certificates...</span>
                <span className="text-[11px] text-[#8a8a8e]">214ms</span>
              </div>
              <div className="flex items-center gap-3 font-['Space_Grotesk'] text-[13px] text-white">
                <span className="text-[#3d5afe] animate-spin">⟳</span>
                <span className="flex-1">[+] Scanning unlinked dotfiles (.env, .git)...</span>
                <span className="text-[11px] text-[#8a8a8e]">—</span>
              </div>
              <div className="flex items-center gap-3 font-['Space_Grotesk'] text-[13px] text-[#8a8a8e]/40">
                <span>○</span>
                <span className="flex-1">[+] Extracting & parsing JavaScript bundles...</span>
                <span className="text-[11px] text-[#8a8a8e]">—</span>
              </div>
            </div>
          </div>
        </div>

        <div className="bg-[#1c1c1e] rounded-3xl p-6 flex flex-col">
          <div className="flex items-center justify-between gap-4 mb-4">
            <h2 className="text-base font-bold text-white">Probe Checklist</h2>
            <span className="text-xs text-[#8a8a8e]">2 of 4 complete</span>
          </div>
          <div className="divide-y divide-white/5">
            <div className="py-4 flex items-center justify-between">
              <div>
                <div className="text-sm font-semibold text-white">HTTP security headers</div>
                <div className="text-xs text-[#8a8a8e]">CSP · HSTS · X-Frame-Options · Referrer-Policy</div>
              </div>
              <span className="text-[11px] font-bold uppercase text-[#10b981] bg-[#10b981]/15 px-3 py-1 rounded-full">
                Done · 118ms
              </span>
            </div>
            <div className="py-4 flex items-center justify-between">
              <div>
                <div className="text-sm font-semibold text-white">TLS / SSL certificate chain</div>
                <div className="text-xs text-[#8a8a8e]">Cipher suite · expiry · trust path</div>
              </div>
              <span className="text-[11px] font-bold uppercase text-[#10b981] bg-[#10b981]/15 px-3 py-1 rounded-full">
                Done · 214ms
              </span>
            </div>
            <div className="py-4 flex items-center justify-between">
              <div>
                <div className="text-sm font-semibold text-white">Unlinked dotfile exposure</div>
                <div className="text-xs text-[#8a8a8e]">.env · .git/config · .DS_Store</div>
              </div>
              <span className="text-[11px] font-bold uppercase text-[#3d5afe] bg-[#3d5afe]/15 px-3 py-1 rounded-full">
                Scanning
              </span>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
};
