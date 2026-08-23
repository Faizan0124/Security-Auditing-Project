'use client';

import React from 'react';

export const Header: React.FC = () => {
  return (
    <header className="sticky top-0 z-50 bg-[#0a0a0a]/88 backdrop-blur-xl border-b border-white/[0.04] py-4">
      <div className="max-w-[1280px] mx-auto px-5 sm:px-8 lg:px-16 flex items-center justify-between gap-6">
        <div className="flex items-center gap-3">
          <span className="font-['Space_Grotesk'] font-bold text-base text-white tracking-tight">
            Security Audit
          </span>
          <span className="w-1.5 h-1.5 rounded-full bg-[#10b981]" aria-hidden="true" />
          <span className="text-[11px] font-semibold tracking-wider text-[#8a8a8e] bg-[#1c1c1e] px-3 py-1 rounded-full whitespace-nowrap">
            Tier 1 · Free DAST
          </span>
        </div>

        <nav className="flex items-center gap-4">
          <span className="text-xs font-['Space_Grotesk'] text-[#8a8a8e]">
            External Black-Box Scanner
          </span>
        </nav>
      </div>
    </header>
  );
};
