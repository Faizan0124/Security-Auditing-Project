'use client';

import { Terminal, ArrowRight } from 'lucide-react';

export function Tier2Banner() {
  return (
    <div className="relative overflow-hidden rounded-2xl glass p-8 my-8 group">
      {/* Background glow effects */}
      <div className="absolute top-0 right-0 w-64 h-64 bg-primary/20 rounded-full blur-3xl -translate-y-1/2 translate-x-1/2"></div>
      <div className="absolute bottom-0 left-0 w-64 h-64 bg-purple-500/20 rounded-full blur-3xl translate-y-1/2 -translate-x-1/2"></div>
      
      <div className="relative z-10 flex flex-col md:flex-row items-center justify-between gap-6">
        <div className="flex-1">
          <div className="flex items-center gap-3 mb-3">
            <div className="bg-zinc-800 p-2 rounded-lg border border-zinc-700">
              <Terminal className="w-5 h-5 text-primary" />
            </div>
            <h3 className="text-xl font-bold text-white tracking-tight">Need deeper analysis?</h3>
          </div>
          <p className="text-zinc-400 max-w-xl">
            The web scanner provides a high-level overview. For authenticated scans, API fuzzing, and CI/CD integration, upgrade to our advanced CLI scanner.
          </p>
        </div>
        
        <button className="whitespace-nowrap bg-white text-zinc-950 hover:bg-zinc-200 font-semibold py-3 px-6 rounded-xl transition-all duration-300 flex items-center gap-2 group-hover:shadow-[0_0_20px_rgba(255,255,255,0.3)]">
          Download CLI
          <ArrowRight className="w-4 h-4 group-hover:translate-x-1 transition-transform" />
        </button>
      </div>
    </div>
  );
}
