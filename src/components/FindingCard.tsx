'use client';

import React, { useState } from 'react';
import { Finding } from '@/lib/types';
import { SeverityBadge } from './SeverityBadge';

interface FindingCardProps {
  finding: Finding;
}

export const FindingCard: React.FC<FindingCardProps> = ({ finding }) => {
  const [isOpen, setIsOpen] = useState(false);

  return (
    <div className="border border-zinc-800 bg-zinc-900/60 hover:bg-zinc-900/90 transition-colors rounded-xl overflow-hidden shadow-sm">
      <button
        onClick={() => setIsOpen(!isOpen)}
        className="w-full text-left p-4 flex items-center justify-between gap-4 focus:outline-none focus-visible:ring-1 focus-visible:ring-zinc-700"
      >
        <div className="flex items-center gap-3 flex-1 min-w-0">
          <SeverityBadge severity={finding.severity} />
          <div className="truncate">
            <span className="text-xs font-mono text-zinc-500 uppercase tracking-wider block">
              {finding.category}
            </span>
            <h4 className="text-sm font-semibold text-zinc-100 truncate mt-0.5">
              {finding.title}
            </h4>
          </div>
        </div>

        <div className="text-zinc-500 text-sm font-mono flex items-center gap-1.5 shrink-0">
          <span>{isOpen ? 'Close' : 'Details'}</span>
          <span className={`transform transition-transform duration-200 ${isOpen ? 'rotate-180' : ''}`}>
            ↓
          </span>
        </div>
      </button>

      {isOpen && (
        <div className="px-4 pb-4 pt-2 border-t border-zinc-800/80 space-y-3.5 text-xs">
          <div>
            <span className="font-semibold text-zinc-300 block mb-1">Description:</span>
            <p className="text-zinc-400 leading-relaxed">{finding.description}</p>
          </div>

          <div>
            <span className="font-semibold text-amber-400/90 block mb-1">Security Impact:</span>
            <p className="text-zinc-400 leading-relaxed">{finding.impact}</p>
          </div>

          <div>
            <span className="font-semibold text-emerald-400/90 block mb-1">Remediation:</span>
            <div className="bg-zinc-950 border border-zinc-800 rounded-lg p-3 font-mono text-zinc-300 overflow-x-auto">
              {finding.remediation}
            </div>
          </div>

          {finding.evidence && (
            <div>
              <span className="font-semibold text-zinc-400 block mb-1">Scanner Evidence:</span>
              <div className="bg-zinc-950/70 border border-zinc-800/50 rounded-lg p-2.5 font-mono text-zinc-400 text-[11px] break-all">
                {finding.evidence}
              </div>
            </div>
          )}

          {finding.referenceUrl && (
            <div className="pt-1">
              <a
                href={finding.referenceUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="text-blue-400 hover:text-blue-300 underline inline-flex items-center gap-1 font-mono"
              >
                Learn More Documentation →
              </a>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
