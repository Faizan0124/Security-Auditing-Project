'use client';

import React, { useState } from 'react';
import { ScanResult } from '@/lib/types';
import { formatToSARIF } from '@/lib/scoring';

interface ResultsDashboardViewProps {
  result: ScanResult;
  onNewScan: () => void;
}

export const ResultsDashboardView: React.FC<ResultsDashboardViewProps> = ({ result, onNewScan }) => {
  const [activeTab, setActiveTab] = useState<'ALL' | 'CRITICAL_HIGH' | 'HEADERS' | 'SECRETS' | 'FILES'>('ALL');
  const [openItems, setOpenItems] = useState<Record<string, boolean>>({ [result.findings[0]?.id || '']: true });

  const toggleItem = (id: string) => {
    setOpenItems((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const handleDownloadSARIF = () => {
    const sarif = formatToSARIF(result);
    const blob = new Blob([JSON.stringify(sarif, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `audit-${result.scanId}.sarif`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const filteredFindings = result.findings.filter((f) => {
    if (activeTab === 'CRITICAL_HIGH') return f.severity === 'CRITICAL' || f.severity === 'HIGH';
    if (activeTab === 'HEADERS') return f.category === 'HTTP Headers';
    if (activeTab === 'SECRETS') return f.category === 'Leaked Secrets';
    if (activeTab === 'FILES') return f.category === 'Exposed Files';
    return true;
  });

  return (
    <div className="max-w-[1280px] mx-auto px-5 sm:px-8 lg:px-16 w-full flex flex-col gap-0">
      <section className="py-8 pb-6 flex flex-col gap-4">
        <div className="flex items-start justify-between gap-6 flex-wrap">
          <div>
            <h1 className="font-['Space_Grotesk'] text-2xl sm:text-3xl font-bold tracking-tight text-white">
              Scan Results Dashboard
            </h1>
            <p className="font-['Space_Grotesk'] text-[13px] text-[#8a8a8e] mt-1">{result.targetUrl}</p>
          </div>
          <div className="flex items-center gap-3">
            <button
              onClick={handleDownloadSARIF}
              className="inline-flex items-center gap-2 text-xs font-semibold text-white bg-white/5 hover:bg-white/10 px-4 py-2 rounded-full transition"
            >
              Export SARIF
            </button>
            <button
              onClick={() => window.print()}
              className="inline-flex items-center gap-2 text-xs font-semibold text-white bg-white/5 hover:bg-white/10 px-4 py-2 rounded-full transition"
            >
              Export PDF
            </button>
            <button
              onClick={onNewScan}
              className="inline-flex items-center gap-2 text-xs font-semibold text-white bg-[#3d5afe] hover:bg-[#4b65ff] px-4 py-2 rounded-full transition"
            >
              New Scan
            </button>
          </div>
        </div>

        <div className="flex items-center gap-6 flex-wrap py-1 text-xs text-[#8a8a8e]">
          <span className="inline-flex items-center gap-2 font-semibold text-[#10b981] bg-[#10b981]/15 px-3 py-1 rounded-full">
            Scanned in {result.durationMs}ms
          </span>
          <div>
            Target: <span className="font-['Space_Grotesk'] text-white font-semibold">{result.hostname}</span>
          </div>
          <div>
            Scan ID: <span className="font-['Space_Grotesk'] text-white font-semibold">{result.scanId}</span>
          </div>
        </div>
      </section>

      <section className="flex flex-col gap-6 pb-16">
        <div className="grid grid-cols-1 lg:grid-cols-[320px_1fr] gap-6">
          <div className="bg-[#3f4d80] rounded-3xl p-6 flex flex-col items-center justify-center gap-4 text-center">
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
                  strokeDashoffset={540.35 * (1 - result.score / 100)}
                  strokeLinecap="round"
                />
              </svg>
              <div className="absolute inset-0 flex flex-col items-center justify-center">
                <span className="font-['Space_Grotesk'] text-4xl font-bold text-[#3d5afe]">{result.score}</span>
                <span className="text-[13px] text-[#8a8a8e] font-semibold">
                  Grade {result.score >= 90 ? 'A' : result.score >= 75 ? 'B' : result.score >= 60 ? 'C' : 'F'}
                </span>
              </div>
            </div>
            <span className="text-[13px] text-[#8a8a8e]">Security posture score</span>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
            <div className="bg-[#1c1c1e] rounded-2xl p-5 flex flex-col gap-3">
              <div className="flex items-center gap-2">
                <span className="w-2 h-2 rounded-full bg-[#ef4444]" />
                <span className="text-xs font-bold uppercase tracking-wider text-[#8a8a8e]">Critical</span>
              </div>
              <span className="font-['Space_Grotesk'] text-4xl font-bold text-white">{result.summary.critical}</span>
              <div className="h-1.5 rounded-full bg-white/5 overflow-hidden">
                <div
                  className="h-full bg-[#ef4444] rounded-full"
                  style={{ width: `${Math.min(result.summary.critical * 25, 100)}%` }}
                />
              </div>
            </div>

            <div className="bg-[#1c1c1e] rounded-2xl p-5 flex flex-col gap-3">
              <div className="flex items-center gap-2">
                <span className="w-2 h-2 rounded-full bg-[#f97316]" />
                <span className="text-xs font-bold uppercase tracking-wider text-[#8a8a8e]">High</span>
              </div>
              <span className="font-['Space_Grotesk'] text-4xl font-bold text-white">{result.summary.high}</span>
              <div className="h-1.5 rounded-full bg-white/5 overflow-hidden">
                <div
                  className="h-full bg-[#f97316] rounded-full"
                  style={{ width: `${Math.min(result.summary.high * 20, 100)}%` }}
                />
              </div>
            </div>

            <div className="bg-[#1c1c1e] rounded-2xl p-5 flex flex-col gap-3">
              <div className="flex items-center gap-2">
                <span className="w-2 h-2 rounded-full bg-[#f59e0b]" />
                <span className="text-xs font-bold uppercase tracking-wider text-[#8a8a8e]">Medium</span>
              </div>
              <span className="font-['Space_Grotesk'] text-4xl font-bold text-white">{result.summary.medium}</span>
              <div className="h-1.5 rounded-full bg-white/5 overflow-hidden">
                <div
                  className="h-full bg-[#f59e0b] rounded-full"
                  style={{ width: `${Math.min(result.summary.medium * 15, 100)}%` }}
                />
              </div>
            </div>

            <div className="bg-[#1c1c1e] rounded-2xl p-5 flex flex-col gap-3">
              <div className="flex items-center gap-2">
                <span className="w-2 h-2 rounded-full bg-[#3b82f6]" />
                <span className="text-xs font-bold uppercase tracking-wider text-[#8a8a8e]">Low / Info</span>
              </div>
              <span className="font-['Space_Grotesk'] text-4xl font-bold text-white">
                {result.summary.low + result.summary.info}
              </span>
              <div className="h-1.5 rounded-full bg-white/5 overflow-hidden">
                <div
                  className="h-full bg-[#3b82f6] rounded-full"
                  style={{ width: `${Math.min((result.summary.low + result.summary.info) * 10, 100)}%` }}
                />
              </div>
            </div>
          </div>
        </div>

        {/* Findings Accordion List */}
        <div className="bg-[#1c1c1e] rounded-3xl p-6 flex flex-col gap-5">
          <div className="flex items-center justify-between gap-4 flex-wrap">
            <h2 className="text-base font-bold text-white">Findings</h2>
            <div className="flex items-center gap-1 bg-white/5 p-1 rounded-full flex-wrap">
              {[
                { id: 'ALL', label: 'All' },
                { id: 'CRITICAL_HIGH', label: 'Critical & High' },
                { id: 'HEADERS', label: 'Headers' },
                { id: 'SECRETS', label: 'Secrets' },
                { id: 'FILES', label: 'Files' }
              ].map((tab) => (
                <button
                  key={tab.id}
                  onClick={() => setActiveTab(tab.id as any)}
                  className={`text-xs font-semibold px-4 py-2 rounded-full transition ${
                    activeTab === tab.id ? 'bg-[#3d5afe] text-white' : 'text-[#8a8a8e] hover:text-white'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          <div className="divide-y divide-white/5">
            {filteredFindings.map((finding) => {
              const isOpen = !!openItems[finding.id];
              const badgeColor =
                finding.severity === 'CRITICAL'
                  ? 'text-[#ef4444] bg-[#ef4444]/15'
                  : finding.severity === 'HIGH'
                  ? 'text-[#f97316] bg-[#f97316]/15'
                  : finding.severity === 'MEDIUM'
                  ? 'text-[#f59e0b] bg-[#f59e0b]/15'
                  : 'text-[#3b82f6] bg-[#3b82f6]/15';

              return (
                <div key={finding.id} className="py-2">
                  <button
                    onClick={() => toggleItem(finding.id)}
                    className="w-full text-left py-3 flex items-center justify-between gap-4 group"
                  >
                    <div className="flex items-center gap-3 min-w-0">
                      <span className={`text-[11px] font-bold px-3 py-1 rounded-full uppercase shrink-0 ${badgeColor}`}>
                        {finding.severity}
                      </span>
                      <div className="truncate">
                        <div className="text-sm font-semibold text-white truncate">{finding.title}</div>
                        <div className="text-xs text-[#8a8a8e]">{finding.category}</div>
                      </div>
                    </div>
                    <span className={`text-[#8a8a8e] text-xs transition-transform ${isOpen ? 'rotate-180' : ''}`}>▼</span>
                  </button>

                  {isOpen && (
                    <div className="pt-2 pb-4 px-1 flex flex-col gap-4 text-xs text-[#8a8a8e]">
                      <div>
                        <span className="text-[11px] font-bold uppercase tracking-wider text-[#8a8a8e] block mb-1">
                          Impact
                        </span>
                        <p className="text-[#8a8a8e] leading-relaxed">{finding.impact}</p>
                      </div>

                      <div>
                        <span className="text-[11px] font-bold uppercase tracking-wider text-[#8a8a8e] block mb-1">
                          Remediation
                        </span>
                        <div className="bg-[#080808] rounded-xl p-4 flex items-start justify-between gap-3">
                          <code className="font-['Space_Grotesk'] text-xs text-[#7294ff] whitespace-pre-wrap break-all">
                            {finding.remediation}
                          </code>
                          <button
                            onClick={() => navigator.clipboard.writeText(finding.remediation)}
                            className="shrink-0 text-[11px] font-semibold text-[#8a8a8e] hover:text-white bg-white/5 px-3 py-1.5 rounded-full transition"
                          >
                            Copy
                          </button>
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>

        {/* Tier 2 Upsell Tile */}
        <div className="bg-radial-[ellipse_at_top_left] from-[#3d5afe]/20 to-[#1c1c1e] rounded-3xl p-8 grid grid-cols-1 lg:grid-cols-[1.2fr_1fr] gap-8 items-center">
          <div className="flex flex-col gap-3">
            <h3 className="font-['Space_Grotesk'] text-xl font-bold text-white">
              Scan private backend code, SQL & RLS rules
            </h3>
            <p className="text-[13px] text-[#8a8a8e] max-w-[480px]">
              Want to audit private APIs, raw SQL queries, and Supabase/Firebase RLS policies? The CLI runs locally
              against your source — nothing leaves your machine.
            </p>
            <button className="mt-2 inline-flex items-center gap-2 bg-white text-black font-bold text-[13px] px-6 py-3 rounded-full hover:brightness-90 transition w-fit">
              Download CLI & Start Free Code Audit
            </button>
          </div>

          <div className="bg-[#080808] rounded-2xl p-5 flex items-center justify-between gap-3">
            <code className="font-['Space_Grotesk'] text-[13px] text-white">
              <span className="text-[#10b981]">$</span> npx securityaudit-cli scan .
            </code>
            <button
              onClick={() => navigator.clipboard.writeText('npx securityaudit-cli scan .')}
              className="shrink-0 text-[11px] font-semibold text-[#8a8a8e] hover:text-white bg-white/5 px-3 py-1.5 rounded-full transition"
            >
              Copy
            </button>
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="py-8 border-t border-white/5 flex items-center justify-between gap-4 flex-wrap text-xs text-[#8a8a8e]">
        <p>© 2026 Security Audit. For authorized security testing only.</p>
        <div className="flex items-center gap-5">
          <a href="#" className="hover:text-white">Terms</a>
          <a href="#" className="hover:text-white">Privacy</a>
          <a href="#" className="hover:text-white">Responsible Disclosure</a>
        </div>
      </footer>
    </div>
  );
};
