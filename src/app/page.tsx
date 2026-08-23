'use client';

import React, { useState } from 'react';
import { ScanInputView } from '@/components/ScanInputView';
import { LiveScanView } from '@/components/LiveScanView';
import { ResultsDashboardView } from '@/components/ResultsDashboardView';
import { Header } from '@/components/Header';
import { ScanResult } from '@/lib/types';

type AppState = 'INPUT' | 'SCANNING' | 'RESULTS';

export default function Home() {
  const [appState, setAppState] = useState<AppState>('INPUT');
  const [targetUrl, setTargetUrl] = useState<string>('');
  const [scanResult, setScanResult] = useState<ScanResult | null>(null);
  const [abortController, setAbortController] = useState<AbortController | null>(null);

  const handleStartScan = async (url: string) => {
    setTargetUrl(url);
    setAppState('SCANNING');
    
    const controller = new AbortController();
    setAbortController(controller);

    try {
      const res = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url }),
        signal: controller.signal
      });

      const data = await res.json();

      if (!res.ok) {
        alert(data.error || 'Security scan failed.');
        setAppState('INPUT');
        return;
      }

      setScanResult(data as ScanResult);
      setAppState('RESULTS');
    } catch (err: any) {
      if (err.name === 'AbortError') {
        console.log('Scan cancelled by user.');
      } else {
        alert(err.message || 'Could not connect to scanner API.');
        setAppState('INPUT');
      }
    } finally {
      setAbortController(null);
    }
  };

  const handleCancel = () => {
    if (abortController) {
      abortController.abort();
    }
    setAppState('INPUT');
  };

  const handleNewScan = () => {
    setScanResult(null);
    setTargetUrl('');
    setAppState('INPUT');
  };

  return (
    <main className="min-h-screen bg-[#080808] text-white selection:bg-[#3d5afe]/30">
      <Header />

      {appState === 'INPUT' && (
        <ScanInputView onStartScan={handleStartScan} />
      )}
      
      {appState === 'SCANNING' && (
        <LiveScanView targetUrl={targetUrl} onCancel={handleCancel} />
      )}
      
      {appState === 'RESULTS' && scanResult && (
        <ResultsDashboardView result={scanResult} onNewScan={handleNewScan} />
      )}
    </main>
  );
}
