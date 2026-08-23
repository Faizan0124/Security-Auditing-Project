export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export type FindingCategory =
  | 'HTTP Headers'
  | 'SSL/TLS'
  | 'Exposed Files'
  | 'Leaked Secrets'
  | 'DNS & Infrastructure'
  | 'General';

export interface Finding {
  id: string;
  category: FindingCategory;
  severity: Severity;
  title: string;
  description: string;
  impact: string;
  remediation: string;
  referenceUrl?: string;
  evidence?: string;
}

export interface ScanSummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  total: number;
}

export interface ScanResult {
  scanId: string;
  targetUrl: string;
  hostname: string;
  scannedAt: string;
  durationMs: number;
  score: number;
  summary: ScanSummary;
  findings: Finding[];
}

export interface CheckContext {
  targetUrl: string;
  hostname: string;
  origin: string;
}
