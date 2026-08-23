import { randomUUID } from 'crypto';
import { normalizeTargetUrl } from '../utils/url';
import { checkExposedFiles } from './checks/exposed-files';
import { checkHeaders } from './checks/headers';
import { checkSecretLeaks } from './checks/secret-scanner';
import { checkSSL } from './checks/ssl-checker';
import { checkFingerprints } from './checks/fingerprint';
import { checkAPIDiscovery } from './checks/api-discovery';
import { checkReflectedInput } from './checks/injection';
import { buildScanSummary, calculatePostureScore } from './scoring';
import { CheckContext, Finding, ScanResult } from './types';

export async function runScan(rawUrl: string): Promise<ScanResult> {
  const startTime = Date.now();
  const normalized = normalizeTargetUrl(rawUrl);

  const context: CheckContext = {
    targetUrl: normalized.url,
    hostname: normalized.hostname,
    origin: normalized.origin
  };

  // Run all modular checks concurrently
  const checkResults = await Promise.allSettled([
    checkHeaders(context),
    checkSSL(context),
    checkExposedFiles(context),
    checkSecretLeaks(context),
    checkFingerprints(context),
    checkAPIDiscovery(context),
    checkReflectedInput(context)
  ]);

  const findings: Finding[] = [];

  for (const result of checkResults) {
    if (result.status === 'fulfilled') {
      findings.push(...result.value);
    }
  }

  const severityOrder: Record<string, number> = {
    CRITICAL: 0,
    HIGH: 1,
    MEDIUM: 2,
    LOW: 3,
    INFO: 4
  };

  findings.sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity]);

  const summary = buildScanSummary(findings);
  const score = calculatePostureScore(findings);
  const durationMs = Date.now() - startTime;

  return {
    scanId: `SA-${randomUUID().replace(/-/g, '').slice(0, 8).toUpperCase()}`,
    targetUrl: normalized.url,
    hostname: normalized.hostname,
    scannedAt: new Date().toISOString(),
    durationMs,
    score,
    summary,
    findings
  };
}
