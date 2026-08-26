import { ScanResult, Finding } from './types';
import { calculatePostureScore } from './scoring';
import { auditNetworkInfrastructure } from './checks/network-optimizer';

export async function runClientScan(targetUrl: string, onProgress?: (msg: string) => void): Promise<ScanResult> {
  const url = targetUrl.startsWith('http') ? targetUrl : `https://${targetUrl}`;
  const hostname = new URL(url).hostname;
  const findings: Finding[] = [];

  onProgress?.('Resolving host & checking security headers...');
  
  // 1. Check Protocol & Security Basics
  if (!url.startsWith('https://')) {
    findings.push({
      id: 'NO-HTTPS',
      title: 'Insecure Plain HTTP Protocol',
      severity: 'HIGH',
      description: 'The target does not enforce HTTPS communication by default.',
      remediation: 'Configure an SSL/TLS certificate and enforce HSTS with 301 redirects.'
    });
  }

  // 2. Fetch Target via Browser Mode
  try {
    onProgress?.('Analyzing exposed headers & policies...');
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 8000);

    const res = await fetch(url, {
      method: 'GET',
      mode: 'cors',
      signal: controller.signal
    }).catch(() => null);

    clearTimeout(timeout);

    if (res) {
      // Check Headers
      const hsts = res.headers.get('strict-transport-security');
      if (!hsts) {
        findings.push({
          id: 'MISSING-HSTS',
          title: 'Missing Strict-Transport-Security (HSTS)',
          severity: 'MEDIUM',
          description: 'HSTS header is missing, allowing potential SSL-stripping attacks.',
          remediation: 'Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'
        });
      }

      const csp = res.headers.get('content-security-policy');
      if (!csp) {
        findings.push({
          id: 'MISSING-CSP',
          title: 'Missing Content-Security-Policy (CSP)',
          severity: 'MEDIUM',
          description: 'No Content-Security-Policy defined, increasing exposure to XSS and data injection.',
          remediation: "Add a Content-Security-Policy header restricting script and connect sources."
        });
      }

      const xframe = res.headers.get('x-frame-options');
      if (!xframe && !csp?.includes('frame-ancestors')) {
        findings.push({
          id: 'CLICKJACKING-RISK',
          title: 'Missing Clickjacking Defense (X-Frame-Options)',
          severity: 'LOW',
          description: 'The application allows itself to be framed by external origins.',
          remediation: 'Add X-Frame-Options: DENY or frame-ancestors: \'none\''
        });
      }

      // 3. Network Infrastructure & Edge Profiling
      const networkFindings = await auditNetworkInfrastructure(url, res);
      findings.push(...networkFindings);
    }
  } catch {
    // If CORS prevents direct header inspection, add an informational finding
    findings.push({
      id: 'CORS-RESTRICTED',
      title: 'Browser Cross-Origin Protection Active',
      severity: 'LOW',
      description: 'Target origin restricts in-browser header inspections. Use the CLI engine for unrestricted deep scans.',
      remediation: 'Run: npx securityaudit-cli scan <target>'
    });
  }

  onProgress?.('Evaluating security posture score...');
  const score = calculatePostureScore(findings);

  return {
    target: hostname,
    scannedAt: new Date().toISOString(),
    score,
    findings,
    summary: {
      critical: findings.filter(f => f.severity === 'CRITICAL').length,
      high: findings.filter(f => f.severity === 'HIGH').length,
      medium: findings.filter(f => f.severity === 'MEDIUM').length,
      low: findings.filter(f => f.severity === 'LOW').length,
    }
  };
}
