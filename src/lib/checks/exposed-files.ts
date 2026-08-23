import axios from 'axios';
import { SENSITIVE_PATHS } from '../../utils/constants';
import { CheckContext, Finding } from '../types';

export async function checkExposedFiles(context: CheckContext): Promise<Finding[]> {
  const findings: Finding[] = [];
  const origin = context.origin;

  const probePromises = SENSITIVE_PATHS.map(async (probe) => {
    const targetUrl = `${origin}${probe.path}`;

    try {
      const res = await axios.get(targetUrl, {
        timeout: 5000,
        validateStatus: () => true,
        maxRedirects: 0,
        headers: {
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 SecurityAuditBot/1.0'
        }
      });

      // Filter out SPA / soft-404 false positives (HTML pages returned with 200 OK)
      const isHtmlResponse =
        typeof res.data === 'string' &&
        (res.data.includes('<!DOCTYPE html') || res.data.includes('<html') || res.data.includes('<head>'));

      const isExactMatch =
        res.status === 200 &&
        !isHtmlResponse &&
        typeof res.data === 'string' &&
        res.data.trim().length > 0;

      if (isExactMatch) {
        findings.push({
          id: `EXP-PATH-${probe.path.replace(/[^a-zA-Z0-9]/g, '_')}`,
          category: 'Exposed Files',
          severity: probe.severity,
          title: `Publicly Accessible ${probe.label}`,
          description: probe.description,
          impact: 'Critical exposure of administrative settings, secrets, or internal source code to unauthorized users.',
          remediation: `Configure your web server (Nginx, Apache, Vercel, Cloudflare) to deny public HTTP access to '${probe.path}'.`,
          evidence: `Status: 200 OK at ${targetUrl} (Returned ${res.data.length} bytes of plain data)`
        });
      }
    } catch {
      // Ignored: network drops/timeouts represent unreachable paths
    }
  });

  await Promise.all(probePromises);
  return findings;
}
