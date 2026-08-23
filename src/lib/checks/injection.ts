import axios from 'axios';
import { CheckContext, Finding } from '../types';

export async function checkReflectedInput(context: CheckContext): Promise<Finding[]> {
  const findings: Finding[] = [];
  const probeKey = 'audit_probe';
  const probeValue = 'sec_probe_test_99';
  
  try {
    const parsedUrl = new URL(context.targetUrl);
    parsedUrl.searchParams.set(probeKey, probeValue);

    const res = await axios.get(parsedUrl.toString(), {
      timeout: 6000,
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) SecurityAuditBot/1.0'
      }
    });

    const body = typeof res.data === 'string' ? res.data : '';

    // If the unencoded parameter is reflected verbatim into the response body
    if (body.includes(probeValue)) {
      findings.push({
        id: 'INJ-REFLECTED-PARAM',
        category: 'General',
        severity: 'MEDIUM',
        title: 'Unsanitized Parameter Reflection',
        description: `URL query parameter '${probeKey}' was reflected directly into the response HTML without strict context encoding.`,
        impact: 'If user input is reflected without sanitization, it creates potential vectors for Reflected Cross-Site Scripting (XSS).',
        remediation: 'Implement contextual output encoding (HTML entity encoding) and use frameworks that escape data by default.',
        evidence: `Parameter reflected in response: ${parsedUrl.toString()}`
      });
    }
  } catch {}

  return findings;
}
