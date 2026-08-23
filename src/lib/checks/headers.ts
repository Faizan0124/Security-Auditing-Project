import axios from 'axios';
import { CheckContext, Finding } from '../types';

export async function checkHeaders(context: CheckContext): Promise<Finding[]> {
  const findings: Finding[] = [];

  try {
    const res = await axios.get(context.targetUrl, {
      timeout: 8000,
      validateStatus: () => true,
      maxRedirects: 5,
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 SecurityAuditBot/1.0'
      }
    });

    const headers = res.headers;

    // 1. Content-Security-Policy (CSP)
    const csp = headers['content-security-policy'];
    if (!csp) {
      findings.push({
        id: 'HDR-MISSING-CSP',
        category: 'HTTP Headers',
        severity: 'MEDIUM',
        title: 'Missing Content-Security-Policy (CSP)',
        description: 'The Content-Security-Policy header restricts sources from which scripts, styles, and other assets can load.',
        impact: 'Increases risk of Cross-Site Scripting (XSS), malicious script injection, and clickjacking attacks.',
        remediation: "Add a Content-Security-Policy header. Example: default-src 'self'; script-src 'self'; object-src 'none';",
        referenceUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP'
      });
    } else if (typeof csp === 'string' && (csp.includes("'unsafe-inline'") || csp.includes("'unsafe-eval'") || csp.includes('*'))) {
      findings.push({
        id: 'HDR-WEAK-CSP',
        category: 'HTTP Headers',
        severity: 'LOW',
        title: 'Overly Permissive Content-Security-Policy',
        description: "The CSP directive contains wildcard sources or allows 'unsafe-inline' / 'unsafe-eval'.",
        impact: 'Permissive CSP rules may allow injected inline scripts to execute in the browser.',
        remediation: "Remove 'unsafe-inline' and 'unsafe-eval' directives, and replace broad wildcards with specific domain allowlists or cryptographic nonces.",
        evidence: `Configured CSP: ${csp.substring(0, 150)}...`
      });
    }

    // 2. Strict-Transport-Security (HSTS)
    const hsts = headers['strict-transport-security'];
    if (!hsts) {
      findings.push({
        id: 'HDR-MISSING-HSTS',
        category: 'HTTP Headers',
        severity: 'MEDIUM',
        title: 'Missing Strict-Transport-Security (HSTS)',
        description: 'HSTS instructs browsers to strictly communicate with the server over HTTPS exclusively.',
        impact: 'Users on insecure networks remain susceptible to SSL stripping and man-in-the-middle (MITM) downgrade attacks.',
        remediation: 'Add the Strict-Transport-Security header with a minimum 1-year max-age: max-age=31536000; includeSubDomains; preload.',
        referenceUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security'
      });
    }

    // 3. X-Frame-Options
    const xfo = headers['x-frame-options'];
    if (!xfo && (!csp || !csp.includes('frame-ancestors'))) {
      findings.push({
        id: 'HDR-MISSING-XFO',
        category: 'HTTP Headers',
        severity: 'LOW',
        title: 'Missing Anti-Clickjacking Protections (X-Frame-Options)',
        description: 'The page does not define whether it can be embedded within <iframe>, <frame>, or <object> tags.',
        impact: 'Attackers can embed the target site inside an invisible iframe on a malicious domain to trick users into performing unintended actions (Clickjacking).',
        remediation: "Set X-Frame-Options: DENY or X-Frame-Options: SAMEORIGIN, or configure frame-ancestors 'self' in CSP.",
        referenceUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options'
      });
    }

    // 4. X-Content-Type-Options
    const xcto = headers['x-content-type-options'];
    if (!xcto || xcto.toString().toLowerCase() !== 'nosniff') {
      findings.push({
        id: 'HDR-MISSING-XCTO',
        category: 'HTTP Headers',
        severity: 'LOW',
        title: 'Missing X-Content-Type-Options Header',
        description: 'The X-Content-Type-Options header disables MIME-type sniffing by browsers.',
        impact: 'Browsers may interpret non-executable MIME types as executable scripts if content looks like code (MIME confusion attacks).',
        remediation: 'Set X-Content-Type-Options: nosniff on all HTTP responses.',
        referenceUrl: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options'
      });
    }

    // 5. Server Information Disclosure
    const serverHeader = headers['server'];
    const xPoweredBy = headers['x-powered-by'];
    if (serverHeader || xPoweredBy) {
      const banner = [serverHeader, xPoweredBy].filter(Boolean).join(' | ');
      findings.push({
        id: 'HDR-INFO-DISCLOSURE',
        category: 'HTTP Headers',
        severity: 'INFO',
        title: 'Server Banner / Technology Information Disclosure',
        description: 'The web server exposes software version or framework signatures in response headers.',
        impact: 'Provides reconnaissance details to potential attackers regarding running backend technologies.',
        remediation: 'Disable technology signatures in your server or framework configuration (e.g., set poweredByHeader: false in Next.js).',
        evidence: `Exposed Headers: ${banner}`
      });
    }
  } catch (err: any) {
    findings.push({
      id: 'HDR-CONN-ERROR',
      category: 'HTTP Headers',
      severity: 'INFO',
      title: 'Header Inspection Network Warning',
      description: `Could not complete header inspection: ${err.message}`,
      impact: 'Header posture could not be definitively verified.',
      remediation: 'Ensure the server responds to standard HTTPS GET requests without blocking security scanners.'
    });
  }

  return findings;
}
