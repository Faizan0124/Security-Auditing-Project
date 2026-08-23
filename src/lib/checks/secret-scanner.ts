import axios from 'axios';
import * as cheerio from 'cheerio';
import { SECRET_SIGNATURES } from '../../utils/constants';
import { resolveAbsoluteUrl } from '../../utils/url';
import { CheckContext, Finding } from '../types';

export async function checkSecretLeaks(context: CheckContext): Promise<Finding[]> {
  const findings: Finding[] = [];

  try {
    const htmlRes = await axios.get(context.targetUrl, {
      timeout: 8000,
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 SecurityAuditBot/1.0'
      }
    });

    const $ = cheerio.load(htmlRes.data);
    const scriptUrls: string[] = [];

    // Extract all script resources
    $('script[src]').each((_, element) => {
      const src = $(element).attr('src');
      if (src) {
        const absolute = resolveAbsoluteUrl(src, context.origin);
        if (absolute && !scriptUrls.includes(absolute)) {
          scriptUrls.push(absolute);
        }
      }
    });

    // Check inline scripts within HTML body
    $('script:not([src])').each((_, element) => {
      const inlineCode = $(element).html() || '';
      scanCodeForSecrets(inlineCode, 'Inline HTML Script Tag', findings);
    });

    // Limit external script downloads to the first 6 bundles to respect rate limits
    const scriptsToScan = scriptUrls.slice(0, 6);

    const scriptFetchPromises = scriptsToScan.map(async (scriptUrl) => {
      try {
        const scriptRes = await axios.get(scriptUrl, {
          timeout: 6000,
          responseType: 'text'
        });

        if (typeof scriptRes.data === 'string') {
          scanCodeForSecrets(scriptRes.data, scriptUrl, findings);
        }
      } catch {
        // Skip unresolvable third-party bundles
      }
    });

    await Promise.all(scriptFetchPromises);
  } catch (err: any) {
    findings.push({
      id: 'SEC-PARSER-ERR',
      category: 'Leaked Secrets',
      severity: 'INFO',
      title: 'Client Script Extraction Incomplete',
      description: `Failed to download or parse page HTML for bundle analysis: ${err.message}`,
      impact: 'Client-side script assets could not be comprehensively verified for secret leaks.',
      remediation: 'Ensure target frontend assets are reachable via standard GET requests.'
    });
  }

  return findings;
}

function scanCodeForSecrets(codeContent: string, sourceLocation: string, findings: Finding[]): void {
  for (const signature of SECRET_SIGNATURES) {
    // Reset regex index state
    signature.regex.lastIndex = 0;
    const match = signature.regex.exec(codeContent);

    if (match) {
      // Redact matching secret token for display
      const matchedString = match[0];
      const redacted =
        matchedString.length > 8
          ? `${matchedString.substring(0, 4)}...${matchedString.substring(matchedString.length - 4)}`
          : '********';

      findings.push({
        id: `SEC-LEAK-${signature.name.replace(/[^a-zA-Z0-9]/g, '_')}`,
        category: 'Leaked Secrets',
        severity: signature.severity,
        title: `Leaked ${signature.name}`,
        description: signature.description,
        impact: 'Exposing authentication or API credentials in client-side bundles allows attackers to impersonate service accounts or access protected backend resources.',
        remediation: 'Immediately revoke the leaked token in your provider dashboard and move credentials to secure server-side environment variables.',
        evidence: `Pattern match found in ${sourceLocation}: [${redacted}]`
      });
    }
  }
}
