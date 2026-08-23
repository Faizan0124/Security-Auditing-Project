import axios from 'axios';
import * as cheerio from 'cheerio';
import { CheckContext, Finding } from '../types';

export async function checkFingerprints(context: CheckContext): Promise<Finding[]> {
  const findings: Finding[] = [];

  try {
    const res = await axios.get(context.targetUrl, {
      timeout: 8000,
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) SecurityAuditBot/1.0'
      }
    });

    const $ = cheerio.load(res.data);
    const discoveredTech: string[] = [];

    // 1. Meta Generator Tags
    const generator = $('meta[name="generator"]').attr('content');
    if (generator) {
      discoveredTech.push(`Generator: ${generator}`);
    }

    // 2. CMS Fingerprinting (WordPress, Drupal, Joomla, Ghost)
    const htmlStr = typeof res.data === 'string' ? res.data : '';
    if (htmlStr.includes('/wp-content/') || htmlStr.includes('/wp-includes/')) {
      discoveredTech.push('WordPress CMS');
    }
    if (htmlStr.includes('Drupal.settings') || htmlStr.includes('/sites/default/files/')) {
      discoveredTech.push('Drupal CMS');
    }
    if (htmlStr.includes('ghost-')) {
      discoveredTech.push('Ghost CMS');
    }

    // 3. Frontend Framework Signatures
    if ($('#__next').length || htmlStr.includes('/_next/static/')) {
      discoveredTech.push('Next.js');
    }
    if ($('#__nuxt').length || htmlStr.includes('/_nuxt/')) {
      discoveredTech.push('Nuxt.js / Vue');
    }
    if ($('[data-reactroot]').length || htmlStr.includes('react-dom')) {
      discoveredTech.push('React');
    }

    if (discoveredTech.length > 0) {
      findings.push({
        id: 'RECON-FINGERPRINT',
        category: 'DNS & Infrastructure',
        severity: 'INFO',
        title: 'Technology Stack Fingerprinted',
        description: 'Passive DOM and asset inspection identified running frameworks and CMS layers.',
        impact: 'Exposes structural patterns and known software versions that attackers can cross-reference against public CVE lists.',
        remediation: 'Remove unnecessary meta generator tags and mask default CMS asset paths where possible.',
        evidence: `Detected: ${Array.from(new Set(discoveredTech)).join(', ')}`
      });
    }
  } catch {}

  return findings;
}
