import axios from 'axios';
import { CheckContext, Finding } from '../types';

const COMMON_API_ENDPOINTS = [
  { path: '/api', label: 'Default REST API Root (/api)' },
  { path: '/api/v1', label: 'Versioned API Endpoint (/api/v1)' },
  { path: '/graphql', label: 'GraphQL Endpoint (/graphql)' },
  { path: '/swagger.json', label: 'Public Swagger / OpenAPI Spec (/swagger.json)' },
  { path: '/openapi.json', label: 'Public OpenAPI Schema (/openapi.json)' },
  { path: '/api-docs', label: 'Swagger UI API Documentation (/api-docs)' }
];

export async function checkAPIDiscovery(context: CheckContext): Promise<Finding[]> {
  const findings: Finding[] = [];
  const origin = context.origin;

  const apiProbes = COMMON_API_ENDPOINTS.map(async (endpoint) => {
    try {
      const probeUrl = `${origin}${endpoint.path}`;
      const res = await axios.get(probeUrl, {
        timeout: 4000,
        validateStatus: () => true,
        maxRedirects: 0,
        headers: {
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) SecurityAuditBot/1.0'
        }
      });

      const isJson = typeof res.data === 'object' || (typeof res.data === 'string' && res.data.startsWith('{'));
      const isHtml = typeof res.data === 'string' && (res.data.includes('<!DOCTYPE html') || res.data.includes('<html'));

      // Check for exposed GraphQL query schema or OpenAPI specs
      if (res.status === 200 && (isJson || !isHtml)) {
        if (endpoint.path.includes('swagger') || endpoint.path.includes('openapi')) {
          findings.push({
            id: 'API-EXPOSED-DOCS',
            category: 'General',
            severity: 'MEDIUM',
            title: `Exposed API Documentation (${endpoint.path})`,
            description: `A publicly accessible API specification was discovered at ${endpoint.path}.`,
            impact: 'Attackers can read all internal parameters, undocumented routes, and authentication requirements directly.',
            remediation: 'Restrict public access to Swagger / OpenAPI documentation behind an internal VPN or authentication gate.',
            evidence: `Endpoint active with HTTP 200 OK at ${probeUrl}`
          });
        }
      }
    } catch {}
  });

  await Promise.all(apiProbes);
  return findings;
}
