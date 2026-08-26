import { Finding } from '../types';

export async function auditNetworkInfrastructure(url: string, res: Response): Promise<Finding[]> {
  const findings: Finding[] = [];
  const headers = res.headers;

  // 1. Rate Limiting Headers Detection
  const hasRateLimitHeaders = 
    headers.has('ratelimit-limit') || 
    headers.has('x-ratelimit-limit') || 
    headers.has('retry-after');

  if (!hasRateLimitHeaders) {
    findings.push({
      id: 'OPT-NO-RATELIMIT-HEADER',
      title: 'No Active Rate-Limiting Headers Exposed',
      severity: 'LOW',
      description: 'The server response does not expose standard rate limit thresholds (RateLimit-Limit or X-RateLimit-Remaining).',
      remediation: 'Implement endpoint rate limiting (e.g. 100 req/min per IP) via NGINX or reverse proxy gateway.'
    });
  }

  // 2. Load Balancer & Edge CDN Fingerprinting
  const serverHeader = headers.get('server')?.toLowerCase() || '';
  const viaHeader = headers.get('via')?.toLowerCase() || '';
  const isProxied = 
    headers.has('cf-ray') || 
    headers.has('x-amz-cf-id') || 
    headers.has('x-azure-ref') || 
    viaHeader.includes('vegur') || 
    serverHeader.includes('cloudflare') || 
    serverHeader.includes('nginx');

  if (!isProxied) {
    findings.push({
      id: 'OPT-NO-EDGE-PROXY',
      title: 'Direct Origin Exposure / No Reverse Proxy Detected',
      severity: 'MEDIUM',
      description: 'The application appears to be served directly from origin without an upstream CDN, Reverse Proxy, or Load Balancer.',
      remediation: 'Place the application behind a modern reverse proxy (NGINX, HAProxy, AWS ALB, Cloudflare) for DDoS protection and TLS offloading.'
    });
  }

  // 3. Caching & Performance Optimization
  const cacheControl = headers.get('cache-control');
  if (!cacheControl) {
    findings.push({
      id: 'OPT-NO-CACHE-POLICY',
      title: 'Missing Cache-Control Header',
      severity: 'LOW',
      description: 'No explicit caching directives were provided in HTTP responses, impacting performance optimization.',
      remediation: 'Specify Cache-Control (e.g., `no-store` for sensitive APIs or `max-age=31536000, immutable` for static bundles).'
    });
  }

  return findings;
}
