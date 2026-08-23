import * as tls from 'tls';
import { CheckContext, Finding } from '../types';

export async function checkSSL(context: CheckContext): Promise<Finding[]> {
  const findings: Finding[] = [];
  const hostname = context.hostname;

  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: hostname,
        port: 443,
        servername: hostname,
        rejectUnauthorized: false, // Allows extracting expired/self-signed cert data
        timeout: 6000
      },
      () => {
        const cert = socket.getPeerCertificate();
        const protocol = socket.getProtocol();

        if (!cert || Object.keys(cert).length === 0) {
          findings.push({
            id: 'SSL-NO-CERT',
            category: 'SSL/TLS',
            severity: 'HIGH',
            title: 'No Peer SSL Certificate Retrieved',
            description: 'The server accepted a TLS connection but did not present a verifiable peer certificate.',
            impact: 'Visitors will receive security warnings and connections will not be securely encrypted.',
            remediation: 'Provision a valid SSL/TLS certificate through Let’s Encrypt, Cloudflare, or your web host.'
          });
          socket.destroy();
          return resolve(findings);
        }

        // 1. Certificate Expiration Check
        const validTo = new Date(cert.valid_to);
        const now = new Date();
        const daysRemaining = Math.floor((validTo.getTime() - now.getTime()) / (1000 * 60 * 60 * 24));

        if (daysRemaining < 0) {
          findings.push({
            id: 'SSL-CERT-EXPIRED',
            category: 'SSL/TLS',
            severity: 'CRITICAL',
            title: 'Expired SSL/TLS Certificate',
            description: `The certificate expired on ${validTo.toISOString()}.`,
            impact: 'All major web browsers will block access with critical security warning screens.',
            remediation: 'Renew and deploy a fresh SSL/TLS certificate immediately.',
            evidence: `Expired on: ${validTo.toDateString()} (${Math.abs(daysRemaining)} days ago)`
          });
        } else if (daysRemaining <= 14) {
          findings.push({
            id: 'SSL-CERT-EXPIRING-SOON',
            category: 'SSL/TLS',
            severity: 'MEDIUM',
            title: 'SSL/TLS Certificate Expiring Soon',
            description: `The certificate will expire in ${daysRemaining} days.`,
            impact: 'Failure to renew before expiration will lead to immediate downtime and browser security warnings.',
            remediation: 'Ensure automated certificate renewal (ACME / Certbot) is active and functioning properly.',
            evidence: `Valid until: ${validTo.toDateString()} (${daysRemaining} days remaining)`
          });
        }

        // 2. Deprecated TLS Protocol Version Check
        if (protocol && (protocol === 'TLSv1' || protocol === 'TLSv1.1')) {
          findings.push({
            id: 'SSL-DEPRECATED-PROTOCOL',
            category: 'SSL/TLS',
            severity: 'HIGH',
            title: `Deprecated TLS Protocol Supported (${protocol})`,
            description: 'The server negotiated connection using a deprecated TLS protocol version.',
            impact: 'TLS 1.0 and 1.1 contain cryptographic weaknesses and violate compliance standards (PCI-DSS).',
            remediation: 'Configure your web server to support only TLS 1.2 and TLS 1.3.',
            evidence: `Negotiated Protocol: ${protocol}`
          });
        }

        socket.destroy();
        resolve(findings);
      }
    );

    socket.on('error', (err) => {
      findings.push({
        id: 'SSL-CONN-FAILURE',
        category: 'SSL/TLS',
        severity: 'HIGH',
        title: 'TLS/SSL Connection Handshake Failure',
        description: `Failed to establish a secure TLS handshake: ${err.message}`,
        impact: 'Secure HTTPS traffic cannot be completed successfully.',
        remediation: 'Verify port 443 routing, domain DNS records, and web server SSL binding.'
      });
      socket.destroy();
      resolve(findings);
    });

    socket.on('timeout', () => {
      findings.push({
        id: 'SSL-TIMEOUT',
        category: 'SSL/TLS',
        severity: 'LOW',
        title: 'TLS Connection Handshake Timeout',
        description: 'The TLS handshake timed out after 6 seconds.',
        impact: 'Slow TLS negotiation degrades site performance and scan completion.',
        remediation: 'Check network latency and firewall rules on port 443.'
      });
      socket.destroy();
      resolve(findings);
    });
  });
}
