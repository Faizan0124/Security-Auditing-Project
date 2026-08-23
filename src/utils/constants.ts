import { Severity } from '../lib/types';

export interface SecretSignature {
    name: string;
    severity: Severity;
    regex: RegExp;
    description: string;
}

export interface SensitivePathProbe {
    path: string;
    label: string;
    severity: Severity;
    description: string;
}

export const SENSITIVE_PATHS: SensitivePathProbe[] = [
    {
        path: '/.env',
        label: 'Environment Variables File (.env)',
        severity: 'CRITICAL',
        description: 'Unprotected production environment variables containing database strings, API keys, and internal credentials.'
    },
    {
        path: '/.env.local',
        label: 'Local Environment Config (.env.local)',
        severity: 'CRITICAL',
        description: 'Local override configuration exposed on production deployment.'
    },
    {
        path: '/.env.production',
        label: 'Production Environment File (.env.production)',
        severity: 'CRITICAL',
        description: 'Explicit production environment keys and tokens.'
    },
    {
        path: '/.git/HEAD',
        label: 'Git Source Repository Metadata (.git/HEAD)',
        severity: 'HIGH',
        description: 'Exposed Git internal directory allowing full reconstruction of repository source code and commit history.'
    },
    {
        path: '/.git/config',
        label: 'Git Configuration File (.git/config)',
        severity: 'HIGH',
        description: 'Exposes private repository URLs, remotes, and branch structures.'
    },
    {
        path: '/wp-config.php.bak',
        label: 'WordPress Backup Configuration',
        severity: 'CRITICAL',
        description: 'Backup copy of WordPress database configuration and authentication salts.'
    },
    {
        path: '/dump.sql',
        label: 'Raw Database Dump (dump.sql)',
        severity: 'CRITICAL',
        description: 'Direct SQL backup file exposed on the public web server.'
    },
    {
        path: '/backup.zip',
        label: 'Server Backup Archive (backup.zip)',
        severity: 'HIGH',
        description: 'Compressed file containing full or partial source code and assets.'
    }
];

export const SECRET_SIGNATURES: SecretSignature[] = [
    {
        name: 'Stripe Live Secret Key',
        severity: 'CRITICAL',
        regex: /sk_live_[0-9a-zA-Z]{24,34}/g,
        description: 'Production Stripe secret key capable of managing charges, refunds, and customer data.'
    },
    {
        name: 'Stripe Restricted Secret Key',
        severity: 'HIGH',
        regex: /rk_live_[0-9a-zA-Z]{24,34}/g,
        description: 'Restricted-privilege live Stripe API token.'
    },
    {
        name: 'AWS Access Key ID',
        severity: 'HIGH',
        regex: /AKIA[0-9A-Z]{16}/g,
        description: 'Amazon Web Services IAM user access key identifier.'
    },
    {
        name: 'Supabase Service Role Key',
        severity: 'CRITICAL',
        regex: /eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+/g,
        description: 'Detected potential Supabase service_role JWT which bypasses Row Level Security.'
    },
    {
        name: 'Private Cryptographic Key',
        severity: 'CRITICAL',
        regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g,
        description: 'Unencrypted private key block exposed directly in client assets.'
    },
    {
        name: 'GitHub Personal Access Token',
        severity: 'CRITICAL',
        regex: /ghp_[0-9a-zA-Z]{36}/g,
        description: 'GitHub personal access token capable of modifying source repositories.'
    },
    {
        name: 'Slack Incoming Webhook URL',
        severity: 'MEDIUM',
        regex: /https:\/\/hooks\.slack\.com\/services\/T[a-zA-Z0-9_]{8}\/B[a-zA-Z0-9_]{8,12}\/[a-zA-Z0-9_]{24}/g,
        description: 'Exposed Slack incoming webhook enabling unauthorized channel messaging.'
    }
];

export const SEVERITY_WEIGHTS: Record<Severity, number> = {
    CRITICAL: 25,
    HIGH: 15,
    MEDIUM: 8,
    LOW: 3,
    INFO: 0
};