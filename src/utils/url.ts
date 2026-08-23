export interface NormalizedTarget {
    url: string;
    hostname: string;
    origin: string;
}

/**
 * Validates and normalizes user-submitted URLs into standard web targets.
 */
export function normalizeTargetUrl(rawInput: string): NormalizedTarget {
    if (!rawInput || typeof rawInput !== 'string') {
        throw new Error('Target URL string is required.');
    }

    let cleaned = rawInput.trim();

    // Strip leading/trailing whitespaces and control characters
    cleaned = cleaned.replace(/[\r\n\t]/g, '');

    // Default to https if no protocol specified
    if (!/^https?:\/\//i.test(cleaned)) {
        cleaned = `https://${cleaned}`;
    }

    let parsed: URL;
    try {
        parsed = new URL(cleaned);
    } catch {
        throw new Error('Invalid URL format provided.');
    }

    // Reject local and private loopbacks to prevent SSRF against scanning workers
    const hostname = parsed.hostname.toLowerCase();
    if (
        hostname === 'localhost' ||
        hostname === '127.0.0.1' ||
        hostname === '0.0.0.0' ||
        hostname.endsWith('.local') ||
        hostname.endsWith('.internal') ||
        /^192\.168\./.test(hostname) ||
        /^10\./.test(hostname) ||
        /^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(hostname)
    ) {
        throw new Error('Scanning private network hosts or loopback addresses is not permitted.');
    }

    return {
        url: parsed.toString(),
        hostname: parsed.hostname,
        origin: parsed.origin
    };
}

/**
 * Resolves relative script/asset paths against the target origin.
 */
export function resolveAbsoluteUrl(relativeOrAbsolute: string, baseUrl: string): string | null {
    try {
        return new URL(relativeOrAbsolute, baseUrl).href;
    } catch {
        return null;
    }
}