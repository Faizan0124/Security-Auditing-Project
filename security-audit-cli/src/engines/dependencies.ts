import * as fs from 'fs';
import * as path from 'path';
import axios from 'axios';
import { CodeFinding } from './sast-sql';

interface OSVPackageQuery {
  package: {
    name: string;
    ecosystem: string;
  };
  version: string;
}

interface OSVVulnerability {
  id: string;
  summary?: string;
  details?: string;
  database_specific?: {
    severity?: string;
  };
  severity?: Array<{
    type: string;
    score: string;
  }>;
  references?: Array<{
    type: string;
    url: string;
  }>;
}

interface OSVBatchResponse {
  results: Array<{
    vulns?: OSVVulnerability[];
  }>;
}

/**
 * Normalizes semver strings by stripping leading ^, ~, >=, v characters
 */
function cleanVersion(rawVersion: string): string | null {
  const cleaned = rawVersion.replace(/[\^~>=<v\s]/g, '').trim();
  // Valid basic semver check (e.g. 1.2.3 or 1.2.3-alpha.1)
  if (/^\d+\.\d+(\.\d+)?/.test(cleaned)) {
    return cleaned;
  }
  return null;
}

/**
 * Maps OSV severity tags and CVSS vectors to internal severity levels
 */
function mapOSVSeverity(vuln: OSVVulnerability): 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' {
  const dbSeverity = vuln.database_specific?.severity?.toUpperCase();
  if (dbSeverity) {
    if (dbSeverity === 'CRITICAL') return 'CRITICAL';
    if (dbSeverity === 'HIGH') return 'HIGH';
    if (dbSeverity === 'MODERATE' || dbSeverity === 'MEDIUM') return 'MEDIUM';
    if (dbSeverity === 'LOW') return 'LOW';
  }

  // Parse CVSS score if present
  const cvssObj = vuln.severity?.find((s) => s.type === 'CVSS_V3' || s.type === 'CVSS_V4');
  if (cvssObj && cvssObj.score) {
    // If numeric score string (e.g., "9.8")
    const numScore = parseFloat(cvssObj.score);
    if (!isNaN(numScore)) {
      if (numScore >= 9.0) return 'CRITICAL';
      if (numScore >= 7.0) return 'HIGH';
      if (numScore >= 4.0) return 'MEDIUM';
      return 'LOW';
    }
  }

  return 'HIGH'; // Safe fallback for unranked known CVEs
}

/**
 * Scans package.json and queries the OSV database in batches of up to 100 packages
 */
export async function auditDependencies(packageJsonPath: string): Promise<CodeFinding[]> {
  const findings: CodeFinding[] = [];

  if (!fs.existsSync(packageJsonPath)) {
    return findings;
  }

  let pkgContent: any;
  try {
    pkgContent = JSON.parse(fs.readFileSync(packageJsonPath, 'utf-8'));
  } catch {
    return findings;
  }

  // Combine dependencies and devDependencies
  const allDeps: Record<string, string> = {
    ...(pkgContent.dependencies || {}),
    ...(pkgContent.devDependencies || {})
  };

  // If a lockfile exists alongside package.json, extract exact resolved versions
  const lockfilePath = path.join(path.dirname(packageJsonPath), 'package-lock.json');
  if (fs.existsSync(lockfilePath)) {
    try {
      const lockContent = JSON.parse(fs.readFileSync(lockfilePath, 'utf-8'));
      if (lockContent.packages) {
        for (const [key, val] of Object.entries<any>(lockContent.packages)) {
          const name = key.replace(/^node_modules\//, '');
          if (val.version && allDeps[name]) {
            allDeps[name] = val.version;
          }
        }
      }
    } catch {}
  }

  const queries: OSVPackageQuery[] = [];
  const packageIndexMap: Array<{ name: string; version: string }> = [];

  for (const [name, rawVer] of Object.entries(allDeps)) {
    const version = cleanVersion(rawVer);
    if (version) {
      queries.push({
        package: {
          name,
          ecosystem: 'npm'
        },
        version
      });
      packageIndexMap.push({ name, version });
    }
  }

  if (queries.length === 0) {
    return findings;
  }

  // Batch query OSV API in chunks of 100 packages
  const CHUNK_SIZE = 100;
  for (let i = 0; i < queries.length; i += CHUNK_SIZE) {
    const queryChunk = queries.slice(i, i + CHUNK_SIZE);
    const indexChunk = packageIndexMap.slice(i, i + CHUNK_SIZE);

    try {
      const res = await axios.post<OSVBatchResponse>(
        'https://api.osv.dev/v1/querybatch',
        { queries: queryChunk },
        { timeout: 10000 }
      );

      const batchResults = res.data.results || [];

      batchResults.forEach((result, idx) => {
        const pkgInfo = indexChunk[idx];
        if (result.vulns && result.vulns.length > 0) {
          for (const vuln of result.vulns) {
            const severity = mapOSVSeverity(vuln);
            const refUrl = vuln.references?.[0]?.url || `https://osv.dev/vulnerability/${vuln.id}`;

            findings.push({
              filePath: packageJsonPath,
              line: 1,
              column: 0,
              ruleId: `SCA-CVE-${vuln.id}`,
              severity,
              title: `Vulnerable Dependency: ${pkgInfo.name}@${pkgInfo.version} (${vuln.id})`,
              codeSnippet: `"${pkgInfo.name}": "${pkgInfo.version}"`,
              remediation: `Upgrade ${pkgInfo.name} to a patched version. Advisory: ${vuln.summary || vuln.id} (${refUrl})`
            });
          }
        }
      });
    } catch {
      // Gracefully continue if OSV query encounters network timeout
    }
  }

  return findings;
}

interface OSVQuery {
  package: {
    name: string;
    ecosystem: string;
  };
  version: string;
}

export async function auditPolyglotDependencies(targetDir: string): Promise<CodeFinding[]> {
  const findings: CodeFinding[] = [];
  const queries: Array<{ query: OSVQuery; filePath: string }> = [];

  // 1. Python requirements.txt
  const reqPath = path.join(targetDir, 'requirements.txt');
  if (fs.existsSync(reqPath)) {
    const lines = fs.readFileSync(reqPath, 'utf-8').split('\n');
    lines.forEach((l) => {
      const match = l.trim().match(/^([a-zA-Z0-9_\-\.]+)\s*==\s*([0-9a-zA-Z\.\-]+)/);
      if (match) {
        queries.push({
          filePath: reqPath,
          query: { package: { name: match[1], ecosystem: 'PyPI' }, version: match[2] }
        });
      }
    });
  }

  // 2. Go go.mod
  const goModPath = path.join(targetDir, 'go.mod');
  if (fs.existsSync(goModPath)) {
    const lines = fs.readFileSync(goModPath, 'utf-8').split('\n');
    lines.forEach((l) => {
      const match = l.trim().match(/^\s*([a-zA-Z0-9\.\-\_\/]+)\s+v([0-9a-zA-Z\.\-]+)/);
      if (match && !match[1].startsWith('//')) {
        queries.push({
          filePath: goModPath,
          query: { package: { name: match[1], ecosystem: 'Go' }, version: match[2] }
        });
      }
    });
  }

  // 3. Rust Cargo.lock
  const cargoLockPath = path.join(targetDir, 'Cargo.lock');
  if (fs.existsSync(cargoLockPath)) {
    const content = fs.readFileSync(cargoLockPath, 'utf-8');
    const pkgBlocks = content.split('[[package]]');
    pkgBlocks.forEach((block) => {
      const nameMatch = block.match(/name\s*=\s*"([^"]+)"/);
      const verMatch = block.match(/version\s*=\s*"([^"]+)"/);
      if (nameMatch && verMatch) {
        queries.push({
          filePath: cargoLockPath,
          query: { package: { name: nameMatch[1], ecosystem: 'crates.io' }, version: verMatch[1] }
        });
      }
    });
  }

  if (queries.length === 0) return findings;

  // Batch query to OSV API
  try {
    const res = await axios.post('https://api.osv.dev/v1/querybatch', {
      queries: queries.map((q) => q.query)
    });

    const results = res.data.results || [];
    results.forEach((resItem: any, idx: number) => {
      const item = queries[idx];
      if (resItem.vulns && resItem.vulns.length > 0) {
        for (const vuln of resItem.vulns) {
          findings.push({
            filePath: item.filePath,
            line: 1,
            column: 0,
            ruleId: `SCA-${item.query.package.ecosystem}-${vuln.id}`,
            severity: 'HIGH',
            title: `Vulnerable ${item.query.package.ecosystem} Package: ${item.query.package.name}@${item.query.version}`,
            codeSnippet: `${item.query.package.name} == ${item.query.version}`,
            remediation: `Upgrade ${item.query.package.name} to a patched version. Advisory: https://osv.dev/vulnerability/${vuln.id}`
          });
        }
      }
    });
  } catch {}

  return findings;
}

export function auditReachability(findings: CodeFinding[], codeFiles: string[], targetDir: string): CodeFinding[] {
  // Extract unique SCA package names
  const scaFindings = findings.filter((f) => f.ruleId.startsWith('SCA-'));
  if (scaFindings.length === 0) return findings;

  const pkgReachability = new Map<string, boolean>();

  // Read all code files and search for imports
  for (const file of codeFiles) {
    try {
      const fullPath = path.join(targetDir, file);
      const content = fs.readFileSync(fullPath, 'utf-8');

      for (const finding of scaFindings) {
        // Extract package name (e.g. from "Vulnerable NPM Package: express@4.17.1")
        const match = finding.title.match(/Package:\s+([^@\s]+)/);
        if (match) {
          const pkgName = match[1];
          // Check if this package is already marked reachable
          if (pkgReachability.get(pkgName)) continue;

          // Simple regex to detect import or require statements
          const importRegex = new RegExp(`(?:import|require)\\s*\\(?\\s*['"\`]${pkgName}['"\`]`, 'i');
          if (importRegex.test(content)) {
            pkgReachability.set(pkgName, true);
          }
        }
      }
    } catch {}
  }

  // Adjust severities
  return findings.map((finding) => {
    if (finding.ruleId.startsWith('SCA-')) {
      const match = finding.title.match(/Package:\s+([^@\s]+)/);
      if (match) {
        const pkgName = match[1];
        const isReachable = pkgReachability.get(pkgName) || false;
        if (!isReachable) {
          // Downgrade unused dependency
          return {
            ...finding,
            severity: 'LOW',
            title: `[Unreachable] ${finding.title}`,
            remediation: `This dependency is vulnerable but appears completely unused in your code. Consider uninstalling it. ${finding.remediation}`
          };
        }
      }
    }
    return finding;
  });
}
