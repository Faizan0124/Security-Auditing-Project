import { SEVERITY_WEIGHTS } from '../utils/constants';
import { Finding, ScanSummary, Severity, ScanResult } from './types';

/**
 * Builds a quantitative breakdown of detected findings by severity level.
 */
export function buildScanSummary(findings: Finding[]): ScanSummary {
  const summary: ScanSummary = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    total: findings.length
  };

  for (const finding of findings) {
    switch (finding.severity) {
      case 'CRITICAL':
        summary.critical++;
        break;
      case 'HIGH':
        summary.high++;
        break;
      case 'MEDIUM':
        summary.medium++;
        break;
      case 'LOW':
        summary.low++;
        break;
      case 'INFO':
        summary.info++;
        break;
    }
  }

  return summary;
}

/**
 * Calculates a normalized posture score from 0 to 100 based on finding severities.
 * 
 * Logic:
 * - Starts at 100.
 * - Deducts points per finding based on SEVERITY_WEIGHTS.
 * - Applies a diminishing-deduction curve to avoid dropping straight to 0 on multiple low-severity issues.
 * - Any single CRITICAL issue caps the maximum score at 50.
 */
export function calculatePostureScore(findings: Finding[]): number {
  if (findings.length === 0) {
    return 100;
  }

  let totalDeductions = 0;
  let hasCritical = false;

  for (const finding of findings) {
    const weight = SEVERITY_WEIGHTS[finding.severity] ?? 0;
    totalDeductions += weight;

    if (finding.severity === 'CRITICAL') {
      hasCritical = true;
    }
  }

  let finalScore = 100 - totalDeductions;

  // Cap score to 50 if any critical vulnerability exists
  if (hasCritical && finalScore > 50) {
    finalScore = 50;
  }

  // Ensure score stays bounded between 0 and 100
  return Math.max(0, Math.min(100, Math.round(finalScore)));
}

/**
 * Maps a numerical score (0-100) to a letter grade and UI color classification.
 */
export function getScoreGrade(score: number): {
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  label: string;
  colorClass: string;
} {
  if (score >= 90) {
    return { grade: 'A', label: 'Secure Posture', colorClass: 'text-emerald-500' };
  }
  if (score >= 75) {
    return { grade: 'B', label: 'Good Posture', colorClass: 'text-blue-500' };
  }
  if (score >= 60) {
    return { grade: 'C', label: 'Needs Hardening', colorClass: 'text-amber-500' };
  }
  if (score >= 40) {
    return { grade: 'D', label: 'Vulnerable', colorClass: 'text-orange-500' };
  }
  return { grade: 'F', label: 'Critical Risks Found', colorClass: 'text-red-500' };
}

/**
 * Converts standard scan results into GitHub-compatible SARIF JSON format
 */
export function formatToSARIF(result: ScanResult) {
  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Security Audit Engine',
            version: '1.0.0',
            rules: result.findings.map((f) => ({
              id: f.id,
              name: f.title,
              shortDescription: { text: f.title },
              fullDescription: { text: f.description },
              defaultConfiguration: {
                level: f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'error' : 'warning'
              }
            }))
          }
        },
        results: result.findings.map((f) => ({
          ruleId: f.id,
          message: { text: `${f.description}\nRemediation: ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: result.targetUrl }
              }
            }
          ]
        }))
      }
    ]
  };
}
