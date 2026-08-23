import * as fs from 'fs';
import { CodeFinding } from './sast-sql';

/**
 * Audits Supabase/PostgreSQL SQL migration files for missing RLS and open write policies.
 */
export async function auditSupabaseMigrations(filePath: string): Promise<CodeFinding[]> {
  const findings: CodeFinding[] = [];
  const content = fs.readFileSync(filePath, 'utf-8');
  const lines = content.split('\n');

  // Match all "CREATE TABLE" statements
  const createTableRegex = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?([a-zA-Z0-9_]+)/gi;
  const enableRlsRegex = /ALTER\s+TABLE\s+(?:ONLY\s+)?(?:public\.)?([a-zA-Z0-9_]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY/gi;

  const createdTables = new Set<string>();
  const rlsEnabledTables = new Set<string>();

  let match;
  while ((match = createTableRegex.exec(content)) !== null) {
    if (match[1]) createdTables.add(match[1].toLowerCase());
  }

  while ((match = enableRlsRegex.exec(content)) !== null) {
    if (match[1]) rlsEnabledTables.add(match[1].toLowerCase());
  }

  // 1. Check for tables missing RLS activation
  for (const table of createdTables) {
    if (!rlsEnabledTables.has(table)) {
      // Find line number of CREATE TABLE
      const lineIndex = lines.findIndex((l) => new RegExp(`CREATE\\s+TABLE.*${table}`, 'i').test(l));
      findings.push({
        filePath,
        line: lineIndex >= 0 ? lineIndex + 1 : 1,
        column: 0,
        ruleId: 'BAAS-SUPABASE-MISSING-RLS',
        severity: 'CRITICAL',
        title: `Row-Level Security (RLS) Not Enabled on Table '${table}'`,
        codeSnippet: lines[lineIndex]?.trim() || `CREATE TABLE ${table} ...`,
        remediation: `Add 'ALTER TABLE "${table}" ENABLE ROW LEVEL SECURITY;' to enforce authorization.`
      });
    }
  }

  // 2. Check for overly permissive policies (e.g. USING (true) on write/delete/all)
  const permissivePolicyRegex = /CREATE\s+POLICY\s+["']?([^"'\s]+)["']?\s+ON\s+["']?([^"'\s]+)["']?\s+(?:FOR\s+(ALL|INSERT|UPDATE|DELETE))?\s+(?:TO\s+[^;]+)?(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/gi;

  while ((match = permissivePolicyRegex.exec(content)) !== null) {
    const policyName = match[1];
    const tableName = match[2];
    const operation = (match[3] || 'ALL').toUpperCase();

    const lineIndex = lines.findIndex((l) => l.includes(policyName));

    findings.push({
      filePath,
      line: lineIndex >= 0 ? lineIndex + 1 : 1,
      column: 0,
      ruleId: 'BAAS-SUPABASE-OPEN-POLICY',
      severity: operation === 'ALL' || operation === 'DELETE' ? 'CRITICAL' : 'HIGH',
      title: `Overly Permissive RLS Policy '${policyName}' on '${tableName}'`,
      codeSnippet: lines[lineIndex]?.trim() || match[0],
      remediation: `Restrain the policy condition using authenticated claims (e.g., auth.uid() = user_id) instead of true.`
    });
  }

  return findings;
}

/**
 * Audits Firebase Firestore Security Rules (firestore.rules)
 */
export async function auditFirestoreRules(filePath: string): Promise<CodeFinding[]> {
  const findings: CodeFinding[] = [];
  const content = fs.readFileSync(filePath, 'utf-8');
  const lines = content.split('\n');

  lines.forEach((line, index) => {
    const trimmed = line.trim();

    // Skip comment lines
    if (trimmed.startsWith('//')) return;

    // Detect wildcard open access: allow read, write: if true;
    if (/allow\s+(?:read\s*,\s*write|write|create|update|delete)\s*:\s*if\s+true\s*;/i.test(trimmed)) {
      findings.push({
        filePath,
        line: index + 1,
        column: 0,
        ruleId: 'BAAS-FIREBASE-OPEN-RULES',
        severity: 'CRITICAL',
        title: 'Publicly Unprotected Firestore Write Rule',
        codeSnippet: trimmed,
        remediation: 'Require authentication (e.g., if request.auth != null && request.auth.uid == resource.data.userId;).'
      });
    }

    // Detect wildcard read access without conditions
    if (/allow\s+read\s*:\s*if\s+true\s*;/i.test(trimmed)) {
      findings.push({
        filePath,
        line: index + 1,
        column: 0,
        ruleId: 'BAAS-FIREBASE-PUBLIC-READ',
        severity: 'MEDIUM',
        title: 'Public Unauthenticated Firestore Read Rule',
        codeSnippet: trimmed,
        remediation: 'Ensure this collection contains only public data, or restrict reads to authenticated sessions.'
      });
    }
  });

  return findings;
}
