import * as fs from 'fs';
import { parse } from '@babel/parser';
// @ts-ignore
import traverse from '@babel/traverse';

export interface CodeFinding {
  filePath: string;
  line: number;
  column: number;
  ruleId: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  title: string;
  codeSnippet: string;
  remediation: string;
  patchText?: string;
}

const SQL_KEYWORDS = /\b(SELECT|INSERT|UPDATE|DELETE|FROM|WHERE|DROP|TABLE)\b/i;

export async function auditSQLInjection(filePath: string): Promise<CodeFinding[]> {
  const findings: CodeFinding[] = [];
  const source = fs.readFileSync(filePath, 'utf-8');

  let ast;
  try {
    ast = parse(source, {
      sourceType: 'module',
      plugins: ['typescript', 'jsx']
    });
  } catch {
    return findings; // Skip files with parser errors
  }

  // @ts-ignore
  traverse(ast, {
    TemplateLiteral(path: any) {
      // Check if template literal contains embedded expressions (${...})
      if (path.node.expressions.length > 0) {
        const rawString = path.node.quasis.map((q: any) => q.value.raw).join(' ');

        if (SQL_KEYWORDS.test(rawString)) {
          const loc = path.node.loc?.start;
          findings.push({
            filePath,
            line: loc?.line || 1,
            column: loc?.column || 0,
            ruleId: 'SAST-SQL-INJECTION',
            severity: 'CRITICAL',
            title: 'Unparameterized Raw SQL String Interpolation',
            codeSnippet: source.split('\n')[((loc?.line || 1) - 1)]?.trim() || '',
            remediation: 'Replace string interpolation with parameterized queries or ORM bindings (e.g., $1, ?).'
          });
        }
      }
    }
  });

  return findings;
}
