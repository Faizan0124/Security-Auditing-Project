import * as fs from 'fs';
import { CodeFinding } from '../engines/sast-sql';

export function exportToSARIF(findings: CodeFinding[], outputPath: string): void {
  const sarifData = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Security Audit CLI',
            version: '1.0.0',
            rules: Array.from(new Set(findings.map((f) => f.ruleId))).map((ruleId) => {
              const sample = findings.find((f) => f.ruleId === ruleId);
              return {
                id: ruleId,
                name: sample?.title || ruleId,
                shortDescription: { text: sample?.title || ruleId },
                fullDescription: { text: sample?.remediation || '' },
                defaultConfiguration: {
                  level: sample?.severity === 'CRITICAL' || sample?.severity === 'HIGH' ? 'error' : 'warning'
                }
              };
            })
          }
        },
        results: findings.map((f) => ({
          ruleId: f.ruleId,
          level: f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'error' : 'warning',
          message: { text: `${f.title}\nFix: ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.filePath.replace(/^(\.\/|\/)/, '') },
                region: {
                  startLine: f.line || 1,
                  startColumn: f.column || 1
                }
              }
            }
          ]
        }))
      }
    ]
  };

  fs.writeFileSync(outputPath, JSON.stringify(sarifData, null, 2), 'utf-8');
}
