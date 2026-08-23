import { exec } from 'child_process';
import { promisify } from 'util';
import { CodeFinding } from './sast-sql.js';

const execAsync = promisify(exec);

// High value secret regexes
const SECRET_PATTERNS = [
  { id: 'GIT-PRIVATE-KEY', regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/, title: 'Exposed Private Key in Git History' },
  { id: 'GIT-AWS-KEY', regex: /(?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}/, title: 'AWS Access Key in Git History' },
  { id: 'GIT-STRIPE-KEY', regex: /(?:sk_live|rk_live)_[a-zA-Z0-9]{24,34}/, title: 'Stripe Secret Key in Git History' }
];

export async function auditGitHistory(targetDir: string, maxCommits: number = 100): Promise<CodeFinding[]> {
  const findings: CodeFinding[] = [];
  try {
    // Run git log to get diffs
    const { stdout } = await execAsync(`git log -p -n ${maxCommits}`, { cwd: targetDir, maxBuffer: 1024 * 1024 * 50 });
    
    // Parse git log output
    const lines = stdout.split('\n');
    let currentCommit = '';
    let currentAuthor = '';
    let currentFile = '';

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];

      if (line.startsWith('commit ')) {
        currentCommit = line.split(' ')[1];
        currentFile = ''; // reset file
      } else if (line.startsWith('Author: ')) {
        currentAuthor = line.substring(8).trim();
      } else if (line.startsWith('diff --git ')) {
        const parts = line.split(' b/');
        if (parts.length > 1) {
          currentFile = parts[1];
        }
      } else if (line.startsWith('+') && !line.startsWith('+++')) {
        // Line added in a commit
        const addedContent = line.substring(1);
        
        for (const pattern of SECRET_PATTERNS) {
          if (pattern.regex.test(addedContent)) {
            findings.push({
              filePath: currentFile || 'Unknown (Git History)',
              line: 1, // Line numbers in git patch are complex to track without a full parser
              column: 0,
              ruleId: pattern.id,
              severity: 'CRITICAL',
              title: pattern.title,
              codeSnippet: `Commit: ${currentCommit.substring(0, 7)} | Author: ${currentAuthor}`,
              remediation: `Rotate this credential immediately and rewrite git history (e.g., using git filter-repo or BFG Repo-Cleaner) to remove it from all past commits.`
            });
          }
        }
      }
    }
  } catch (err) {
    // Git might not be initialized, or other error
  }

  return findings;
}
