import * as fs from 'fs';
import * as path from 'path';
import chalk from 'chalk';
import { execSync } from 'child_process';

export function installPreCommitHook(targetDir: string = '.') {
  const gitDir = path.join(targetDir, '.git');
  
  if (!fs.existsSync(gitDir)) {
    console.log(chalk.red('❌ Not a git repository. Cannot install pre-commit hook.'));
    return;
  }

  const hooksDir = path.join(gitDir, 'hooks');
  if (!fs.existsSync(hooksDir)) {
    fs.mkdirSync(hooksDir, { recursive: true });
  }

  const preCommitPath = path.join(hooksDir, 'pre-commit');
  const hookScript = `#!/bin/sh
# Security Audit CLI - Pre-Commit Shield
echo "🛡️  Running Security Audit pre-commit scan..."

# Run the CLI scanner on the staged files (simplified to local scan)
npx securityaudit-cli scan . --fail-on medium

if [ $? -ne 0 ]; then
  echo "❌ Security Audit failed! Please fix the vulnerabilities before committing."
  exit 1
fi

echo "✅ Security checks passed."
exit 0
`;

  fs.writeFileSync(preCommitPath, hookScript, 'utf-8');
  
  try {
    execSync(`chmod +x "${preCommitPath}"`); // Make it executable (macOS/Linux)
  } catch (e) {
    // Windows might fail chmod, but it's fine.
  }

  console.log(chalk.green.bold('✅ Pre-commit security shield installed successfully!'));
  console.log(chalk.gray(`Hook written to: ${preCommitPath}`));
}
