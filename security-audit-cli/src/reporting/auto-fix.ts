import * as fs from 'fs';
import * as path from 'path';
import prompts from 'prompts';
import { diffLines, Change } from 'diff';
import chalk from 'chalk';
import { CodeFinding } from '../engines/sast-sql.js';

export async function processAutoFixes(findings: CodeFinding[]): Promise<void> {
  const fixableFindings = findings.filter((f) => f.patchText);

  if (fixableFindings.length === 0) {
    console.log(chalk.gray('No auto-fixable vulnerabilities found.'));
    return;
  }

  console.log(chalk.blue.bold(`\n🛠️  Found ${fixableFindings.length} auto-fixable issue(s). Starting interactive patch mode...\n`));

  let fixedCount = 0;

  for (const finding of fixableFindings) {
    if (!finding.patchText || !fs.existsSync(finding.filePath)) continue;

    const fileContent = fs.readFileSync(finding.filePath, 'utf-8');
    const lines = fileContent.split('\n');
    
    // Check if the line still matches what we scanned (in case it was already modified)
    const targetLine = lines[finding.line - 1];
    if (!targetLine || !targetLine.includes(finding.codeSnippet)) {
      console.log(chalk.yellow(`Skipping ${finding.ruleId} in ${finding.filePath} (file changed since scan).`));
      continue;
    }

    // Prepare unified diff visual
    console.log(chalk.bold(`? Vulnerability found in ${chalk.cyan(`${finding.filePath}:${finding.line}`)}`));
    console.log(chalk.red(`- ${finding.codeSnippet}`));
    console.log(chalk.green(`+ ${finding.patchText}`));
    console.log('');

    const response = await prompts({
      type: 'confirm',
      name: 'apply',
      message: `Apply this remediation patch automatically?`,
      initial: true
    });

    if (response.apply) {
      // Create new file content with patched line
      // Try to preserve original indentation
      const indentationMatch = targetLine.match(/^(\s*)/);
      const indentation = indentationMatch ? indentationMatch[1] : '';
      
      lines[finding.line - 1] = `${indentation}${finding.patchText}`;
      fs.writeFileSync(finding.filePath, lines.join('\n'), 'utf-8');
      
      console.log(chalk.green('✅ Patch applied successfully!\n'));
      fixedCount++;
    } else {
      console.log(chalk.gray('Skipped patch.\n'));
    }
  }

  console.log(chalk.bold(`Auto-fix complete. Applied ${fixedCount} out of ${fixableFindings.length} available patches.`));
}
