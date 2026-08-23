import { Command } from 'commander';
import { glob } from 'glob';
import * as path from 'path';
import { auditSQLInjection, CodeFinding } from './engines/sast-sql';
import { auditSupabaseMigrations, auditFirestoreRules } from './engines/baas-rules';
import { auditDependencies, auditPolyglotDependencies, auditReachability } from './engines/dependencies';
import { scanUniversalFile } from './engines/universal-sast';
import { auditGitHistory } from './engines/git-history';
import { printTerminalReport } from './reporting/terminal';
import { exportToSARIF } from './reporting/sarif';
import { processAutoFixes } from './reporting/auto-fix';
import { installPreCommitHook } from './commands/init-hook';
import React from 'react';
import { render } from 'ink';
import { Dashboard } from './tui/Dashboard';

const IGNORED_DIRS = [
  '**/node_modules/**',
  '**/.git/**',
  '**/dist/**',
  '**/build/**',
  '**/target/**', // Rust build
  '**/bin/**',
  '**/obj/**', // C# build
  '**/.venv/**', // Python virtualenvs
  '**/vendor/**' // Go / PHP vendor
];

export async function runFullLocalAudit(targetPath: string, includeHistory: boolean = false): Promise<CodeFinding[]> {
  let allFindings: CodeFinding[] = [];

  // 1. Dependency Analysis (SCA via OSV.dev)
  const packageJsonFiles = await glob('**/package.json', {
    cwd: targetPath,
    ignore: ['node_modules/**', 'dist/**', 'build/**']
  });

  for (const pkgFile of packageJsonFiles) {
    const fullPath = path.join(targetPath, pkgFile);
    const depFindings = await auditDependencies(fullPath);
    allFindings.push(...depFindings);
  }

  // 2. AST Code Analysis (SQL Injection)
  const codeFiles = await glob('**/*.{ts,tsx,js,jsx}', {
    cwd: targetPath,
    ignore: ['node_modules/**', '.next/**', 'dist/**', 'build/**']
  });

  for (const file of codeFiles) {
    const fullPath = path.join(targetPath, file);
    const findings = await auditSQLInjection(fullPath);
    allFindings.push(...findings);
  }

  // 3. Supabase SQL Migrations Check
  const sqlFiles = await glob('**/*.sql', {
    cwd: targetPath,
    ignore: ['node_modules/**', 'dist/**']
  });

  for (const file of sqlFiles) {
    const fullPath = path.join(targetPath, file);
    const findings = await auditSupabaseMigrations(fullPath);
    allFindings.push(...findings);
  }

  // 4. Firebase Firestore Rules Check
  const firestoreFiles = await glob('**/firestore.rules', {
    cwd: targetPath,
    ignore: ['node_modules/**']
  });

  for (const file of firestoreFiles) {
    const fullPath = path.join(targetPath, file);
    const findings = await auditFirestoreRules(fullPath);
    allFindings.push(...findings);
  }

  // 5. Polyglot Dependency Analysis (PyPI, Go, Crates)
  const depPolyFindings = await auditPolyglotDependencies(targetPath);
  allFindings.push(...depPolyFindings);

  // 6. Universal Multi-Language SAST Scanning
  const allCodeFiles = await glob('**/*.{ts,tsx,js,jsx,py,go,c,cpp,h,hpp,rs,java,kt,cs,php,rb,sql,json,yaml,env}', {
    cwd: targetPath,
    ignore: IGNORED_DIRS,
    nodir: true
  });

  const BATCH_SIZE = 50;
  for (let i = 0; i < allCodeFiles.length; i += BATCH_SIZE) {
    const chunk = allCodeFiles.slice(i, i + BATCH_SIZE);
    const chunkPromises = chunk.map((file) => scanUniversalFile(path.join(targetPath, file)));
    const chunkResults = await Promise.all(chunkPromises);

    for (const fileFindings of chunkResults) {
      allFindings.push(...fileFindings);
    }
  }

  // 7. Git History Secrets Scanning
  if (includeHistory) {
    const gitFindings = await auditGitHistory(targetPath);
    allFindings.push(...gitFindings);
  }

  // 8. Dependency Reachability Pass
  allFindings = auditReachability(allFindings, allCodeFiles, targetPath);

  return allFindings;
}

const program = new Command();

program
  .name('securityaudit-cli')
  .description('White-box security and dependency auditor')
  .version('1.0.0');

program
  .command('init-hook')
  .description('Install a zero-config Git pre-commit shield')
  .action(() => {
    installPreCommitHook();
  });

program
  .command('scan')
  .argument('[targetPath]', 'Target directory to inspect', '.')
  .option('--output <path>', 'Path to write SARIF JSON report')
  .option('--fail-on <severity>', 'Fail CI pipeline on severity (critical|high|medium)', 'high')
  .option('--fix', 'Interactively apply auto-fix patches')
  .option('--history', 'Scan git history for secrets')
  .option('--tui', 'Launch interactive terminal dashboard')
  .action(async (targetPath: string, options: { output?: string; failOn: string; fix?: boolean; history?: boolean; tui?: boolean }) => {
    const startTime = Date.now();
    const resolvedPath = path.resolve(targetPath);

    const findings = await runFullLocalAudit(resolvedPath, options.history);
    const duration = Date.now() - startTime;

    if (options.tui) {
      render(React.createElement(Dashboard, { findings, duration }));
      return; // Skip static report and exit handling when in TUI mode
    }

    if (options.fix) {
      await processAutoFixes(findings);
      return;
    }

    printTerminalReport(findings, resolvedPath, duration);

    if (options.output) {
      exportToSARIF(findings, options.output);
    }

    // Enforce Exit Codes for CI/CD Gates
    const shouldFail = findings.some((f) => {
      if (options.failOn === 'medium') {
        return ['CRITICAL', 'HIGH', 'MEDIUM'].includes(f.severity);
      }
      return ['CRITICAL', 'HIGH'].includes(f.severity);
    });

    if (shouldFail) {
      process.exit(1);
    }
  });

program.parse(process.argv);
