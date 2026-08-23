import Table from 'cli-table3';
import chalk from 'chalk';
import { CodeFinding } from '../engines/sast-sql';

// Ops Ledger Color Tokens
const TOKENS = {
  accent: chalk.hex('#3d5afe'),
  accentText: chalk.hex('#506bfe'),
  fg: chalk.hex('#ffffff'),
  muted: chalk.hex('#8a8a8e'),
  codeCyan: chalk.hex('#7294ff'),
  critical: chalk.hex('#ef4444').bold,
  high: chalk.hex('#f97316').bold,
  medium: chalk.hex('#f59e0b').bold,
  low: chalk.hex('#3b82f6').bold,
  success: chalk.hex('#10b981').bold
};

function formatSeverity(severity: string): string {
  switch (severity.toUpperCase()) {
    case 'CRITICAL':
      return chalk.bgHex('#ef4444').hex('#ffffff').bold(' CRITICAL ');
    case 'HIGH':
      return chalk.bgHex('#f97316').hex('#0a0a0a').bold(' HIGH ');
    case 'MEDIUM':
      return chalk.bgHex('#f59e0b').hex('#0a0a0a').bold(' MEDIUM ');
    case 'LOW':
      return chalk.bgHex('#3b82f6').hex('#ffffff').bold(' LOW ');
    default:
      return chalk.bgHex('#8a8a8e').hex('#0a0a0a').bold(' INFO ');
  }
}

export function printTerminalReport(findings: CodeFinding[], targetPath: string, durationMs: number): void {
  console.log('\n' + TOKENS.fg('═'.repeat(80)));
  console.log(
    ` ${TOKENS.accent('●')} ${TOKENS.fg.bold('Security Audit')} ${TOKENS.muted('· White-Box SAST / SCA Engine')}`
  );
  console.log(
    ` Target: ${TOKENS.fg(targetPath)}  ${TOKENS.muted('|')}  Duration: ${TOKENS.fg(`${durationMs}ms`)}`
  );
  console.log(TOKENS.fg('═'.repeat(80)) + '\n');

  if (findings.length === 0) {
    console.log(` ${TOKENS.success('✓ 0 Vulnerabilities Detected.')} Clean bill of health!\n`);
    return;
  }

  // Count breakdown
  let critical = 0;
  let high = 0;
  let medium = 0;
  let low = 0;

  findings.forEach((f) => {
    if (f.severity === 'CRITICAL') critical++;
    else if (f.severity === 'HIGH') high++;
    else if (f.severity === 'MEDIUM') medium++;
    else low++;
  });

  // Summary Metrics Table
  const summaryTable = new Table({
    head: [
      TOKENS.muted('SEVERITY'),
      TOKENS.muted('COUNT'),
      TOKENS.muted('STATUS')
    ],
    chars: {
      'top': '─', 'top-mid': '┬', 'top-left': '┌', 'top-right': '┐',
      'bottom': '─', 'bottom-mid': '┴', 'bottom-left': '└', 'bottom-right': '┘',
      'left': '│', 'left-mid': '├', 'mid': '─', 'mid-mid': '┼',
      'right': '│', 'right-mid': '┤', 'middle': '│'
    },
    style: { head: [], border: ['grey'] }
  });

  summaryTable.push(
    [TOKENS.critical('CRITICAL'), TOKENS.fg(critical.toString()), critical > 0 ? TOKENS.critical('Action Required') : TOKENS.muted('Clear')],
    [TOKENS.high('HIGH'), TOKENS.fg(high.toString()), high > 0 ? TOKENS.high('Action Required') : TOKENS.muted('Clear')],
    [TOKENS.medium('MEDIUM'), TOKENS.fg(medium.toString()), medium > 0 ? TOKENS.medium('Warning') : TOKENS.muted('Clear')],
    [TOKENS.low('LOW'), TOKENS.fg(low.toString()), low > 0 ? TOKENS.low('Advisory') : TOKENS.muted('Clear')]
  );

  console.log(summaryTable.toString());
  console.log('\n' + TOKENS.fg.bold('Detailed Findings Breakdown:') + '\n');

  // Findings Cards
  findings.forEach((finding, index) => {
    const table = new Table({
      chars: {
        'top': '─', 'top-mid': '┬', 'top-left': '┌', 'top-right': '┐',
        'bottom': '─', 'bottom-mid': '┴', 'bottom-left': '└', 'bottom-right': '┘',
        'left': '│', 'left-mid': '├', 'mid': '─', 'mid-mid': '┼',
        'right': '│', 'right-mid': '┤', 'middle': '│'
      },
      style: { border: ['grey'] },
      colWidths: [18, 58]
    });

    table.push(
      [TOKENS.muted('Finding #'), TOKENS.fg.bold(`${index + 1} of ${findings.length}`)],
      [TOKENS.muted('Severity'), formatSeverity(finding.severity)],
      [TOKENS.muted('Rule ID'), TOKENS.muted(finding.ruleId)],
      [TOKENS.muted('Title'), TOKENS.fg.bold(finding.title)],
      [TOKENS.muted('Location'), TOKENS.codeCyan(`${finding.filePath}:${finding.line}:${finding.column}`)],
      [TOKENS.muted('Snippet'), TOKENS.fg(finding.codeSnippet)],
      [TOKENS.muted('Remediation'), TOKENS.accentText(finding.remediation)]
    );

    console.log(table.toString());
    console.log('');
  });
}
