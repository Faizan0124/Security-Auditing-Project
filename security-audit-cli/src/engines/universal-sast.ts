import * as fs from 'fs';
import * as readline from 'readline';
import { CodeFinding } from './sast-sql';

export interface UniversalRule {
  id: string;
  languages: string[]; // extensions: ['.py', '.go', '.c', '.cpp', '.rs', '.java', '.php', '.rb', '.cs', '.js', '.ts']
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  title: string;
  pattern: RegExp;
  impact: string;
  remediation: string;
  safeReplacement?: string;
}

export const UNIVERSAL_RULES: UniversalRule[] = [
  // 1. Python Security Rules
  {
    id: 'PY-CMD-INJECTION',
    languages: ['.py'],
    severity: 'CRITICAL',
    title: 'Command Injection via Subprocess / OS System',
    pattern: /(?:subprocess\.(?:Popen|call|run|check_output)\s*\([^)]*shell\s*=\s*True|os\.system\s*\(|os\.popen\s*\()/g,
    impact: 'Executes unvalidated shell commands with application-level permissions.',
    remediation: 'Pass arguments as a list without shell=True: subprocess.run(["cmd", arg1, arg2], check=True)',
    safeReplacement: 'subprocess.run([$1], check=True)'
  },
  {
    id: 'PY-INSECURE-DESERIALIZATION',
    languages: ['.py'],
    severity: 'CRITICAL',
    title: 'Insecure Object Deserialization (Pickle)',
    pattern: /pickle\.(?:loads|load)\s*\(/g,
    impact: 'Arbitrary code execution triggered during deserialization of untrusted payload byte streams.',
    remediation: 'Replace pickle with secure data serialization formats like JSON, MessagePack, or Protocol Buffers.'
  },

  // 2. C / C++ Memory Safety Rules
  {
    id: 'CPP-UNBOUNDED-BUFFER-COPY',
    languages: ['.c', '.cpp', '.h', '.hpp', '.cc'],
    severity: 'CRITICAL',
    title: 'Dangerous Unbounded Buffer Copy (strcpy / gets / sprintf)',
    pattern: /\b(?:strcpy|gets|strcat|sprintf)\s*\(/g,
    impact: 'Stack-based buffer overflow allowing memory corruption and arbitrary code execution.',
    remediation: 'Use bounded alternatives: strncpy(), snprintf(), or std::string.'
  },
  {
    id: 'CPP-FORMAT-STRING-VULN',
    languages: ['.c', '.cpp'],
    severity: 'HIGH',
    title: 'Potential Uncontrolled Format String',
    pattern: /printf\s*\(\s*[a-zA-Z_][a-zA-Z0-9_]*\s*\)/g,
    impact: 'Passing variable strings directly as format specifiers enables unauthorized stack reads and writes.',
    remediation: 'Always provide an explicit format specifier: printf("%s", user_var);'
  },

  // 3. Go (Golang) Security Rules
  {
    id: 'GO-RAW-SQL-INJECTION',
    languages: ['.go'],
    severity: 'CRITICAL',
    title: 'SQL Injection in Database Query',
    pattern: /\.(?:Query|QueryRow|Exec)\s*\(\s*(?:fmt\.Sprintf|"[^"]*"\s*\+)/g,
    impact: 'String-formatted SQL queries allow attackers to bypass authentication and extract database records.',
    remediation: 'Use parameterized placeholder queries: db.Query("SELECT * FROM users WHERE id = ?", userID)'
  },
  {
    id: 'GO-TLS-MIN-VERSION',
    languages: ['.go'],
    severity: 'MEDIUM',
    title: 'Insecure or Unenforced Minimum TLS Version',
    pattern: /&tls\.Config\s*{[^}]*InsecureSkipVerify\s*:\s*true/g,
    impact: 'Disables server certificate validation, enabling Man-in-the-Middle (MITM) attacks.',
    remediation: 'Set InsecureSkipVerify: false and enforce tls.VersionTLS12 minimum.'
  },

  // 4. Java / Kotlin Security Rules
  {
    id: 'JAVA-XXE-PARSER',
    languages: ['.java', '.kt'],
    severity: 'HIGH',
    title: 'XML External Entity (XXE) Vulnerability',
    pattern: /DocumentBuilderFactory\s*\.\s*newInstance\s*\(\s*\)/g,
    impact: 'Unprotected XML parsers can read arbitrary local files or initiate internal SSRF requests.',
    remediation: 'Set factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);'
  },

  // 5. Rust Security Rules
  {
    id: 'RS-UNGUARDED-UNSAFE',
    languages: ['.rs'],
    severity: 'MEDIUM',
    title: 'Explicit Unsafe Memory Block',
    pattern: /\bunsafe\s*\{/g,
    impact: 'Bypasses compiler memory-safety guarantees (dangling pointers, race conditions).',
    remediation: 'Isolate and document safety invariants, or refactor to safe idiomatic Rust abstractions.'
  },

  // 6. PHP Security Rules
  {
    id: 'PHP-REMOTE-CODE-EXEC',
    languages: ['.php'],
    severity: 'CRITICAL',
    title: 'Dangerous Dynamic Execution (eval / preg_replace /e)',
    pattern: /\b(?:eval|assert|create_function)\s*\(|\bpreg_replace\s*\(\s*['"].*\/e['"]/g,
    impact: 'Direct remote code execution through evaluation of dynamic PHP strings.',
    remediation: 'Eliminate eval() calls and use static handlers or safe mapping dictionaries.'
  },

  // 7. Universal Hardcoded Credentials (All Files)
  {
    id: 'UNIVERSAL-PRIVATE-KEY',
    languages: ['*'],
    severity: 'CRITICAL',
    title: 'Exposed Cryptographic Private Key',
    pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g,
    impact: 'Compromises server identities, SSH infrastructure, or signing keys.',
    remediation: 'Remove private keys from source control immediately and store in a secure secret manager (e.g. AWS Secrets Manager, Vault).'
  }
];

/**
 * Stream-based file scanner optimized for massive source files without high memory usage
 */
export async function scanUniversalFile(filePath: string): Promise<CodeFinding[]> {
  const findings: CodeFinding[] = [];
  const ext = '.' + filePath.split('.').pop()?.toLowerCase();

  // Match relevant rules by file extension
  const activeRules = UNIVERSAL_RULES.filter(
    (r) => r.languages.includes('*') || r.languages.includes(ext)
  );

  if (activeRules.length === 0) return findings;

  const fileStream = fs.createReadStream(filePath, { encoding: 'utf-8' });
  const rl = readline.createInterface({ input: fileStream, crlfDelay: Infinity });

  let lineNumber = 0;

  for await (const line of rl) {
    lineNumber++;

    // Skip empty lines or oversized binary-like lines (minified assets)
    if (!line.trim() || line.length > 2000) continue;

    for (const rule of activeRules) {
      rule.pattern.lastIndex = 0;
      if (rule.pattern.test(line)) {
        let patchText: string | undefined = undefined;

        // Try simple replacement if a safeReplacement is defined
        if (rule.safeReplacement) {
          rule.pattern.lastIndex = 0; // reset regex for replace
          const replaced = line.replace(rule.pattern, rule.safeReplacement);
          if (replaced !== line) {
            patchText = replaced.trim();
          }
        }

        findings.push({
          filePath,
          line: lineNumber,
          column: 1,
          ruleId: rule.id,
          severity: rule.severity,
          title: rule.title,
          codeSnippet: line.trim(),
          remediation: rule.remediation,
          patchText
        });
      }
    }
  }

  return findings;
}
