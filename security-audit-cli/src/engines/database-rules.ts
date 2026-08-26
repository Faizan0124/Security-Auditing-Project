import { UniversalRule } from './universal-sast.js';

export const DATABASE_SECURITY_RULES: UniversalRule[] = [
  // ==========================================
  // 1. RAW SQL & DYNAMIC ORM CONCATENATION
  // ==========================================
  {
    id: 'DB-SQLI-RAW-001',
    languages: ['.js', '.ts', '.jsx', '.tsx'],
    severity: 'CRITICAL',
    title: 'Raw SQL Query with Unparameterized Interpolation',
    pattern: /\.(query|raw|execute)\s*\(\s*`.*?\${.*?}.*?`|\.(query|raw|execute)\s*\(\s*['"].*?\s*\+\s*[a-zA-Z0-9_]+/i,
    impact: 'Dynamic variables are directly interpolated into raw SQL queries without parameterized bindings.',
    remediation: 'Use parameterized queries / prepared statements (e.g., `db.query("SELECT * FROM users WHERE id = $1", [id])`).'
  },
  {
    id: 'DB-ORM-RAW-002',
    languages: ['.js', '.ts', '.jsx', '.tsx'],
    severity: 'HIGH',
    title: 'Prisma / Sequelize Raw Query Injection',
    pattern: /\$queryRawUnsafe\s*\(|Sequelize\.literal\s*\(/i,
    impact: 'Using unsafe raw ORM escape hatches ($queryRawUnsafe or Sequelize.literal) exposes the backend to SQL injection.',
    remediation: 'Replace $queryRawUnsafe with tagged template $queryRaw, or use typed ORM criteria objects.'
  },

  // ==========================================
  // 2. NOSQL INJECTION & OBJECT INJECTION
  // ==========================================
  {
    id: 'DB-NOSQLI-MONGO-001',
    languages: ['.js', '.ts', '.jsx', '.tsx'],
    severity: 'HIGH',
    title: 'MongoDB / Mongoose Operator Injection',
    pattern: /\.(find|findOne|updateOne|deleteMany)\s*\(\s*(\b(req\.body|req\.query|req\.params)\b|{\s*\$where\s*:)/i,
    impact: 'Passing unsanitized request objects directly to MongoDB operators allows attacker-controlled queries ($gt, $ne, $where).',
    remediation: 'Sanitize inputs using `mongo-sanitize` or validate query schemas with Zod/Joi before passing to find queries.'
  },

  // ==========================================
  // 3. HARDCODED DATABASE URIS & CREDENTIALS
  // ==========================================
  {
    id: 'DB-CRED-LEAK-001',
    languages: ['*'],
    severity: 'CRITICAL',
    title: 'Hardcoded Database Connection String with Credentials',
    pattern: /(postgres|postgresql|mysql|mongodb|mongodb\+srv|redis):\/\/[a-zA-Z0-9_\-\.]+:[a-zA-Z0-9_\-\.%!#$&*+=@]+@[a-zA-Z0-9_\-\.]+/i,
    impact: 'Database connection strings containing plaintext usernames and passwords are hardcoded in source files.',
    remediation: 'Move database connection URIs to `.env` files or a secure cloud secret manager (AWS Secrets Manager, Vault).'
  },

  // ==========================================
  // 4. INSECURE SSL/TLS CONNECTION FLAGS
  // ==========================================
  {
    id: 'DB-SSL-DISABLED-001',
    languages: ['.js', '.ts', '.jsx', '.tsx'],
    severity: 'HIGH',
    title: 'Insecure Database SSL Configuration (rejectUnauthorized: false)',
    pattern: /ssl\s*:\s*\{\s*rejectUnauthorized\s*:\s*false\s*\}|sslmode\s*=\s*disable/i,
    impact: 'Database connection disables TLS certificate validation, exposing traffic to Man-in-the-Middle (MitM) eavesdropping.',
    remediation: 'Enable full TLS certificate verification (`ssl: { rejectUnauthorized: true }`) and provide the CA certificate bundle.'
  },

  // ==========================================
  // 5. REDIS COMMAND INJECTION & DEFAULT PORTS
  // ==========================================
  {
    id: 'DB-REDIS-INJ-001',
    languages: ['.js', '.ts', '.jsx', '.tsx'],
    severity: 'HIGH',
    title: 'Unsanitized Redis Dynamic Command Execution',
    pattern: /redisClient\.(eval|sendCommand)\s*\(\s*`.*?\${.*?}/i,
    impact: 'Unsanitized string interpolation inside Redis EVAL / Lua script execution.',
    remediation: 'Pass arguments as separate parameter arrays rather than concatenating them into the script body.'
  }
];
