/**
 * EnvDoctor — 20+ rule secret-leak, misconfiguration, drift-diff & safe AI-share redaction engine.
 * 100% offline, deterministic, zero runtime dependencies.
 */
import { parseConfig } from './parser.mjs';

const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1 };

const PLACEHOLDER_RE =
  /^(?:<[^>]+>|your[_-]|changeme[_-]?here|replace[_-]?me|example|dummy|placeholder|\$\{[^}]+\}|\*+|x{6,})$/i;

const WEAK_SECRETS = new Set([
  'secret',
  'changeme',
  'password',
  'pass',
  '123456',
  '12345678',
  'admin',
  'root',
  'test',
  'dev',
  'qwerty',
  'letmein',
  'default',
  'jwt_secret',
  'mysecret',
]);

const SECRET_KEY_NAME_RE =
  /(secret|token|api[_-]?key|private[_-]?key|password|passwd|pwd|credential|auth[_-]?key|signing[_-]?key|access[_-]?key|webhook[_-]?secret|client[_-]?secret|dsn|database[_-]?url|redis[_-]?url|encryption[_-]?key)/i;

const CLIENT_PUBLIC_PREFIX_RE = /^(NEXT_PUBLIC_|VITE_|REACT_APP_|NUXT_PUBLIC_|PUBLIC_)/;

export const SECRET_RULES = [
  {
    id: 'aws-access-key',
    severity: 'critical',
    title: 'AWS Access Key ID exposed',
    re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
    placeholder: '<aws-access-key-id>',
    remediation: 'Revoke key in AWS IAM immediately and use short-lived OIDC / IAM roles.',
  },
  {
    id: 'anthropic-api-key',
    severity: 'critical',
    title: 'Anthropic API Key exposed',
    re: /\bsk-ant-(?:api\d+-)?[A-Za-z0-9_-]{20,}\b/,
    placeholder: '<anthropic-api-key>',
    remediation: 'Rotate key in Anthropic Console and load strictly via runtime secrets manager.',
  },
  {
    id: 'openai-api-key',
    severity: 'critical',
    title: 'OpenAI API Key exposed',
    re: /\bsk-(?:proj-|svcacct-)?(?!ant-)[A-Za-z0-9_-]{20,}\b/,
    placeholder: '<openai-api-key>',
    remediation: 'Revoke key in OpenAI dashboard and inject at runtime via environment secrets.',
  },
  {
    id: 'github-token',
    severity: 'critical',
    title: 'GitHub Personal / OAuth Token exposed',
    re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/,
    placeholder: '<github-token>',
    remediation: 'Revoke token in GitHub Settings > Developer Settings immediately.',
  },
  {
    id: 'stripe-live-key',
    severity: 'critical',
    title: 'Stripe Live Secret / Restricted Key exposed',
    re: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/,
    placeholder: '<stripe-live-secret-key>',
    remediation: 'Roll live key in Stripe Dashboard and never commit production billing keys.',
  },
  {
    id: 'slack-token',
    severity: 'high',
    title: 'Slack Bot / User / App Token exposed',
    re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/,
    placeholder: '<slack-token>',
    remediation: 'Rotate token in Slack App settings and restrict OAuth scopes.',
  },
  {
    id: 'google-api-key',
    severity: 'high',
    title: 'Google Cloud / Gemini API Key exposed',
    re: /\bAIza[0-9A-Za-z_-]{30,}\b/,
    placeholder: '<google-api-key>',
    remediation: 'Restrict API key referrers/APIs or rotate in Google Cloud Console.',
  },
  {
    id: 'sendgrid-api-key',
    severity: 'high',
    title: 'SendGrid API Key exposed',
    re: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/,
    placeholder: '<sendgrid-api-key>',
    remediation: 'Revoke key in SendGrid and issue least-privilege mail-send credentials.',
  },
  {
    id: 'pem-private-key',
    severity: 'critical',
    title: 'Private Key PEM material embedded',
    re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/,
    placeholder: '<private-key-pem>',
    remediation: 'Remove private key from env files; mount read-only secret file or KMS key.',
  },
  {
    id: 'jwt-bearer-token',
    severity: 'high',
    title: 'Signed JWT Token hardcoded',
    re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
    placeholder: '<jwt-token>',
    remediation: 'Do not hardcode signed JWTs in config files; mint tokens dynamically.',
  },
  {
    id: 'db-dsn-password',
    severity: 'critical',
    title: 'Database / Broker URL with embedded password',
    re: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps):\/\/[^/\s:@]+:([^/\s@]{3,})@/i,
    placeholder: '<database-dsn>',
    remediation: 'Rotate database password and keep live DSNs out of shared configs/prompts.',
  },
];

export function shannonEntropy(str) {
  const s = String(str ?? '');
  if (!s.length) return 0;
  const freq = new Map();
  for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / s.length;
    entropy -= p * Math.log2(p);
  }
  return Math.round(entropy * 1000) / 1000;
}

export function maskSecretSnippet(val) {
  const s = String(val ?? '');
  if (s.length <= 8) return '***';
  return `${s.slice(0, 4)}…${s.slice(-3)} (${s.length} chars)`;
}

function isPlaceholderValue(val) {
  const s = String(val ?? '').trim();
  if (!s) return true;
  return PLACEHOLDER_RE.test(s);
}

export function auditConfig(rawText, options = {}) {
  const parsed = parseConfig(rawText, options);
  const findings = [];

  for (const entry of parsed.entries) {
    const { key, value, line, service } = entry;
    const trimmedVal = String(value ?? '').trim();
    const loc = service ? `${service}:${key}` : key;

    // 1. Check explicit secret regex rules
    let matchedSecretRule = false;
    for (const rule of SECRET_RULES) {
      const m = trimmedVal.match(rule.re);
      if (!m) continue;
      if (rule.id === 'db-dsn-password' && isPlaceholderValue(m[1])) continue;
      matchedSecretRule = true;
      findings.push({
        ruleId: rule.id,
        severity: rule.severity,
        category: 'secret-leak',
        line,
        key: loc,
        title: rule.title,
        evidence: maskSecretSnippet(trimmedVal),
        remediation: rule.remediation,
      });
      break;
    }

    // 2. AWS Secret Access Key by key name + length
    if (!matchedSecretRule && /AWS_SECRET/i.test(key) && !isPlaceholderValue(trimmedVal) && trimmedVal.length >= 28) {
      matchedSecretRule = true;
      findings.push({
        ruleId: 'aws-secret-access-key',
        severity: 'critical',
        category: 'secret-leak',
        line,
        key: loc,
        title: 'AWS Secret Access Key exposed',
        evidence: maskSecretSnippet(trimmedVal),
        remediation: 'Rotate AWS IAM secret immediately and never paste into chat or git.',
      });
    }

    // 3. High-entropy unknown secret on secret-like key name (skip URLs/DSNs & angle-bracket placeholders)
    if (
      !matchedSecretRule &&
      SECRET_KEY_NAME_RE.test(key) &&
      !isPlaceholderValue(trimmedVal) &&
      trimmedVal.length >= 16 &&
      !/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmedVal) &&
      !/<[a-z0-9_-]+>/i.test(trimmedVal)
    ) {
      const ent = shannonEntropy(trimmedVal);
      if (ent >= 3.5) {
        findings.push({
          ruleId: 'high-entropy-secret',
          severity: 'high',
          category: 'secret-leak',
          line,
          key: loc,
          title: `High-entropy secret detected (H=${ent} bits/char)`,
          evidence: maskSecretSnippet(trimmedVal),
          remediation: 'Redact before sharing or committing; inject via secrets manager.',
        });
      }
    }

    // 4. Client-bundle public prefix leaking sensitive key
    if (CLIENT_PUBLIC_PREFIX_RE.test(key) && SECRET_KEY_NAME_RE.test(key) && !isPlaceholderValue(trimmedVal)) {
      findings.push({
        ruleId: 'client-exposed-secret',
        severity: 'critical',
        category: 'misconfig',
        line,
        key: loc,
        title: 'Sensitive credential prefixed with browser-public variable name',
        evidence: `${key} is bundled into client JS`,
        remediation: 'Remove NEXT_PUBLIC_/VITE_/REACT_APP_ prefix and access only on the server.',
      });
    }

    // 5. Dangerous TLS verification bypass
    if (
      (/^(NODE_TLS_REJECT_UNAUTHORIZED|PYTHONHTTPSVERIFY)$/i.test(key) && trimmedVal === '0') ||
      (/^(SSL_VERIFY|TLS_VERIFY)$/i.test(key) && /^(false|0|no)$/i.test(trimmedVal))
    ) {
      findings.push({
        ruleId: 'tls-verify-disabled',
        severity: 'critical',
        category: 'misconfig',
        line,
        key: loc,
        title: 'TLS certificate verification disabled (MITM risk)',
        evidence: `${key}=${trimmedVal}`,
        remediation: 'Remove TLS bypass and trust proper CA certificates instead.',
      });
    }

    // 6. Production debug mode enabled
    if (
      (/^(DEBUG|APP_DEBUG|FLASK_DEBUG|DJANGO_DEBUG|NEXT_DEBUG)$/i.test(key) &&
        /^(true|1|yes|\*|on)$/i.test(trimmedVal)) ||
      (key === 'NODE_ENV' && trimmedVal === 'development' && options.prodCheck)
    ) {
      findings.push({
        ruleId: 'prod-debug-enabled',
        severity: 'high',
        category: 'misconfig',
        line,
        key: loc,
        title: 'Verbose DEBUG mode enabled',
        evidence: `${key}=${trimmedVal}`,
        remediation: 'Set DEBUG=false in staging/production to prevent stack-trace & secret leaks.',
      });
    }

    // 7. Wildcard CORS origin
    if (/^(CORS_ORIGIN|CORS_ALLOWED_ORIGINS|ALLOWED_ORIGINS|ACCESS_CONTROL_ALLOW_ORIGIN)$/i.test(key) && trimmedVal === '*') {
      findings.push({
        ruleId: 'wildcard-cors',
        severity: 'high',
        category: 'misconfig',
        line,
        key: loc,
        title: 'Wildcard CORS origin (*)',
        evidence: `${key}=*`,
        remediation: 'Restrict CORS origins to an explicit allowlist of trusted domains.',
      });
    }

    // 8. Weak / guessable secret or DB password
    if (
      /(JWT_SECRET|SESSION_SECRET|APP_SECRET|SECRET_KEY|POSTGRES_PASSWORD|MYSQL_ROOT_PASSWORD|REDIS_PASSWORD)/i.test(key) &&
      trimmedVal &&
      !isPlaceholderValue(trimmedVal) &&
      (WEAK_SECRETS.has(trimmedVal.toLowerCase()) || trimmedVal.length < 10)
    ) {
      findings.push({
        ruleId: 'weak-secret-value',
        severity: 'high',
        category: 'misconfig',
        line,
        key: loc,
        title: 'Weak or default secret/password value',
        evidence: `${key} (${trimmedVal.length} chars)`,
        remediation: 'Generate a ≥32-byte cryptographically random secret (`openssl rand -hex 32`).',
      });
    }

    // 9. Postgres passwordless trust auth
    if (key === 'POSTGRES_HOST_AUTH_METHOD' && trimmedVal.toLowerCase() === 'trust') {
      findings.push({
        ruleId: 'postgres-trust-auth',
        severity: 'critical',
        category: 'misconfig',
        line,
        key: loc,
        title: 'PostgreSQL configured with passwordless trust authentication',
        evidence: 'POSTGRES_HOST_AUTH_METHOD=trust',
        remediation: 'Set a strong POSTGRES_PASSWORD and use scram-sha-256 authentication.',
      });
    }
  }

  // 10. Docker Compose exposed datastore ports on 0.0.0.0 (or default all interfaces)
  for (const svc of parsed.services) {
    const isDatastore = /(redis|postgres|mysql|mariadb|mongo|elastic)/i.test(`${svc.name} ${svc.image}`);
    for (const p of svc.ports) {
      const spec = p.spec;
      const bindsLocalhost = /^(127\.0\.0\.1|localhost|::1):/.test(spec);
      const isRiskyPort = /(^|:)(5432|6379|3306|27017|9200)\b/.test(spec);
      if ((isDatastore || isRiskyPort) && !bindsLocalhost) {
        findings.push({
          ruleId: 'exposed-datastore-port',
          severity: 'high',
          category: 'misconfig',
          line: p.line,
          key: `${svc.name}:ports`,
          title: `Datastore service "${svc.name}" bound to all interfaces (0.0.0.0)`,
          evidence: spec,
          remediation: `Bind strictly to loopback ("127.0.0.1:${spec.replace(/^0\.0\.0\.0:/, '')}") or remove host port mapping.`,
        });
      }
    }
    if (/redis/i.test(`${svc.name} ${svc.image}`) && !/requirepass/i.test(svc.command) && !svc.envKeys.some((k) => /PASS/i.test(k))) {
      findings.push({
        ruleId: 'redis-no-auth',
        severity: 'medium',
        category: 'misconfig',
        line: svc.line,
        key: `${svc.name}:command`,
        title: `Redis service "${svc.name}" has no password (--requirepass) configured`,
        evidence: svc.image || svc.name,
        remediation: 'Add `--requirepass ${REDIS_PASSWORD}` or keep Redis strictly on an isolated internal network.',
      });
    }
  }

  // 11. Duplicate keys shadowing earlier definitions
  for (const dup of parsed.duplicates) {
    findings.push({
      ruleId: 'duplicate-key-shadowing',
      severity: 'medium',
      category: 'hygiene',
      line: dup.shadowLine,
      key: dup.service ? `${dup.service}:${dup.key}` : dup.key,
      title: `Duplicate key "${dup.key}" silently overrides line ${dup.firstLine}`,
      evidence: `line ${dup.firstLine} -> shadowed at line ${dup.shadowLine}`,
      remediation: 'Remove the duplicate key so runtime configuration is unambiguous.',
    });
  }

  // 12. Syntax issues
  for (const issue of parsed.syntaxIssues) {
    findings.push({
      ruleId: 'malformed-env-syntax',
      severity: 'medium',
      category: 'hygiene',
      line: issue.line,
      key: `line:${issue.line}`,
      title: issue.message,
      evidence: issue.code,
      remediation: 'Fix syntax so dotenv loaders parse this line consistently across environments.',
    });
  }

  findings.sort((a, b) => (SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]) || a.line - b.line);

  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;

  const penalty = counts.critical * 30 + counts.high * 15 + counts.medium * 6 + counts.low * 2;
  const safetyScore = Math.max(0, 100 - penalty);
  const verdict = counts.critical > 0 ? 'CRITICAL_LEAK' : counts.high > 0 ? 'HIGH_RISK' : counts.medium > 0 ? 'WARN' : 'CLEAN';

  return {
    format: parsed.format,
    entryCount: parsed.entries.length,
    serviceCount: parsed.services.length,
    safetyScore,
    verdict,
    counts,
    findings,
  };
}

export function diffEnvs(sources) {
  if (!Array.isArray(sources) || sources.length < 2) {
    throw new Error('diffEnvs requires at least 2 environment sources [{ name, text }, ...].');
  }
  const parsedList = sources.map((s) => {
    const p = parseConfig(s.text, { filename: s.name });
    const map = new Map();
    for (const e of p.entries) map.set(e.key, e);
    return { name: s.name, map };
  });

  const allKeys = [...new Set(parsedList.flatMap((p) => [...p.map.keys()]))].sort();
  const baseline = parsedList[0];

  const missingByEnv = {};
  const extraByEnv = {};
  const emptyByEnv = {};
  const typeMismatches = [];

  for (const p of parsedList) {
    missingByEnv[p.name] = [];
    extraByEnv[p.name] = [];
    emptyByEnv[p.name] = [];
  }

  const matrix = [];
  for (const key of allKeys) {
    const row = { key, states: {} };
    const nonEmptyTypes = new Set();

    for (const p of parsedList) {
      const entry = p.map.get(key);
      if (!entry) {
        row.states[p.name] = 'MISSING';
        if (baseline.map.has(key) && p.name !== baseline.name) missingByEnv[p.name].push(key);
        if (!baseline.map.has(key) && p.name === baseline.name) missingByEnv[baseline.name].push(key);
      } else if (entry.valueType === 'empty') {
        row.states[p.name] = 'EMPTY';
        emptyByEnv[p.name].push(key);
      } else {
        row.states[p.name] = entry.valueType;
        nonEmptyTypes.add(entry.valueType);
      }

      if (p.name !== baseline.name && entry && !baseline.map.has(key)) {
        extraByEnv[p.name].push(key);
      }
    }

    const typesArr = [...nonEmptyTypes];
    // Ignore benign integer vs port distinction
    const normalizedTypes = [...new Set(typesArr.map((t) => (t === 'port' ? 'integer' : t)))];
    if (normalizedTypes.length > 1) {
      typeMismatches.push({
        key,
        types: Object.fromEntries(parsedList.map((p) => [p.name, row.states[p.name]])),
      });
    }
    matrix.push(row);
  }

  const totalDriftIssues =
    Object.values(missingByEnv).reduce((a, b) => a + b.length, 0) +
    Object.values(extraByEnv).reduce((a, b) => a + b.length, 0) +
    Object.values(emptyByEnv).reduce((a, b) => a + b.length, 0) +
    typeMismatches.length;

  return {
    envNames: parsedList.map((p) => p.name),
    totalKeys: allKeys.length,
    totalDriftIssues,
    missingByEnv,
    extraByEnv,
    emptyByEnv,
    typeMismatches,
    matrix,
  };
}

function redactDsnValue(val) {
  return val.replace(
    /\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps):\/\/([^/\s:@]+):([^/\s@]+)@([^/\s:]+)(?::(\d+))?(\/[^\s?]*)?(\?[^\s]*)?/gi,
    (_, proto, _user, _pass, _host, port, dbPath) =>
      `${proto}://<user>:<password>@<host>${port ? `:${port}` : ''}${dbPath ? '/<database>' : ''}`,
  );
}

function inferRedactedPlaceholder(key, val) {
  const trimmed = String(val ?? '').trim();
  if (!trimmed) return '';
  if (isPlaceholderValue(trimmed)) return trimmed;

  for (const rule of SECRET_RULES) {
    if (rule.re.test(trimmed)) {
      if (rule.id === 'db-dsn-password') return redactDsnValue(trimmed);
      return rule.placeholder;
    }
  }

  if (SECRET_KEY_NAME_RE.test(key)) {
    const slug = key.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
    return `<${slug}>`;
  }

  if (trimmed.length >= 20 && shannonEntropy(trimmed) >= 3.8 && !/^https?:\/\//i.test(trimmed)) {
    return '<redacted-high-entropy-value>';
  }

  // Safe non-secret values get helpful type hints or safe value preservation
  if (/^(true|false)$/i.test(trimmed)) {
    return /^DEBUG$/i.test(key) ? 'false' : '<bool>';
  }
  if (/^\d+$/.test(trimmed)) {
    return /PORT/i.test(key) ? `<port:${trimmed}>` : trimmed;
  }
  if (/^https?:\/\//i.test(trimmed)) {
    return '<url>';
  }
  return trimmed;
}

export function generateSafeExample(rawText, options = {}) {
  const parsed = parseConfig(rawText, options);
  const text = String(rawText ?? '').replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');

  if (parsed.format === 'docker-compose') {
    let redactedCount = 0;
    const outLines = text.split('\n').map((line) => {
      // List item `- KEY=VALUE`
      const listMatch = line.match(/^(\s*-\s*["']?)([A-Za-z_][A-Za-z0-9_]*)=([^"'\n]*)(["']?.*)$/);
      if (listMatch) {
        const [, pre, key, val, post] = listMatch;
        const safeVal = inferRedactedPlaceholder(key, val);
        if (safeVal !== val.trim()) redactedCount += 1;
        return `${pre}${key}=${safeVal}${post}`;
      }
      // Map item `KEY: VALUE` (only uppercase env-like keys)
      const mapMatch = line.match(/^(\s+)([A-Z][A-Z0-9_]{2,})(\s*:\s*)(.+)$/);
      if (mapMatch) {
        const [, indent, key, sep, val] = mapMatch;
        const clean = val.trim().replace(/^["']|["']$/g, '');
        const safeVal = inferRedactedPlaceholder(key, clean);
        if (safeVal !== clean) redactedCount += 1;
        return `${indent}${key}${sep}${safeVal}`;
      }
      return line;
    });
    return {
      format: 'docker-compose',
      redactedCount,
      safeText: outLines.join('\n'),
    };
  }

  let redactedCount = 0;
  const outLines = [];
  const lines = text.split('\n');
  const entryByLine = new Map(parsed.entries.map((e) => [e.line, e]));

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      outLines.push(rawLine);
      continue;
    }
    const entry = entryByLine.get(lineNo);
    if (!entry) continue;

    // Skip continuation lines of multiline quoted values
    if (entry.quoted && entry.value.includes('\n')) {
      const extraLines = entry.value.split('\n').length - 1;
      i += extraLines;
    }

    const safeVal = inferRedactedPlaceholder(entry.key, entry.value);
    if (safeVal !== entry.value.trim()) redactedCount += 1;
    const prefix = entry.exported ? 'export ' : '';
    outLines.push(`${prefix}${entry.key}=${safeVal}`);
  }

  return {
    format: 'dotenv',
    redactedCount,
    safeText: outLines.join('\n'),
  };
}

export function formatMarkdownReport(audit) {
  const rows = audit.findings
    .map(
      (f) =>
        `| ${f.severity.toUpperCase()} | L${f.line} | \`${f.key}\` | ${f.title} | ${f.remediation} |`,
    )
    .join('\n');

  return `# EnvDoctor Security Audit Report

- **Format:** \`${audit.format}\`
- **Verdict:** **${audit.verdict}** (Safety Score: **${audit.safetyScore}/100**)
- **Findings:** Critical=${audit.counts.critical} · High=${audit.counts.high} · Medium=${audit.counts.medium} · Low=${audit.counts.low}

${audit.findings.length ? `| Severity | Line | Key | Finding | Remediation |\n| --- | --- | --- | --- | --- |\n${rows}` : '_No security or hygiene issues detected._'}
`;
}
