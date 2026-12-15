import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  auditConfig,
  diffEnvs,
  generateSafeExample,
  formatMarkdownReport,
  shannonEntropy,
  PRESETS,
} from '../src/index.mjs';

describe('EnvDoctor Security, Drift & Redaction Engine', () => {
  it('detects AWS Access Key ID and AWS Secret Access Key', () => {
    const env = [
      'AWS_ACCESS_KEY_ID=' + 'AKIA' + 'IOSFODNN7EXAMPLE',
      'AWS_SECRET_ACCESS_KEY=' + 'wJalrXUtnFEMI/K7MDENG/' + 'bPxRfiCYEXAMPLEKEY',
    ].join('\n');
    const a = auditConfig(env);
    const ids = a.findings.map((f) => f.ruleId);
    assert.ok(ids.includes('aws-access-key'));
    assert.ok(ids.includes('aws-secret-access-key'));
    assert.equal(a.verdict, 'CRITICAL_LEAK');
  });

  it('distinguishes OpenAI API keys from Anthropic API keys cleanly', () => {
    const env = [
      'OPENAI_API_KEY=' + 'sk-proj-' + 'DemoOpenAIKey0123456789abcdefghij',
      'ANTHROPIC_API_KEY=' + 'sk-ant-api03-' + 'DemoAnthropicKey0123456789abcdef',
    ].join('\n');
    const a = auditConfig(env);
    const ids = a.findings.map((f) => f.ruleId);
    assert.ok(ids.includes('openai-api-key'));
    assert.ok(ids.includes('anthropic-api-key'));
  });

  it('detects GitHub, Stripe, Slack, Google, SendGrid, PEM Private Key & JWT secrets', () => {
    const env = [
      'GH=' + 'ghp_' + 'DemoGitHubToken0123456789abcdefghij',
      'ST=' + 'sk_live_' + '51DemoStripeKey99887766554433',
      'SL=' + 'xoxb-' + '1234567890-9876543210-DemoSlack',
      'GG=' + 'AIza' + 'SyDemoGoogleApiKey0123456789abcdefg',
      'SG=' + 'SG.' + 'DemoSendGridPartOne123.DemoSendGridPartTwo456',
      'PEM="-----BEGIN ' + 'RSA PRIVATE KEY-----\\nMIIEowIBAAKCAQEA..."',
      'TOK=' + 'eyJhbGciOiJIUzI1NiJ9.' + 'eyJzdWIiOiIxMjM0NTY3ODkwIn0.' + 'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
    ].join('\n');
    const a = auditConfig(env);
    const ids = new Set(a.findings.map((f) => f.ruleId));
    for (const expected of [
      'github-token',
      'stripe-live-key',
      'slack-token',
      'google-api-key',
      'sendgrid-api-key',
      'pem-private-key',
      'jwt-bearer-token',
    ]) {
      assert.ok(ids.has(expected), `Expected rule ${expected} to trigger`);
    }
  });

  it('detects live DB DSN passwords while allowing placeholder DSNs', () => {
    const bad = 'DATABASE_URL=postgresql://admin:' + 'MyLivePass987!' + '@db.prod:5432/app\n';
    const good = 'DATABASE_URL=postgresql://user:<password>@<host>:5432/<db>\n';
    assert.ok(auditConfig(bad).findings.some((f) => f.ruleId === 'db-dsn-password'));
    assert.equal(auditConfig(good).findings.length, 0);
  });

  it('detects unknown high-entropy secrets via Shannon entropy on secret-named keys', () => {
    assert.ok(shannonEntropy('a1B2c3D4e5F6g7H8i9J0kLmN') > 4.0);
    const env = 'WEBHOOK_SIGNING_SECRET=9fK2mP8qR4vW7xZ1bN6cT3yL5hJ0dG\n';
    const a = auditConfig(env);
    assert.ok(a.findings.some((f) => f.ruleId === 'high-entropy-secret'));
  });

  it('flags dangerous production flags (TLS bypass, DEBUG, CORS *, weak JWT, NEXT_PUBLIC_ secret, PG trust)', () => {
    const env = [
      'NODE_TLS_REJECT_UNAUTHORIZED=0',
      'DEBUG=true',
      'CORS_ORIGIN=*',
      'JWT_SECRET=changeme',
      'NEXT_PUBLIC_API_SECRET=live_secret_value_123',
      'POSTGRES_HOST_AUTH_METHOD=trust',
    ].join('\n');
    const a = auditConfig(env);
    const ids = new Set(a.findings.map((f) => f.ruleId));
    for (const expected of [
      'tls-verify-disabled',
      'prod-debug-enabled',
      'wildcard-cors',
      'weak-secret-value',
      'client-exposed-secret',
      'postgres-trust-auth',
    ]) {
      assert.ok(ids.has(expected), `Missing misconfig rule ${expected}`);
    }
  });

  it('flags exposed docker-compose datastores on 0.0.0.0 and allows 127.0.0.1 loopback binding', () => {
    const badAudit = auditConfig(PRESETS['insecure-compose'].text, { filename: 'docker-compose.yml' });
    const ids = new Set(badAudit.findings.map((f) => f.ruleId));
    assert.ok(ids.has('exposed-datastore-port'));
    assert.ok(ids.has('redis-no-auth'));
    assert.ok(ids.has('postgres-trust-auth'));

    const safeCompose = `services:
  redis:
    image: redis:7-alpine
    command: redis-server --requirepass \${REDIS_PASSWORD}
    ports:
      - "127.0.0.1:6379:6379"
`;
    const safeAudit = auditConfig(safeCompose, { filename: 'docker-compose.yml' });
    assert.equal(safeAudit.findings.length, 0);
  });

  it('flags duplicate key shadowing and malformed dotenv syntax as hygiene findings', () => {
    const raw = `PORT=3000\nPORT=4000\nBROKEN_LINE\n`;
    const a = auditConfig(raw);
    const ids = new Set(a.findings.map((f) => f.ruleId));
    assert.ok(ids.has('duplicate-key-shadowing'));
    assert.ok(ids.has('malformed-env-syntax'));
  });

  it('scores a clean .env.example as 100/100 CLEAN', () => {
    const clean = PRESETS['staging-prod-drift'].envs.example;
    const a = auditConfig(clean);
    assert.equal(a.safetyScore, 100);
    assert.equal(a.verdict, 'CLEAN');
    assert.equal(a.findings.length, 0);
  });

  it('detects missing keys, extra keys, empty values, and type mismatches in multi-env diffEnvs', () => {
    const { example, staging, prod } = PRESETS['staging-prod-drift'].envs;
    const d = diffEnvs([
      { name: '.env.example', text: example },
      { name: '.env.staging', text: staging },
      { name: '.env.production', text: prod },
    ]);
    assert.ok(d.missingByEnv['.env.production'].includes('REDIS_URL'));
    assert.ok(d.extraByEnv['.env.staging'].includes('STAGING_SHADOW_FLAG'));
    assert.ok(d.emptyByEnv['.env.production'].includes('WEBHOOK_URL'));
    assert.ok(d.typeMismatches.some((m) => m.key === 'PORT'));
    assert.ok(d.typeMismatches.some((m) => m.key === 'FEATURE_BILLING_V2'));
  });

  it('redacts every raw secret substring cleanly in generateSafeExample for both .env and docker-compose', () => {
    const leaky = PRESETS['leaky-startup'].text;
    const res = generateSafeExample(leaky);
    assert.ok(res.redactedCount >= 7);
    assert.doesNotMatch(res.safeText, /DemoSynth|SuperSecret99|IOSFODNN7EXAMPLE|changeme/);
    assert.match(res.safeText, /OPENAI_API_KEY=<openai-api-key>/);
    assert.match(res.safeText, /ANTHROPIC_API_KEY=<anthropic-api-key>/);
    assert.match(res.safeText, /DATABASE_URL=postgresql:\/\/<user>:<password>@<host>:5432\/<database>/);
    assert.match(res.safeText, /PORT=<port:3000>/);
    assert.match(res.safeText, /DEBUG=false/);

    // Re-auditing the redacted compose file should have zero secret-leak findings
    const composeRed = generateSafeExample(PRESETS['insecure-compose'].text, { filename: 'docker-compose.yml' });
    assert.doesNotMatch(composeRed.safeText, /DemoSynthSlackToken/);
    const reAudit = auditConfig(composeRed.safeText, { filename: 'docker-compose.yml' });
    assert.equal(reAudit.findings.filter((f) => f.category === 'secret-leak').length, 0);
  });

  it('formats a Markdown audit report with verdict, score, and remediation table', () => {
    const a = auditConfig(PRESETS['leaky-startup'].text);
    const md = formatMarkdownReport(a);
    assert.match(md, /# EnvDoctor Security Audit Report/);
    assert.match(md, /CRITICAL_LEAK/);
    assert.match(md, /\| Severity \| Line \| Key \| Finding \| Remediation \|/);
  });
});
