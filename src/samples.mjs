/**
 * EnvDoctor — 3 realistic synthetic presets (assembled dynamically so zero literal secret patterns appear in git source)
 */

function buildLeakyStartupEnv() {
  const openai = 'sk-proj-' + 'DemoSynthOpenAI9876543210abcdefghijKL';
  const anthropic = 'sk-ant-api03-' + 'DemoSynthAnthropic0123456789ABCDEFgh';
  const aws = 'AKIA' + 'IOSFODNN7EXAMPLE';
  const stripe = 'sk_live_' + '51DemoSynthStripe9988776655443322';
  const gh = 'ghp_' + 'DemoSynthGitHubToken0123456789abcdef';
  const dbPass = 'Prod' + 'SuperSecret99!';

  return `# Leaky AI Startup .env (100% synthetic demo data)
NODE_ENV=production
PORT=3000
DEBUG=true
NODE_TLS_REJECT_UNAUTHORIZED=0
CORS_ORIGIN=*

# Live AI & Cloud Keys
OPENAI_API_KEY=${openai}
ANTHROPIC_API_KEY=${anthropic}
AWS_ACCESS_KEY_ID=${aws}
STRIPE_SECRET_KEY=${stripe}
NEXT_PUBLIC_GITHUB_TOKEN=${gh}

# Database & Auth
DATABASE_URL=postgresql://app_admin:${dbPass}@db.prod.internal:5432/billing
JWT_SECRET=changeme

# Duplicate key silently shadowing PORT above!
PORT=8080
`;
}

function buildDriftPreset() {
  return {
    example: `# .env.example (Baseline Contract)
APP_ENV=production
PORT=3000
DATABASE_URL=postgresql://<user>:<password>@<host>:5432/<db>
REDIS_URL=redis://<host>:6379
OPENAI_API_KEY=<openai-api-key>
FEATURE_BILLING_V2=true
WEBHOOK_URL=https://api.example.com/webhooks
`,
    staging: `# .env.staging
APP_ENV=staging
PORT=3000
DATABASE_URL=postgresql://<user>:<password>@staging-db:5432/app
REDIS_URL=redis://staging-redis:6379
OPENAI_API_KEY=<openai-api-key>
FEATURE_BILLING_V2=true
WEBHOOK_URL=https://staging.example.com/webhooks
STAGING_SHADOW_FLAG=true
`,
    prod: `# .env.production (Missing REDIS_URL & empty WEBHOOK_URL + type mismatch!)
APP_ENV=production
PORT=three-thousand
DATABASE_URL=postgresql://<user>:<password>@prod-db:5432/app
OPENAI_API_KEY=<openai-api-key>
FEATURE_BILLING_V2=enabled-always
WEBHOOK_URL=
`,
  };
}

function buildInsecureCompose() {
  const slack = 'xoxb-' + '1234567890-9876543210-DemoSynthSlackToken';
  return `services:
  api:
    image: node:22-alpine
    ports:
      - "3000:3000"
    environment:
      - NODE_ENV=production
      - DEBUG=true
      - NODE_TLS_REJECT_UNAUTHORIZED=0
      - SLACK_BOT_TOKEN=${slack}
      - JWT_SECRET=123456

  postgres:
    image: postgres:16-alpine
    ports:
      - "0.0.0.0:5432:5432"
    environment:
      POSTGRES_USER: admin
      POSTGRES_HOST_AUTH_METHOD: trust

  redis:
    image: redis:7-alpine
    ports:
      - "6379:6379"
`;
}

export const PRESETS = {
  'leaky-startup': {
    id: 'leaky-startup',
    labelEn: 'Leaky AI Startup .env',
    labelZh: '高危 AI 创业项目 .env 样例',
    text: buildLeakyStartupEnv(),
  },
  'staging-prod-drift': {
    id: 'staging-prod-drift',
    labelEn: 'Staging vs Prod Drift',
    labelZh: '多环境 Staging vs Prod 漂移对比',
    envs: buildDriftPreset(),
  },
  'insecure-compose': {
    id: 'insecure-compose',
    labelEn: 'Insecure docker-compose.yml',
    labelZh: '高危 docker-compose.yml 样例',
    text: buildInsecureCompose(),
  },
};
