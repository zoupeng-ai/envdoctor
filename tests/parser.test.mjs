import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  detectConfigFormat,
  inferValueType,
  parseDotEnv,
  parseDockerCompose,
  parseConfig,
} from '../src/index.mjs';

describe('EnvDoctor .env & docker-compose.yml Parser', () => {
  it('parses UTF-8 BOM, comments, export prefix, and unquoted inline comments', () => {
    const raw = `\uFEFF# header comment\nexport PORT=8080 # server port\nHOST=localhost\n`;
    const p = parseDotEnv(raw);
    assert.equal(p.format, 'dotenv');
    assert.equal(p.entries.length, 2);
    assert.equal(p.entries[0].key, 'PORT');
    assert.equal(p.entries[0].value, '8080');
    assert.equal(p.entries[0].exported, true);
    assert.equal(p.entries[1].value, 'localhost');
  });

  it('parses single-quoted literals and double-quoted multiline / escaped values', () => {
    const raw = `SINGLE='keep # hash and \\n literal'\nDOUBLE="line1\\nline2"\nMULTI="first\nsecond"\n`;
    const p = parseDotEnv(raw);
    assert.equal(p.entries.length, 3);
    assert.equal(p.entries[0].value, 'keep # hash and \\n literal');
    assert.equal(p.entries[1].value, 'line1\nline2');
    assert.equal(p.entries[2].value, 'first\nsecond');
  });

  it('detects duplicate keys with exact firstLine and shadowLine numbers', () => {
    const raw = `PORT=3000\nDEBUG=false\nPORT=8080\n`;
    const p = parseDotEnv(raw);
    assert.equal(p.duplicates.length, 1);
    assert.deepEqual(p.duplicates[0], {
      key: 'PORT',
      firstLine: 1,
      shadowLine: 3,
      service: null,
    });
  });

  it('records malformed syntax lines (missing equals, invalid key, unclosed quote)', () => {
    const raw = `JUST_A_BARE_TOKEN\n123BAD=abc\nUNCLOSED="hello world\n`;
    const p = parseDotEnv(raw);
    const codes = p.syntaxIssues.map((s) => s.code);
    assert.ok(codes.includes('MISSING_EQUALS'));
    assert.ok(codes.includes('INVALID_KEY'));
    assert.ok(codes.includes('UNCLOSED_QUOTE'));
  });

  it('auto-detects docker-compose.yml format and parses list/map environment + ports + image', () => {
    const compose = `services:
  web:
    image: node:22-alpine
    ports:
      - "3000:3000"
    environment:
      - NODE_ENV=production
      - PORT=3000
  db:
    image: postgres:16
    ports:
      - "0.0.0.0:5432:5432"
    environment:
      POSTGRES_USER: app
      POSTGRES_PASSWORD: mypassword
`;
    assert.equal(detectConfigFormat(compose), 'docker-compose');
    const p = parseDockerCompose(compose);
    assert.equal(p.services.length, 2);
    assert.equal(p.services[1].image, 'postgres:16');
    assert.equal(p.services[1].ports[0].spec, '0.0.0.0:5432:5432');
    assert.equal(p.entries.length, 4);
    assert.equal(p.entries[3].service, 'db');
    assert.equal(p.entries[3].key, 'POSTGRES_PASSWORD');
  });

  it('detects duplicate environment keys inside the same docker-compose service', () => {
    const compose = `services:
  api:
    image: node:22
    environment:
      - PORT=3000
      - PORT=4000
`;
    const p = parseDockerCompose(compose);
    assert.equal(p.duplicates.length, 1);
    assert.equal(p.duplicates[0].service, 'api');
    assert.equal(p.duplicates[0].key, 'PORT');
  });

  it('infers structural value types accurately across empty, bool, port, int, url, dsn, json, string', () => {
    assert.equal(inferValueType('A', ''), 'empty');
    assert.equal(inferValueType('DEBUG', 'true'), 'boolean');
    assert.equal(inferValueType('PORT', '5432'), 'port');
    assert.equal(inferValueType('MAX_RETRIES', '5'), 'integer');
    assert.equal(inferValueType('API_URL', 'https://api.example.com'), 'url');
    assert.equal(inferValueType('DATABASE_URL', 'postgresql://u:p@h:5432/db'), 'dsn');
    assert.equal(inferValueType('CFG', '{"a":1}'), 'json');
    assert.equal(inferValueType('REGION', 'us-east-1'), 'string');
  });

  it('honors explicit format override in parseConfig', () => {
    const p = parseConfig('A=1', { format: 'dotenv' });
    assert.equal(p.format, 'dotenv');
    assert.equal(p.entries[0].value, '1');
  });

  it('handles empty input cleanly without throwing', () => {
    const p = parseDotEnv('');
    assert.equal(p.entries.length, 0);
    assert.equal(p.syntaxIssues.length, 0);
  });
});
