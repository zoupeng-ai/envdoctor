import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import vm from 'node:vm';
import { PRESETS } from '../src/index.mjs';

const ROOT = resolve(process.cwd());
const CLI = resolve(ROOT, 'bin/envdoctor.mjs');

describe('EnvDoctor CLI, Exit Codes & Zero-Upload Privacy Invariants', () => {
  it('runs `envdoctor demo` and `envdoctor demo --json` cleanly', () => {
    const txt = execFileSync(process.execPath, [CLI, 'demo'], { encoding: 'utf8' });
    assert.match(txt, /EnvDoctor Security Audit/);
    assert.match(txt, /CRITICAL_LEAK/);

    const rawJson = execFileSync(process.execPath, [CLI, 'demo', '--json'], { encoding: 'utf8' });
    const parsed = JSON.parse(rawJson);
    assert.ok(parsed.counts.critical >= 5);
  });

  it('returns exit code 2 on High/Critical findings and exit code 0 on clean or below-threshold files', () => {
    const dir = mkdtempSync(join(tmpdir(), 'envdoctor-cli-'));
    try {
      const leakyFile = join(dir, '.env.leaky');
      const highOnlyFile = join(dir, '.env.high');
      const cleanFile = join(dir, '.env.clean');
      writeFileSync(leakyFile, PRESETS['leaky-startup'].text, 'utf8');
      writeFileSync(highOnlyFile, 'DEBUG=true\nCORS_ORIGIN=*\n', 'utf8');
      writeFileSync(cleanFile, PRESETS['staging-prod-drift'].envs.example, 'utf8');

      const r1 = spawnSync(process.execPath, [CLI, 'audit', leakyFile, '--fail-on', 'high'], { encoding: 'utf8' });
      assert.equal(r1.status, 2);

      const r2 = spawnSync(process.execPath, [CLI, 'audit', highOnlyFile, '--fail-on', 'high'], { encoding: 'utf8' });
      assert.equal(r2.status, 2);

      const r3 = spawnSync(process.execPath, [CLI, 'audit', highOnlyFile, '--fail-on', 'critical'], { encoding: 'utf8' });
      assert.equal(r3.status, 0);

      const r4 = spawnSync(process.execPath, [CLI, 'audit', cleanFile, '--json'], { encoding: 'utf8' });
      assert.equal(r4.status, 0);
      assert.equal(JSON.parse(r4.stdout).verdict, 'CLEAN');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('runs `envdoctor diff` across 3 files with --json output', () => {
    const dir = mkdtempSync(join(tmpdir(), 'envdoctor-diff-'));
    try {
      const f1 = join(dir, '.env.example');
      const f2 = join(dir, '.env.staging');
      const f3 = join(dir, '.env.production');
      writeFileSync(f1, PRESETS['staging-prod-drift'].envs.example, 'utf8');
      writeFileSync(f2, PRESETS['staging-prod-drift'].envs.staging, 'utf8');
      writeFileSync(f3, PRESETS['staging-prod-drift'].envs.prod, 'utf8');

      const out = execFileSync(process.execPath, [CLI, 'diff', f1, f2, f3, '--json'], { encoding: 'utf8' });
      const parsed = JSON.parse(out);
      assert.equal(parsed.envNames.length, 3);
      assert.ok(parsed.totalDriftIssues >= 4);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('runs `envdoctor redact --out` producing a secret-free .env.example', () => {
    const dir = mkdtempSync(join(tmpdir(), 'envdoctor-redact-'));
    try {
      const src = join(dir, '.env');
      const dst = join(dir, '.env.example');
      writeFileSync(src, PRESETS['leaky-startup'].text, 'utf8');
      execFileSync(process.execPath, [CLI, 'redact', src, '--out', dst], { stdio: 'pipe' });
      const safe = readFileSync(dst, 'utf8');
      assert.doesNotMatch(safe, /DemoSynth|SuperSecret99/);
      assert.match(safe, /<openai-api-key>/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('exits with code 1 on unknown command or missing arguments', () => {
    assert.equal(spawnSync(process.execPath, [CLI, 'unknown-cmd']).status, 1);
    assert.equal(spawnSync(process.execPath, [CLI, 'audit']).status, 1);
    assert.equal(spawnSync(process.execPath, [CLI, 'diff', 'only-one']).status, 1);
  });

  it('enforces zero-upload, zero-CDN, and valid inline JS syntax in docs/index.html', () => {
    const html = readFileSync(resolve(ROOT, 'docs/index.html'), 'utf8');
    assert.doesNotMatch(html, /\bfetch\s*\(/, 'docs/index.html must never call fetch()');
    assert.doesNotMatch(html, /XMLHttpRequest/, 'docs/index.html must never use XMLHttpRequest');
    assert.doesNotMatch(html, /<script[^>]+src=["']https?:/i, 'Zero external script CDNs allowed');
    assert.doesNotMatch(html, /<link[^>]+href=["']https?:/i, 'Zero external CSS/font CDNs allowed');
    assert.match(html, /new FileReader\(\)/, 'Must use browser-local FileReader');

    const scripts = [...html.matchAll(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/gi)];
    assert.equal(scripts.length, 1);
    assert.doesNotThrow(() => new vm.Script(scripts[0][1]), 'Inline JS must parse cleanly');
  });

  it('verifies zero runtime dependencies and MIT license in package.json', () => {
    const pkg = JSON.parse(readFileSync(resolve(ROOT, 'package.json'), 'utf8'));
    assert.equal(pkg.dependencies, undefined);
    assert.equal(pkg.license, 'MIT');
  });
});
