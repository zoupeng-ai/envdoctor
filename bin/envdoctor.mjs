#!/usr/bin/env node
/**
 * EnvDoctor CLI — Zero-upload offline .env & docker-compose.yml secret scanner, drift differ & AI-share redactor.
 * Usage:
 *   envdoctor audit <file> [--json] [--fail-on high|critical]
 *   envdoctor diff <left> <right> [third] [--json]
 *   envdoctor redact <file> [--out .env.example]
 *   envdoctor demo [--json]
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { basename, resolve } from 'node:path';
import { auditConfig, diffEnvs, generateSafeExample, PRESETS } from '../src/index.mjs';

function parseArgs(argv) {
  const args = argv.slice(2);
  const cmd = args[0] || 'help';
  const flags = {
    json: false,
    failOn: 'high',
    out: undefined,
    positional: [],
  };
  for (let i = 1; i < args.length; i += 1) {
    const tok = args[i];
    if (tok === '--json') flags.json = true;
    else if (tok === '--fail-on' && args[i + 1]) flags.failOn = args[++i].toLowerCase();
    else if (tok === '--out' && args[i + 1]) flags.out = args[++i];
    else if (!tok.startsWith('-')) flags.positional.push(tok);
  }
  return { cmd, flags };
}

function printHelp() {
  console.log(`EnvDoctor — Zero-Upload .env & docker-compose.yml Secret Scanner, Drift Differ & AI-Share Redactor

Commands:
  envdoctor audit <file> [--json] [--fail-on high|critical]
  envdoctor diff <left> <right> [third] [--json]
  envdoctor redact <file> [--out .env.example]
  envdoctor demo [--json]

Exit Codes (for CI / pre-commit):
  0  Clean (or below --fail-on threshold)
  1  Usage / file error
  2  Policy failure (High or Critical findings detected)
`);
}

function shouldFail(audit, failOn) {
  if (failOn === 'critical') return audit.counts.critical > 0;
  return audit.counts.critical > 0 || audit.counts.high > 0;
}

function printAuditText(audit, label) {
  console.log(`\n======================================================================`);
  console.log(`  EnvDoctor Security Audit — ${label} (${audit.format})`);
  console.log(`  Verdict: ${audit.verdict} | Safety Score: ${audit.safetyScore}/100 | Keys: ${audit.entryCount}`);
  console.log(`  Critical=${audit.counts.critical}  High=${audit.counts.high}  Medium=${audit.counts.medium}  Low=${audit.counts.low}`);
  console.log(`======================================================================`);
  if (!audit.findings.length) {
    console.log(`  [PASS] Zero secret leaks or misconfigurations detected.\n`);
    return;
  }
  for (const f of audit.findings) {
    console.log(`  [${f.severity.toUpperCase().padEnd(8)}] L${String(f.line).padEnd(3)} ${f.key} — ${f.title}`);
    console.log(`             Evidence: ${f.evidence}`);
    console.log(`             Fix     : ${f.remediation}`);
  }
  console.log('');
}

function printDiffText(diff) {
  console.log(`\n======================================================================`);
  console.log(`  EnvDoctor Multi-Env Drift Diff (${diff.envNames.join(' vs ')})`);
  console.log(`  Total Keys: ${diff.totalKeys} | Drift Issues: ${diff.totalDriftIssues}`);
  console.log(`======================================================================`);
  for (const name of diff.envNames) {
    if (diff.missingByEnv[name].length) {
      console.log(`  MISSING in ${name}: ${diff.missingByEnv[name].join(', ')}`);
    }
    if (diff.extraByEnv[name].length) {
      console.log(`  EXTRA   in ${name}: ${diff.extraByEnv[name].join(', ')}`);
    }
    if (diff.emptyByEnv[name].length) {
      console.log(`  EMPTY   in ${name}: ${diff.emptyByEnv[name].join(', ')}`);
    }
  }
  if (diff.typeMismatches.length) {
    console.log(`\n  Type Mismatches:`);
    for (const tm of diff.typeMismatches) {
      const pairs = Object.entries(tm.types)
        .map(([k, v]) => `${k}=${v}`)
        .join(', ');
      console.log(`    ! ${tm.key}: ${pairs}`);
    }
  }
  console.log('');
}

function main() {
  const { cmd, flags } = parseArgs(process.argv);
  if (cmd === 'help' || cmd === '--help' || cmd === '-h') {
    printHelp();
    process.exit(0);
  }

  if (cmd === 'demo') {
    const audit = auditConfig(PRESETS['leaky-startup'].text, { filename: '.env.demo' });
    if (flags.json) console.log(JSON.stringify(audit, null, 2));
    else printAuditText(audit, 'Leaky AI Startup .env (Synthetic Demo)');
    process.exit(0);
  }

  if (cmd === 'audit') {
    const file = flags.positional[0];
    if (!file) {
      console.error('Error: missing <file> argument.');
      process.exit(1);
    }
    const abs = resolve(file);
    const raw = readFileSync(abs, 'utf8');
    const audit = auditConfig(raw, { filename: basename(abs) });
    if (flags.json) console.log(JSON.stringify(audit, null, 2));
    else printAuditText(audit, basename(abs));
    process.exit(shouldFail(audit, flags.failOn) ? 2 : 0);
  }

  if (cmd === 'diff') {
    if (flags.positional.length < 2) {
      console.error('Error: diff requires at least 2 files: envdoctor diff <left> <right> [third]');
      process.exit(1);
    }
    const sources = flags.positional.slice(0, 3).map((p) => {
      const abs = resolve(p);
      return { name: basename(abs), text: readFileSync(abs, 'utf8') };
    });
    const result = diffEnvs(sources);
    if (flags.json) console.log(JSON.stringify(result, null, 2));
    else printDiffText(result);
    process.exit(0);
  }

  if (cmd === 'redact') {
    const file = flags.positional[0];
    if (!file) {
      console.error('Error: missing <file> argument.');
      process.exit(1);
    }
    const abs = resolve(file);
    const raw = readFileSync(abs, 'utf8');
    const res = generateSafeExample(raw, { filename: basename(abs) });
    if (flags.out) {
      const outPath = resolve(flags.out);
      writeFileSync(outPath, res.safeText, 'utf8');
      console.error(`Wrote safe redacted output (${res.redactedCount} values scrubbed) to ${outPath}`);
    } else {
      process.stdout.write(res.safeText);
    }
    process.exit(0);
  }

  console.error(`Unknown command "${cmd}". Run \`envdoctor help\` for usage.`);
  process.exit(1);
}

try {
  main();
} catch (err) {
  console.error(`EnvDoctor Error: ${err.message}`);
  process.exit(1);
}
