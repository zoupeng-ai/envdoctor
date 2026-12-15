/**
 * EnvDoctor — Zero-dependency strict .env & docker-compose.yml parser
 */

export function inferValueType(key, value) {
  const v = String(value ?? '').trim();
  if (!v) return 'empty';
  if (/^(true|false)$/i.test(v)) return 'boolean';
  if (/^(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps):\/\//i.test(v)) {
    return 'dsn';
  }
  if (/^https?:\/\//i.test(v)) return 'url';
  if (/^\d+$/.test(v)) {
    const n = Number(v);
    if (/PORT$/i.test(key) || (n >= 1 && n <= 65535 && /PORT/i.test(key))) return 'port';
    return 'integer';
  }
  if ((v.startsWith('{') && v.endsWith('}')) || (v.startsWith('[') && v.endsWith(']'))) {
    return 'json';
  }
  return 'string';
}

export function detectConfigFormat(rawText, filename = '') {
  const name = String(filename || '').toLowerCase();
  if (/compose.*\.ya?ml$/.test(name) || name.endsWith('.yml') || name.endsWith('.yaml')) {
    return 'docker-compose';
  }
  const text = String(rawText ?? '').replace(/^\uFEFF/, '');
  if (/^\s*services\s*:\s*$/m.test(text) && /^\s+(image|build|environment|ports)\s*:/m.test(text)) {
    return 'docker-compose';
  }
  return 'dotenv';
}

function stripUnquotedInlineComment(rawVal) {
  // Only strip `# ...` when preceded by whitespace
  const m = rawVal.match(/^(.*?)\s+#.*$/);
  return m ? m[1].trim() : rawVal.trim();
}

export function parseDotEnv(rawText) {
  const text = String(rawText ?? '').replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
  const lines = text.split('\n');

  const entries = [];
  const seen = new Map();
  const duplicates = [];
  const syntaxIssues = [];

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    let body = trimmed;
    let exported = false;
    if (/^export\s+/.test(body)) {
      exported = true;
      body = body.replace(/^export\s+/, '');
    }

    const eqIdx = body.indexOf('=');
    if (eqIdx === -1) {
      syntaxIssues.push({
        line: lineNo,
        code: 'MISSING_EQUALS',
        message: `Malformed line (missing '='): ${trimmed.slice(0, 60)}`,
      });
      continue;
    }

    const key = body.slice(0, eqIdx).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
      syntaxIssues.push({
        line: lineNo,
        code: 'INVALID_KEY',
        message: `Invalid environment variable key "${key}"`,
      });
      continue;
    }

    let rawVal = body.slice(eqIdx + 1).trim();
    let value = '';
    let quoted = false;

    if (rawVal.startsWith('"') || rawVal.startsWith("'")) {
      const quoteChar = rawVal[0];
      quoted = true;
      let acc = rawVal.slice(1);
      let closed = false;

      // Find unescaped closing quote on current or subsequent lines
      const findClosing = (str) => {
        for (let idx = 0; idx < str.length; idx += 1) {
          if (quoteChar === '"' && str[idx] === '\\') {
            idx += 1;
            continue;
          }
          if (str[idx] === quoteChar) return idx;
        }
        return -1;
      };

      let closeIdx = findClosing(acc);
      while (closeIdx === -1 && i + 1 < lines.length) {
        i += 1;
        acc += '\n' + lines[i];
        closeIdx = findClosing(acc);
      }

      if (closeIdx === -1) {
        syntaxIssues.push({
          line: lineNo,
          code: 'UNCLOSED_QUOTE',
          message: `Unclosed ${quoteChar} quote for key "${key}"`,
        });
        value = acc;
      } else {
        closed = true;
        value = acc.slice(0, closeIdx);
      }

      if (quoteChar === '"' && closed) {
        value = value
          .replace(/\\n/g, '\n')
          .replace(/\\r/g, '\r')
          .replace(/\\t/g, '\t')
          .replace(/\\"/g, '"')
          .replace(/\\\\/g, '\\');
      }
    } else {
      value = stripUnquotedInlineComment(rawVal);
    }

    if (seen.has(key)) {
      duplicates.push({
        key,
        firstLine: seen.get(key),
        shadowLine: lineNo,
        service: null,
      });
    } else {
      seen.set(key, lineNo);
    }

    entries.push({
      key,
      value,
      line: lineNo,
      exported,
      quoted,
      service: null,
      valueType: inferValueType(key, value),
    });
  }

  return {
    format: 'dotenv',
    entries,
    duplicates,
    syntaxIssues,
    services: [],
    rawLineCount: lines.length,
  };
}

function unquoteYamlScalar(raw) {
  const s = String(raw ?? '').trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  return stripUnquotedInlineComment(s);
}

export function parseDockerCompose(rawText) {
  const text = String(rawText ?? '').replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
  const lines = text.split('\n');

  const entries = [];
  const duplicates = [];
  const syntaxIssues = [];
  const servicesMap = new Map();

  let inServices = false;
  let servicesIndent = -1;
  let currentService = null;
  let serviceIndent = -1;
  let currentSection = null;
  let sectionIndent = -1;

  const seenPerService = new Map();

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    const indent = raw.match(/^(\s*)/)[1].length;

    if (indent === 0) {
      inServices = /^services\s*:/.test(trimmed);
      servicesIndent = 0;
      currentService = null;
      currentSection = null;
      continue;
    }

    if (!inServices) continue;

    // Service name declaration (direct child of services:)
    if (serviceIndent === -1 || indent === serviceIndent) {
      const m = trimmed.match(/^([A-Za-z0-9._-]+)\s*:\s*$/);
      if (m && indent > servicesIndent) {
        serviceIndent = indent;
        currentService = m[1];
        currentSection = null;
        sectionIndent = -1;
        if (!servicesMap.has(currentService)) {
          servicesMap.set(currentService, {
            name: currentService,
            line: lineNo,
            image: '',
            command: '',
            ports: [],
            envKeys: [],
          });
        }
        seenPerService.set(currentService, new Map());
        continue;
      }
    }

    if (!currentService) continue;
    const svc = servicesMap.get(currentService);

    // Service-level property (image, command, environment, ports, etc.)
    if (indent > serviceIndent && (sectionIndent === -1 || indent <= sectionIndent)) {
      const propMatch = trimmed.match(/^([A-Za-z0-9_-]+)\s*:(.*)$/);
      if (propMatch && !trimmed.startsWith('-')) {
        const propName = propMatch[1];
        const propRest = propMatch[2].trim();
        sectionIndent = indent;
        currentSection = propName;
        if (propName === 'image' && propRest) svc.image = unquoteYamlScalar(propRest);
        if (propName === 'command' && propRest) svc.command = unquoteYamlScalar(propRest);
        continue;
      }
    }

    if (indent > sectionIndent) {
      if (currentSection === 'environment') {
        let key = '';
        let value = '';
        if (trimmed.startsWith('-')) {
          const item = unquoteYamlScalar(trimmed.slice(1).trim());
          const eq = item.indexOf('=');
          if (eq !== -1) {
            key = item.slice(0, eq).trim();
            value = item.slice(eq + 1).trim();
          } else {
            key = item.trim();
            value = '';
          }
        } else {
          const colon = trimmed.indexOf(':');
          if (colon !== -1) {
            key = trimmed.slice(0, colon).trim();
            value = unquoteYamlScalar(trimmed.slice(colon + 1));
          }
        }
        if (key && /^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
          const svcSeen = seenPerService.get(currentService);
          if (svcSeen.has(key)) {
            duplicates.push({
              key,
              firstLine: svcSeen.get(key),
              shadowLine: lineNo,
              service: currentService,
            });
          } else {
            svcSeen.set(key, lineNo);
          }
          svc.envKeys.push(key);
          entries.push({
            key,
            value,
            line: lineNo,
            exported: false,
            quoted: false,
            service: currentService,
            valueType: inferValueType(key, value),
          });
        }
      } else if (currentSection === 'ports' && trimmed.startsWith('-')) {
        const portSpec = unquoteYamlScalar(trimmed.slice(1).trim());
        svc.ports.push({ spec: portSpec, line: lineNo });
      }
    }
  }

  return {
    format: 'docker-compose',
    entries,
    duplicates,
    syntaxIssues,
    services: [...servicesMap.values()],
    rawLineCount: lines.length,
  };
}

export function parseConfig(rawText, options = {}) {
  const fmt = options.format || detectConfigFormat(rawText, options.filename);
  return fmt === 'docker-compose' ? parseDockerCompose(rawText) : parseDotEnv(rawText);
}
