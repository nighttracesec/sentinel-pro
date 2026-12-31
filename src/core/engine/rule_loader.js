'use strict';

const fs = require('fs');
const path = require('path');
const yaml = require('js-yaml');

let compiledRules = [];

function loadRules() {
  compiledRules = [];
  const dir = path.join(__dirname, 'rules');
  if (fs.existsSync(dir)) {
    fs.readdirSync(dir).filter(f => f.endsWith('.yaml')).forEach(file => {
      try {
        const rules = yaml.load(fs.readFileSync(path.join(dir, file), 'utf8')) || [];
        rules.forEach(rule => {
          if (rule.pattern) {
            rule.regex = new RegExp(rule.pattern, 'g');
            compiledRules.push(rule);
          }
        });
      } catch (err) {
        console.error(`[RULE_LOADER] Error loading ${file}:`, err);
      }
    });
  }
  return compiledRules;
}

function getRules() {
  return compiledRules;
}

function matchRules(content, filename) {
  const matches = [];
  const lines = content.split('\n').slice(0, 10000);
  lines.forEach((line, index) => {
    compiledRules.forEach(rule => {
      rule.regex.lastIndex = 0;
      if (rule.regex.test(line)) {
        matches.push({
          line_number: index + 1,
          type: rule.id,
          rule_name: rule.name,
          description: rule.description,
          riskLevel: rule.severity,
          severity: rule.severity >= 9 ? 'CRITICAL' : rule.severity >= 7 ? 'HIGH' : rule.severity >= 5 ? 'MEDIUM' : 'LOW',
          classification: 'SECURITY',
          line: line.trim().substring(0, 500),
          _file: filename,
          _fullPath: filename,
        });
      }
    });
  });
  return matches;
}

try { loadRules(); } catch (e) { /* best-effort */ }

module.exports = { loadRules, getRules, matchRules };
