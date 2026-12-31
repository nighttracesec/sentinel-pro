import { describe, it, expect } from 'vitest';
import {
  analyzeProvenance,
  scanProvenanceAcrossFiles,
} from '../../lib/scanner/code_provenance';

describe('analyzeProvenance', () => {
  it('detects human-written code with high attribution score', () => {
    const code = `
function calculateTotal(items) {
  let sum = 0;
  for (let i = 0; i < items.length; i++) {
    sum += items[i].price * items[i].quantity;
  }
  return sum;
}

function formatUserName(firstName, lastName) {
  return firstName.charAt(0).toUpperCase() + '. ' + lastName;
}
`;
    const result = analyzeProvenance(code, 'utils.ts');
    expect(result.attributionScore).toBeGreaterThan(70);
    expect(result.possibleExplanations.some(e => e.name === 'human-written code')).toBe(true);
  });

  it('detects minified bundles with low attribution score', () => {
    const code = '!function(){var a=1,b=2,c=a+b,d=function(e,f){return e*f};console.log(d(c,a))}();'.repeat(5);
    const result = analyzeProvenance(code, 'bundle.js');
    expect(result.signals.some(s => s.type === 'MINIFIED_LONG_LINES' || s.type === 'MINIFIED_LOW_WHITESPACE')).toBe(true);
    expect(result.possibleExplanations.some(e => e.name === 'generated artifact' || e.name === 'imported third-party bundle')).toBe(true);
  });

  it('detects webpack build artifacts', () => {
    const code = `
/******/ (function(modules) { // webpackBootstrap
/******/  // The module cache
/******/  var installedModules = {};
/******/  // The require function
/******/  function __webpack_require__(moduleId) {
/******/    // Check if module is in cache
/******/    if(installedModules[moduleId]) {
/******/      return installedModules[moduleId].exports;
/******/    }
/******/  }
/******/});
`;
    const result = analyzeProvenance(code, 'dist/output.js');
    expect(result.signals.some(s => s.type === 'BUILD_TOOL_WEBPACK')).toBe(true);
    expect(result.attributionScore).toBeLessThan(90);
  });

  it('detects CommonJS module format', () => {
    const code = `
const fs = require('fs');
const path = require('path');
module.exports = function readConfig(dir) {
  return fs.readFileSync(path.join(dir, 'config.json'), 'utf-8');
};
`;
    const result = analyzeProvenance(code, 'config.js');
    expect(result.signals.some(s => s.type === 'COMMONJS_MODULE')).toBe(true);
  });

  it('detects ES module format', () => {
    const code = `
import { readFileSync } from 'fs';
import { join } from 'path';
export function readConfig(dir) {
  return readFileSync(join(dir, 'config.json'), 'utf-8');
}
export default readConfig;
`;
    const result = analyzeProvenance(code, 'config.mjs');
    expect(result.signals.some(s => s.type === 'ES_MODULE')).toBe(true);
  });

  it('detects AI-generated patterns with explanatory comments', () => {
    const code = `
// Here's how we calculate the user's total
function calculateTotal(items) {
  // Let me explain what this does
  // This function iterates over items and calculates sum
  // We start with zero
  let result = 0;
  // Then we loop through each item
  for (let i = 0; i < items.length; i++) {
    // Add the price times quantity to our running total
    result = result + items[i].price * items[i].quantity;
  }
  // Finally return the computed value
  return result;
}
`;
    const result = analyzeProvenance(code, 'calc.ts');
    expect(result.signals.some(s => s.type === 'AI_EXCESSIVE_COMMENTS' || s.type === 'AI_EXPLANATORY_PHRASE')).toBe(true);
    expect(result.possibleExplanations.some(e => e.name === 'ai-assisted development')).toBe(true);
  });

  it('detects code style inconsistencies with repo', () => {
    const code = `
function test() {
  const x = 'hello';
  const y = 'world';
  return x + y;
}
`;
    const repoFiles = [
      `
function existing() {
  const a = "hello";
  const b = "world";
  return a + b;
}
`,
    ];
    const result = analyzeProvenance(code, 'test.js', repoFiles);
    expect(result.signals.some(s => s.type === 'STYLE_INCONSISTENCY_QUOTES')).toBe(true);
  });

  it('detects tab vs space style inconsistency', () => {
    const code = '\t\tfunction test() {\n\t\t\treturn 42;\n\t\t}';
    const repoFiles = ['  function existing() {\n    return 0;\n  }'];
    const result = analyzeProvenance(code, 'test.js', repoFiles);
    expect(result.signals.some(s => s.type === 'STYLE_INCONSISTENCY_INDENT')).toBe(true);
  });

  it('generates malicious_dependency scenario for minified code', () => {
    const code = '!function(){var a=1,b=2,c=a+b}();'.repeat(8);
    const result = analyzeProvenance(code);
    expect(result.scenarios.some(s => s.scenario === 'malicious_dependency')).toBe(true);
  });

  it('generates ai_generated_code scenario for AI patterns', () => {
    const code = `// Here's the implementation
function process(data) {
  let result = [];
  // Let me explain what this does
  for (let i = 0; i < data.length; i++) {
    result.push(data[i] * 2);
  }
  return result;
}
`;
    const result = analyzeProvenance(code);
    expect(result.scenarios.some(s => s.scenario === 'ai_generated_code')).toBe(true);
  });

  it('generates compromised_workstation scenario for style inconsistencies', () => {
    const code = `function test() { const x = 'stylistically different'; return x; }`;
    const repoFiles = ['function existing() { const a = "repo style"; const b = "consistent"; return a + b; }'];
    const result = analyzeProvenance(code, 'test.js', repoFiles);
    expect(result.scenarios.some(s => s.scenario === 'compromised_workstation')).toBe(true);
  });

  it('generates unknown_origin when no signals detected', () => {
    const code = 'console.log("hello");';
    const result = analyzeProvenance(code, 'simple.js');
    expect(result.scenarios.some(s => s.scenario === 'unknown_origin')).toBe(true);
  });

  it('handles empty code gracefully', () => {
    const result = analyzeProvenance('', 'empty.js');
    expect(result.attributionScore).toBeGreaterThanOrEqual(0);
    expect(result.attributionScore).toBeLessThanOrEqual(100);
  });

  it('handles very short code', () => {
    const result = analyzeProvenance('x=1', 'tiny.js');
    expect(result.attributionScore).toBeGreaterThanOrEqual(0);
  });

  it('detects Babel runtime artifacts', () => {
    const code = `
var _extends = Object.assign || function (target) {
  for (var i = 1; i < arguments.length; i++) {
    var source = arguments[i];
    for (var key in source) {
      if (Object.prototype.hasOwnProperty.call(source, key)) {
        target[key] = source[key];
      }
    }
  }
  return target;
};

function _defineProperty(obj, key, value) {
  if (key in obj) {
    Object.defineProperty(obj, key, { value: value, enumerable: true, configurable: true, writable: true });
  } else {
    obj[key] = value;
  }
  return obj;
}
`;
    const result = analyzeProvenance(code, 'transpiled.js');
    expect(result.signals.some(s => s.type === 'BUILD_TOOL_BABEL')).toBe(true);
  });

  it('detects low whitespace ratio as minification signal', () => {
    const code = 'abcdefghijklmnopqrstuvwxyz1234567890abcdefghijklmnopqrstuvwxyz1234567890'.repeat(2);
    const result = analyzeProvenance(code, 'dense.js');
    const lowWhitespace = result.signals.find(s => s.type === 'MINIFIED_LOW_WHITESPACE');
    expect(lowWhitespace).toBeDefined();
    expect(lowWhitespace!.confidence).toBeGreaterThan(0);
  });

  it('detects high proportion of short identifiers', () => {
    const code = `
function f(a, b, c) {
  let x = a + b;
  let y = x * c;
  return y / 2;
}
function g(d, e) {
  let z = d + e;
  return z * 2;
}
`;
    const result = analyzeProvenance(code, 'short.js');
    const shortIds = result.signals.find(s => s.type === 'MINIFIED_HIGH_SHORT_IDENTIFIERS');
    expect(shortIds).toBeDefined();
  });

  it('classifies normal code as human origin', () => {
    const code = `
const express = require('express');
const app = express();

app.get('/api/health', function healthHandler(request, response) {
  response.json({ status: 'ok', uptime: process.uptime() });
});

app.listen(3000, function onStart() {
  console.log('Server listening on port 3000');
});
`;
    const result = analyzeProvenance(code, 'server.js');
    if (result.possibleExplanations.length > 0) {
      expect(result.possibleExplanations.some(e => e.name === 'human-written code')).toBe(true);
    }
  });
});

describe('scanProvenanceAcrossFiles', () => {
  it('aggregates multiple file results with summary', () => {
    const files = [
      { filename: 'server.js', content: 'const express = require("express");\nconst app = express();\n' },
      { filename: 'bundle.min.js', content: '!function(){var a=1,b=2,c=a+b}();'.repeat(8) },
    ];
    const result = scanProvenanceAcrossFiles(files);
    expect(result.fileResults).toHaveLength(2);
    expect(result.summary.flaggedFiles).toBeGreaterThanOrEqual(0);
    expect(result.summary.averageAttributionScore).toBeGreaterThan(0);
    expect(result.summary.totalFiles).toBe(2);
  });

  it('returns empty summary for empty input', () => {
    const result = scanProvenanceAcrossFiles([]);
    expect(result.fileResults).toHaveLength(0);
    expect(result.summary.totalFiles).toBe(0);
    expect(result.summary.averageAttributionScore).toBe(0);
  });

  it('includes top scenarios across all files', () => {
    const files = [
      { filename: 'a.js', content: '// Here is how this works\nlet data = [];\n' },
      { filename: 'b.js', content: 'function f(a,b){return a+b}' },
    ];
    const result = scanProvenanceAcrossFiles(files);
    expect(result.summary.topScenarios.length).toBeGreaterThan(0);
    expect(result.summary.topScenarios[0]).toHaveProperty('scenario');
    expect(result.summary.topScenarios[0]).toHaveProperty('likelihood');
  });

  it('determines top explanations from file analysis', () => {
    const files = [
      { filename: 'a.js', content: 'function f(a,b){return a+b}' },
      { filename: 'b.js', content: 'function g(a,b){return a*b}' },
    ];
    const result = scanProvenanceAcrossFiles(files);
    expect(result.summary.topExplanations).toBeDefined();
    expect(Array.isArray(result.summary.topExplanations)).toBe(true);
  });

  it('considers repoFiles for style consistency checks', () => {
    const files = [
      { filename: 'new.js', content: "function test() { const x = 'stylistic mismatch'; return x; }" },
    ];
    const repoFiles = ['function existing() { const a = "repo matches"; const b = "consistent"; return a + b; }'];
    const result = scanProvenanceAcrossFiles(files, repoFiles);
    expect(result.fileResults[0].result.signals.some(s => s.type.includes('STYLE_INCONSISTENCY'))).toBe(true);
  });
});
