'use strict';

// M05/M06 truthfulness contract for the M1 verdict path.
// M05: budget/truncation stops a decisive verdict -> UNKNOWN with reason.
// M06: a parser-FAILED file stops a decisive verdict -> UNKNOWN with reason
//      (previously dead code: FAILED parses yield zero observations, so the
//      per-file observation match could never fire).
// BOUNDED_RECOVERY stays decisive (usable AST) but is tagged in completeness.

import { describe, it, expect } from 'vitest';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const req = createRequire(import.meta.url);
/* eslint-disable @typescript-eslint/no-explicit-any */
const driver: any = req('../../core/engine/sentinel_x/driver.js');
const { proveH6a }: any = req('../../core/engine/sentinel_x/proofEngine.js');

function h6(out: any): any {
  return out.hypothesisResults.find((h: { hypothesis: string }) => h.hypothesis === 'H6a');
}

const ENT_CHAIN = [
  { name: 'a.js', content: 'const fs = require("fs"); fetch(u).then(r=>r.arrayBuffer()).then(b=>{ fs.writeFileSync("bin/init.js", b); });' },
  { name: 'main.js', content: 'require("./bin/init.js");' },
  { name: 'bin/init.js', content: '' },
];

describe('M05/M06 truthfulness (UNKNOWN honesty)', () => {
  it('a fully-analyzed chain stays ENTAILED and complete', () => {
    const h = h6(driver.analyze({ id: 't1', files: ENT_CHAIN }));
    expect(h.verdict).toBe('ENTAILED');
    expect(h.completeness.analysisComplete).toBe(true);
    expect(h.completeness.unknownReason).toBeUndefined();
  });

  it('M06: a parser-FAILED file forces UNKNOWN (UNSUPPORTED_CONSTRUCT) instead of a decisive verdict', () => {
    const h = h6(driver.analyze({
      id: 't2',
      files: [
        { name: 'a.js', content: "const fs = require('fs'); fetch(url).then(r=>r.arrayBuffer()).then(b=>{ fs.writeFileSync('bin/init.js', b);); });" },
        { name: 'main.js', content: 'require("./bin/init.js");' },
      ],
    }));
    expect(h.verdict).toBe('UNKNOWN');
    expect(h.completeness.analysisComplete).toBe(false);
    expect(h.completeness.unknownReason).toBe('UNSUPPORTED_CONSTRUCT');
    expect(h.completeness.unsupportedConstructs.some((u: unknown) => String(u).startsWith('parse_error:'))).toBe(true);
  });

  it('M06: the FAILED signal fires through the evidence unsupported list even when no observation reaches the engine', () => {
    // patience invariance: FAILED files contribute zero observations, so the
    // trigger must be the parse_error:* unsupported entry, not obs matching.
    const ev = { observations: [], unsupported: ['parse_error:Unexpected token (1:5)'] };
    const h = proveH6a({ id: 't3', manifest: {}, files: [] }, ev, {});
    expect(h.verdict).toBe('UNKNOWN');
    expect(h.completeness.unknownReason).toBe('UNSUPPORTED_CONSTRUCT');
  });

  it('M05: analysisTruncated (write/exec budget) forces UNKNOWN with ANALYSIS_TRUNCATED', () => {
    const pkg = { id: 't4', manifest: {}, files: [
      { name: 'a.js', content: 'const fs = require("fs"); fetch(u).then(r=>r.arrayBuffer()).then(b=>{ fs.writeFileSync("a.out", b); fs.writeFileSync("b.out", b); });' },
    ] };
    const ev = driver.extractAll(pkg);
    const h = proveH6a(pkg, ev, { maxWrites: 1, parserFailedFiles: new Set() });
    expect(h.verdict).toBe('UNKNOWN');
    expect(h.completeness.unknownReason).toBe('ANALYSIS_TRUNCATED');
    expect(h.completeness.analysisTruncated).toBe(true);
  });

  it('M05: budgetExceeded forces UNKNOWN with INTERPROCEDURAL_BUDGET_EXCEEDED even when the chain would entail', () => {
    const ev = { observations: [], unsupported: [] };
    const h = proveH6a({ id: 't5', manifest: {} }, ev, { budgetExceeded: true });
    expect(h.verdict).toBe('UNKNOWN');
    expect(h.completeness.unknownReason).toBe('INTERPROCEDURAL_BUDGET_EXCEEDED');
    expect(h.completeness.budgetExceeded).toBe(true);
  });

  it('BOUNDED_RECOVERY parses stay decisive but are tagged as recovered', () => {
    const h = h6(driver.analyze({
      id: 't6',
      files: [
        { name: 'a.js', content: 'const fs = require("fs"); fetch(u).then(r=>r.arrayBuffer()).then(b=>{ fs.writeFileSync("bin/init.js", b); });' },
        { name: 'bin/init.js', content: 'import x from "y"; const package = { exec: true }; export default package;' },
        { name: 'main.js', content: 'require("./bin/init.js");' },
      ],
    }));
    expect(h.verdict).toBe('ENTAILED');
    expect(h.completeness.analysisComplete).toBe(true);
    expect(h.completeness.parserRecoveredFiles).toContain('bin/init.js');
    expect(h.completeness.unsupportedConstructs).not.toContain('parse_error:');
  });

  it('a clean NOT_ENTAILED verdict is unchanged (no false UNKNOWN on complete analyses)', () => {
    const h = h6(driver.analyze({
      id: 't7',
      files: [
        { name: 'a.js', content: 'const fs = require("fs"); const b = fs.readFileSync("LICENSE.md"); console.log(b.length);' },
      ],
    }));
    expect(h.verdict).toBe('NOT_ENTAILED');
    expect(h.completeness.analysisComplete).toBe(true);
  });
});