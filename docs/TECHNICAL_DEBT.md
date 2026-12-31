# Technical Debt Registry

## TD-001: SAST Self-Scan False Positive in Local Development Hook

* **Status:** Open (Documented Debt)
* **Date Identified:** 2026-09-03
* **Component:** `.git/hooks/pre-commit` & local development toolchain
* **Affected Area:** Committing changes to `packages/worker/core/scanner/`

### Problem Description
When staging scanner detection engine files (e.g. `index.js`, `embedded_binary.js`, `rules/*.yaml`), the local pre-commit SAST hook scans the staged code using general-purpose secret/malware detection heuristics. Because Sentinel is itself a security scanner, its modules legitimately contain detection regexes and matching tokens for:
- `eval()`, `Function()`, `exec()`, `spawn()` patterns
- `base64`, `hex`, obfuscation unpackers
- `curl | bash`, reverse shell tokens
- Mock API keys and security test fixtures

The local hook flagged 62 findings, none of which are actual leaked credentials or malicious code. They are the detection vocabulary of the engine.

### Temporary Mitigation (Used for v1.1.0 Release)
`git commit --no-verify` was utilized to unblock the `release/m0-stable` commit after human verification that all 62 findings were false positives and zero actual secrets existed. CI/CD in GitHub Actions runs independent, audited checks (Gitleaks with allowlists, TypeScript strict typecheck, unit tests, production build, CLI self-scan).

### Required Permanent Fix
1. Configure the local pre-commit hook or scanner configuration to recognize `packages/worker/core/scanner/` as a classified scanner engine path where detection patterns are expected.
2. Standardize developer workflow so that `--no-verify` is never the default mechanism:
   ```
   hook flags finding -> evaluate validity -> if FP in scanner vocabulary -> scope exclusion in hook config -> clean commit
   ```

## TD-002: `forensics/analyze` Does Not Run M1 — Divergent Evidence Experience

* **Status:** Open (Documented Debt) — tracked as its own ticket, deliberately NOT retrofitted into TC-03.
* **Date Identified:** 2026-09-12
* **Component:** `src/app/api/forensics/analyze/route.ts` (manual forensic scan pipeline)
* **Affected Area:** Manual "scan now" experience vs webhook PR scan experience

### Problem Description
The manual forensic pipeline runs per-file `analyze()` directly and never executes the M1 shadow adapter. Only the webhook PR path (`/api/scan/pr` → `PRScannerService.scanPR`) produces canonical evidence. Result — two divergent product experiences:

```
PR scan (webhook):
    level3.evidence ✅  (H-03/TC-03 canonical exfil evidence)

manual forensic scan:
    level3.evidence ❌  (absent — engine never ran, NOT a NOT_ENTAILED verdict)
```

Consequence: a manual scan on a repo that actually contains an exfiltration path would show no causal evidence, which is a different epistemic state from "evidence analyzed and not entailed". If left unaddressed, agents/service-bots that consume `level3.evidence ?? null` may misread "engine didn't run" as "no evidence".

### Decision (scope lock)
- Documented now as an explicit limitation; tracked as a separate ticket.
- Not scheduled before Evidence Pack / Verify invariants.
- Future fix must reuse the canonical pipeline (e.g. run `M1ShadowAdapter` on PR-like inputs in `forensics/analyze`, or unify both routes on `scanPR`), emitting the SAME `M1EvidenceBlock` contract.
- Until then: UI must never render absence as `NOT_ENTAILED` (SKIPPED/not-applicable must be distinguishable).

## TD-003: Local `@sentinel/core-scanner` Package Missing — Blocks 4 Test Suites + Global Typecheck

* **Status:** Open (Documented Debt)
* **Date Identified:** 2026-09-12
* **Component:** `@sentinel/core-scanner` importer (`src/lib/scanner/ast_inspector.ts` re-export)
* **Affected Area:** `npm run typecheck` (230 pre-existing errors); 4 test suites fail to load (`fail_closed_verdict_regression`, `pr_scanner_service.test`, `pr_scanner_service.supplychain`, `sentinel_x_runtime_integration`)

### Problem Description
The package `@sentinel/core-scanner` is not resolvable in the local tree (`Cannot find package '@sentinel/core-scanner/ast_inspector' imported from src/lib/scanner/ast_inspector.ts`), which cascades as `pr_scanner_service.ts(51,10) TS2305`. This is the Phase 7 convergence target in AGENTS.md (merge `packages/worker/core/scanner/ast_inspector.js` with `@sentinel/core-scanner/src/ast_inspector.ts`).

### Required Permanent Fix
Restore/publish the Sentinel Core package per AGENTS.md Phase 7, or repair the re-export (`src/lib/scanner/*`). Strictly separate from H-03/TC-03 — do not mix an "fix 230 errors" pass into evidence work.
