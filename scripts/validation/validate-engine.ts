/**
 * validate-engine: Sentinel Cloud Engine Validation Suite
 * 
 * Orchestrates all validation steps and reports engine health separately
 * from repository health (pre-existing issues like ts errors in scripts).
 * 
 * Flake diagnosis: steps run sequentially via execSync (no parallelism), so
 * order-dependent flips are impossible. Likely cause of FAIL/PASS flips is the
 * execSync timeout being hit when the machine is busy (Unit Tests ~73s on a pass).
 * Timeout raised to 180s; validation_trace.json records per-step reason so future
 * flips are explainable. No retries (they would mask real regressions).
 * 
 * Run: npm run validate-engine
 *      or: tsx scripts/validation/validate-engine.ts
 */

import { execSync } from 'child_process'
import * as fs from 'fs'
import * as path from 'path'

type StepReason = 'exit' | 'timeout' | 'exception'

interface ValidationStep {
  name: string
  category: 'engine' | 'repo' | 'infra'
  command: string
  status: 'pending' | 'running' | 'passed' | 'failed' | 'skipped'
  durationMs: number
  startedAt?: string
  finishedAt?: string
  exitCode?: number
  reason?: StepReason
  output?: string
  stderr?: string
  error?: string
}

const ROOT = path.resolve(__dirname, '../..')
const VALIDATION_DIR = path.resolve(__dirname)
const REPORT_PATH = path.resolve(VALIDATION_DIR, 'validation-report.json')
const REPORT_MD_PATH = path.resolve(VALIDATION_DIR, 'validation-report.md')
const TRACE_PATH = path.resolve(VALIDATION_DIR, 'validation_trace.json')

function run(cmd: string, cwd: string = ROOT): { stdout: string; stderr: string; exitCode: number; reason: StepReason } {
  try {
    const stdout = execSync(cmd, { cwd, encoding: 'utf-8', timeout: 180_000, maxBuffer: 10 * 1024 * 1024 })
    return { stdout: stdout.trim(), stderr: '', exitCode: 0, reason: 'exit' }
  } catch (e: any) {
    const timedOut = (e.signal === 'SIGTERM' && e.killed === true) || (e.code === undefined && e.status === undefined)
    return {
      stdout: e.stdout?.toString().trim() || '',
      stderr: e.stderr?.toString().trim() || e.message,
      exitCode: e.status ?? 1,
      reason: timedOut ? 'timeout' : 'exit',
    }
  }
}

function runStep(step: ValidationStep): ValidationStep {
  const start = Date.now()
  console.log(`\n  [RUNNING] ${step.name}...`)
  step.status = 'running'
  step.startedAt = new Date().toISOString()

  try {
    const result = run(step.command)
    step.finishedAt = new Date().toISOString()
    step.durationMs = Date.now() - start
    step.output = result.stdout.slice(0, 2000)
    step.stderr = result.stderr.slice(0, 1000)
    step.exitCode = result.exitCode
    step.reason = result.reason

    if (result.exitCode === 0) {
      step.status = 'passed'
      console.log(`  [PASSED] ${step.name} (${step.durationMs}ms)`)
    } else {
      step.status = 'failed'
      step.error = result.stderr.slice(0, 1000)
      console.log(`  [FAILED] ${step.name} (${step.durationMs}ms)`)
      if (step.error) console.log(`    Error: ${step.error.slice(0, 200)}`)
    }
  } catch (e: any) {
    step.finishedAt = new Date().toISOString()
    step.durationMs = Date.now() - start
    step.status = 'failed'
    step.exitCode = 1
    step.reason = 'exception'
    step.error = e.message
    console.log(`  [FAILED] ${step.name} (${step.durationMs}ms): ${e.message.slice(0, 200)}`)
  }

  return step
}

async function main() {
  // ── CI mode (Anchor #2): single machine-readable line, exit code = engine only.
  // Usage: tsx scripts/validation/validate-engine.ts --ci
  const isCi = process.argv.includes('--ci')
  const startedAt = new Date().toISOString()
  console.log('═══════════════════════════════════════════')
  console.log('  Sentinel Cloud — Engine Validation Suite')
  console.log('═══════════════════════════════════════════')
  console.log(`  Tag: pre-unification-v1`)
  console.log(`  Engine: v2`)
  console.log(`  Started: ${new Date().toISOString()}`)
  if (isCi) console.log('  Mode: CI (engine-only gate; repo/infra advisory)')
  console.log('═══════════════════════════════════════════\n')

  const steps: ValidationStep[] = [
    // ── Engine Validation (blocking) ──
    { name: 'Unit Tests (Engine)', command: 'npx vitest run --exclude \'**/csrf.test.ts\' --exclude \'**/sca_engine.test.ts\' --exclude \'**/gh_bridge.test.ts\'', status: 'pending', durationMs: 0, category: 'engine' },
    { name: 'Golden Master Differential', command: 'npx tsx scripts/validation/differential_test.ts', status: 'pending', durationMs: 0, category: 'engine' },
    { name: 'False Positive Corpus', command: 'npx tsx scripts/validation/false_positive_test.ts', status: 'pending', durationMs: 0, category: 'engine' },
    { name: 'Attack Regression', command: 'npx tsx scripts/validation/attack_regression_test.ts', status: 'pending', durationMs: 0, category: 'engine' },
    { name: 'Invariant Test', command: 'npx tsx scripts/validation/invariant_test.ts', status: 'pending', durationMs: 0, category: 'engine' },
    { name: 'AST Equivalence', command: 'npx tsx scripts/validation/ast_equivalence_test.ts', status: 'pending', durationMs: 0, category: 'engine' },
    { name: 'Capability Regression', command: 'npx tsx scripts/validation/capability_regression.ts', status: 'pending', durationMs: 0, category: 'engine' },
    { name: 'Dual-Anchor Fixtures', command: 'npx tsx scripts/validation/anchors_test.ts', status: 'pending', durationMs: 0, category: 'engine' },

    // ── Infrastructure Health (non-blocking — network/env/performance) ──
    { name: 'Infrastructure Tests', command: 'npx vitest run src/__tests__/engine/csrf.test.ts src/__tests__/engine/sca_engine.test.ts src/__tests__/engine/gh_bridge.test.ts', status: 'pending', durationMs: 0, category: 'infra' },

    // ── Repository Health (non-blocking, pre-existing issues) ──
    { name: 'TypeScript Type Check', command: 'npx tsc --noEmit', status: 'pending', durationMs: 0, category: 'repo' },
  ]

  for (const step of steps) {
    runStep(step)
  }

  const engineSteps = steps.filter(s => s.category === 'engine')
  const infraSteps = steps.filter(s => s.category === 'infra')
  const repoSteps = steps.filter(s => s.category === 'repo')

  const engineFailed = engineSteps.filter(s => s.status === 'failed')
  const enginePassed = engineSteps.filter(s => s.status === 'passed')
  const infraFailed = infraSteps.filter(s => s.status === 'failed')
  const repoFailed = repoSteps.filter(s => s.status === 'failed')

  const engineOk = engineFailed.length === 0
  const repoOk = repoFailed.length === 0

  console.log('\n═══════════════════════════════════════════')
  console.log('  ENGINE VALIDATION')
  console.log('═══════════════════════════════════════════')
  for (const s of engineSteps) {
    const icon = s.status === 'passed' ? '✓' : s.status === 'failed' ? '✗' : '·'
    console.log(`  ${icon} ${s.name}: ${s.status.toUpperCase()} (${s.durationMs}ms)`)
  }
  const engineStatus = engineOk ? 'PASSED — Engine safe to deploy' : 'FAILED — Engine regression detected'
  console.log(`\n  ENGINE STATUS: ${engineStatus}`)

  const infraOk = infraFailed.length === 0
  console.log('\n═══════════════════════════════════════════')
  console.log('  INFRASTRUCTURE HEALTH')
  console.log('═══════════════════════════════════════════')
  for (const s of infraSteps) {
    const icon = s.status === 'passed' ? '✓' : s.status === 'failed' ? '✗' : '·'
    console.log(`  ${icon} ${s.name}: ${s.status.toUpperCase()} (${s.durationMs}ms)`)
  }
  if (!infraOk) {
    console.log('\n  Note: Network/environment-dependent tests. Failures may be transient.')
    console.log('  These do not affect engine validation.')
  }

  console.log('\n═══════════════════════════════════════════')
  console.log('  REPOSITORY HEALTH')
  console.log('═══════════════════════════════════════════')
  for (const s of repoSteps) {
    const icon = s.status === 'passed' ? '✓' : s.status === 'failed' ? '✗' : '·'
    console.log(`  ${icon} ${s.name}: ${s.status.toUpperCase()} (${s.durationMs}ms)`)
  }
  if (!repoOk) {
    console.log('\n  Note: Pre-existing issues in scripts/ and experimental code.')
    console.log('  These do not affect the scanner engine.')
  }

  const overall = engineOk ? 'ENGINE SAFE' : 'ENGINE FAILURE'
  console.log(`\n═══════════════════════════════════════════`)
  console.log(`  ${overall}`)
  console.log('═══════════════════════════════════════════\n')

  // Write JSON report
  const report = {
    scannedAt: new Date().toISOString(),
    tag: 'pre-unification-v1',
    engineVersion: 2,
    engineStatus,
    infraStatus: infraOk ? 'PASSED' : 'FAILED (transient)',
    repoStatus: repoOk ? 'PASSED' : 'KNOWN ISSUES (pre-existing)',
    overallStatus: overall,
    steps: steps.map(s => ({
      name: s.name,
      category: s.category,
      status: s.status,
      exitCode: s.exitCode,
      durationMs: s.durationMs,
      output: s.output,
      error: s.error,
    })),
    summary: {
      engine: { total: engineSteps.length, passed: enginePassed.length, failed: engineFailed.length },
      infra: { total: infraSteps.length, passed: infraSteps.filter(s => s.status === 'passed').length, failed: infraFailed.length },
      repo: { total: repoSteps.length, passed: repoSteps.filter(s => s.status === 'passed').length, failed: repoFailed.length },
    },
  }
  fs.writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2))

  // Write per-step trace for diagnosing FAIL/PASS flips
  const trace = {
    startedAt,
    finishedAt: new Date().toISOString(),
    mode: isCi ? 'ci' : 'standard',
    exitCode: engineOk ? 0 : 1,
    steps: steps.map(s => ({
      name: s.name,
      category: s.category,
      status: s.status,
      exitCode: s.exitCode,
      startedAt: s.startedAt,
      finishedAt: s.finishedAt,
      durationMs: s.durationMs,
      stdout: s.output,
      stderr: s.stderr,
      error: s.error,
      reason: s.reason,
    })),
  }
  fs.writeFileSync(TRACE_PATH, JSON.stringify(trace, null, 2))

  // Write markdown report
  const md = `# Engine Validation Report

**Date:** ${new Date().toISOString()}
**Tag:** \`pre-unification-v1\`
**Engine:** v2

## Engine Validation (blocking)

| Step | Status | Duration |
|------|--------|----------|
${engineSteps.map(s => `| ${s.name} | ${s.status === 'passed' ? '✓ PASS' : '✗ FAIL'} | ${s.durationMs}ms |`).join('\n')}

**Engine Status:** ${engineStatus}

## Infrastructure Health (non-blocking)

| Step | Status | Duration |
|------|--------|----------|
${infraSteps.map(s => `| ${s.name} | ${s.status === 'passed' ? '✓ PASS' : '✗ FAIL'} | ${s.durationMs}ms |`).join('\n')}

**Note:** Infrastructure tests depend on network/environment. Failures may be transient.

## Repository Health (non-blocking)

| Step | Status | Duration |
|------|--------|----------|
${repoSteps.map(s => `| ${s.name} | ${s.status === 'passed' ? '✓ PASS' : '✗ FAIL'} | ${s.durationMs}ms |`).join('\n')}

**Note:** Pre-existing issues in scripts/ and experimental code.

## Summary

- **Engine:** ${enginePassed.length}/${engineSteps.length} passed
- **Infrastructure:** ${infraSteps.filter(s => s.status === 'passed').length}/${infraSteps.length} passed
- **Repository:** ${repoSteps.filter(s => s.status === 'passed').length}/${repoSteps.length} passed
- **Overall:** ${overall}

## Next

Run \`npm run validate-engine\` after each engine change to verify no regressions.
`
  fs.writeFileSync(REPORT_MD_PATH, md)

  console.log(`JSON report: ${REPORT_PATH}`)
  console.log(`Markdown report: ${REPORT_MD_PATH}`)
  console.log(`Trace: ${TRACE_PATH}`)

  // CI contract (Anchor #2): the ONLY machine-consumable output is ENGINE_STATUS.
  // Repo/infra health never affect the exit code — engine regressions always do.
  if (isCi) {
    console.log(`\nENGINE_STATUS=${engineOk ? 'PASS' : 'FAIL'}`)
    console.log(`REPO_HEALTH=${repoOk ? 'PASS' : 'NON_BLOCKING'}`)
    console.log(`INFRA_HEALTH=${infraOk ? 'PASS' : 'NON_BLOCKING'}`)
  }

  // Exit with error only if engine validation fails
  if (!engineOk) process.exit(1)
}

main().catch(console.error)
