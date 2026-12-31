# ADR-0012: B5_PRECISION — Safe Metadata-Only De-escalation

## Status

Accepted. **Policy evolution official** (decision A, 2026-09-15). The scan-time
behavior introduced in `e629a78` (P1 Precision block, `packages/worker/core/scanner/index.js:1855-1883`)
is the new scanner contract. It is **not** mitigated to match the pre-`e629a78`
historical baseline; instead the baseline contract is re-versioned.

## Context

FASE 1 reproducibility autopsy (`FASE1-REPRODUCIBILITY-AUTOPSY-20260915.md`)
isolated two `REVIEW → PASS` outcomes that appear as regressions in the frozen
baseline:

| Key | Historical (08-29, pre-e629a78) | Current (e629a78) |
|---|---|---|
| `glsl-transition-thumbnail-cli/0.1.3` | REVIEW | PASS |
| `@vuetronic/builder/0.5.41` | REVIEW | PASS |

Controlled A/B (same fixtures, same canonical invocation
`scanFile(entry) + scanFile('package.json') + finalizeVerdict(...,'balanced',oracleCtx)`)
proved that **everything downstream is identical** between the 08-29 scanner
(`B4-FROZEN` / `fd0a07b`) and `e629a78`:

- rawAlerts identical (`DIRECT_URL_DEPENDENCY` CRITICAL + `CAPABILITY_CHAIN` +
  `building-block-obfuscation-helper`; / `DEPENDENCY_TYPOSQUATTING` HIGH);
- EvidenceDecision identical (`PRESENCE/UNKNOWN` conf 0.13; / `CAUSAL_WEAK/SUSPICIOUS` conf 0.44);
- decisionConfidence identical;
- pre-override rationale identical.

The **only** difference is the `B5_PRECISION: SAFE_METADATA_DE_ESCALATION`
override introduced in `e629a78`. No evidence, detector, or EvidenceDecision
was lost; the internal EvidenceDecision **stays REVIEW** and the risk score is
preserved (0.3 / 2). This is a contract-level policy change, not a detection
gap.

Checks confirm the override fires only when the trigger signals are pure
metadata (no install hook, no scripts, no executable-code signal), which is
consistent with a legitimate precision intent for benign packages that carry a
suspicious transitive URL or a typo-squatted dev-dependency name but no
runnable malware.

## Decision

### A — Policy evolution accepted as the new contract

`B5_PRECISION` is a **versioned, official precision policy**. The historical
baseline (08-29) is re-versioned to `baseline-v2-e629a78` for any future
benchmark; the FASE 1 gate no longer classifies these two keys as regressions
_once_ the baseline is re-versioned.

### Formal definition of `metadata-only` (de-escalation precondition)

`finalVerdict === 'REVIEW'` AND **all** of the following:

1. **No lifecycle hook**: `!hasInstallHook`.
2. **No scripts block**: `!(pkgJsonObj.scripts && Object.keys(pkgJsonObj.scripts).length > 0)`.
3. **Metadata trigger present** (at least one):
   - `DIRECT_URL_DEPENDENCY`
   - `DEPENDENCY_TYPOSQUATTING`
4. **No executable threat signal** (none of the following alert types present):
   - `SEMANTIC_DYNAMIC_EXECUTION`
   - `SEMANTIC_SECRET_ACCESS`
   - `SEMANTIC_NETWORK_CAPABILITY`
   - `building-block-network-import`
   - `building-block-env-access`
   - `building-block-child-process`
   - `KNOWN_C2_DOMAIN`
   - `generic-shell-execution`
   - `js-obfuscator-array-rotation`
   - `SEMANTIC_OBFUSCATION_CHAIN`
   - `suspicious-obfuscation-base64`
   - `obfuscated-eval-reconstruction`

### Effect

```
finalVerdict = PASS
finalImpact  = min(finalImpact, 20)
rationale   += ' [B5_PRECISION: SAFE_METADATA_DE_ESCALATION]'
EvidenceDecision (internal trace) = UNCHANGED (still REVIEW/whatever it was)
```

Rationale suffix is the **machine-readable marker** for the policy firing.
Any other de-escalation path is out of contract.

### Signals that exclude de-escalation

Any alert with an executable/network/secret/obfuscation/code execution
character does **not** qualify; the list in step 4 is the exhaustive negative
set. Unknown future detectors must be added to that list before they can be
de-escalated — a new executable-code detector that is not listed here will
**not** block the override, so the negative list MUST be maintained with the
set of code-executing alert types.

## Contract (for tests / validation)

- **Positive** (must de-escalate REVIEW→PASS + marker): `DIRECT_URL_DEPENDENCY`
  or `DEPENDENCY_TYPOSQUATTING` present, no scripts, no install hook, no
  code-threatening alert.
- **Negative** (must NOT de-escalate, stay REVIEW): any of the "threat signal"
  types present; or scripts/install hook present; or trigger type not in list;
  or `finalVerdict !== 'REVIEW'`.
- **Trace**: EvidenceDecision stage and risk score must survive the override.
- **Determinism**: same input + same scanner + same env ⇒ same verdict
  (incl. marker presence).

## Consequences

### Positive

- 2/2 de-escalated cases are legitimately precision-correct for benign
  packages (glsl: `git://` transitive dep, guarddog benign; vuetronic: typo-squat
  dev dep, no code). Precision improves without losing the underlying
  EvidenceDecision (REVIEW + risk retained in trace).
- Benchmark gate logic (`baselineReproducibility.actualRegressionKeys`) must
  treat `REVIEW → PASS [B5_PRECISION]` as **policy evolution**, counted against
  the re-versioned baseline, not as detection regression.

### Negative

- The historical 08-29 baseline remains unchanged (immutable evidence). Keys
  whose only delta is B5_PRECISION are no longer reported as regressions **only
  after** the baseline is re-versioned; until then, gate stays non-green for
  those two rows (honest bookkeeping, no retroactive rewrite).
- Any consumer of old baseline reports must be told the policy contract
  changed at the `e629a78` boundary.

## Assumptions

- The negative "code-executing alert" list is exhaustive and maintained.
- `B6-B` (embedded binary gate) is a separate, additive policy and is **not**
  affected by this ADR (`react-native-exact-target/0.3.1` is a run-artifact/
  upgrade case, not a regression).
- FASE 1 remains NOT PROMOTABLE until: B5 test contract exists, temp-cleanup
  fix shipped, determinism smoke passed, and baseline re-versioned.

## Related

- `packages/worker/core/scanner/index.js:1855-1883` — the P1 Precision block
- `scratch/benchmark/output/FASE1-REPRODUCIBILITY-AUTOPSY-20260915.md` —
  the autopsy deliverable (CASE/INTERMEDIATE STATE/B5/INTENT/GATE)
- `scratch/benchmark/output/FASE1-PERFORMANCE-REPORT.json` — gate bookkeeping
- `docs/benchmarks/FROZEN-BASELINE.md` — baseline v1 (08-29) reference
- `scratch/benchmark/output/BASELINE-V2-e629a78.json` — re-versioned baseline