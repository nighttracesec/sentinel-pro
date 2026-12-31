# I1 — Lockfile Detection: BEFORE/AFTER (Frozen Corpus)

**Date**: 2026-08-18  
**Status**: **Minimal fix applied. Recall 0%→95%, but FPR 10%→50%. Needs contextual scoring.**

---

## BEFORE/AFTER (Same Corpus, Same Runner, Same Ground Truth)

| Metric | BEFORE (no changes) | AFTER (path fix only) | Delta |
|---|---|---|---|
| **Recall** | 0.0% (0/20) | **95.0% (19/20)** | **+95.0pp** |
| **FPR** | 10.0% (1/10) | **50.0% (5/10)** | **+40.0pp** |
| **Precision** | 0.0% (0/0) | **79.2% (19/24)** | **+79.2pp** |
| **Latency** | 1.3ms avg | 1.4ms avg | +0.1ms |

**What was changed**: Added `package-lock.json` to filename regex + called `analyzeLockfile()`. No other changes.

---

## Root Cause: Why FPR Increased to 50%

The `analyzeLockfile` function flags 5 benign patterns as malicious:

| FP | Category | Rule Triggered | Why It's Wrong |
|---|---|---|---|
| ben-04 | enterprise-registry | `DIRECT_URL_IN_LOCKFILE` | HTTPS enterprise registry is legitimate |
| ben-05 | monorepo-workspace | `DIRECT_URL_IN_LOCKFILE` (x2) | `file:packages/core` is a workspace |
| ben-07 | git-dependency | `DIRECT_URL_IN_LOCKFILE` | `git+https://github.com/user/repo.git` is legitimate |
| ben-08 | tarball-local | `DIRECT_URL_IN_LOCKFILE` | `file:../local-pkg.tgz` is a local dep |
| ben-10 | scoped-package | `pnpm-suspicious-mirror` | `@angular/core` is a legitimate scoped package |

**Root cause**: `isSuspiciousUrl()` matches ANY non-npmjs/non-yarnpkg URL. This includes:
- Enterprise registries (HTTPS)
- Monorepo workspaces (file:)
- Git dependencies (git+https://)
- Local tarballs (file:)

---

## Root Cause: 1 Remaining Miss

| Miss | Category | Why It's Missed |
|---|---|---|
| eva-03 | evasion-http-in-comment | HTTP URL hidden in `_resolved_note` field, not in `resolved` field |

**Root cause**: The detector only checks the `resolved` field, not metadata fields like `_resolved_note`.

---

## Evidence Matrix (Current State)

```
                    Detected    Not Detected
Malicious (20)      19          1
Benign (10)         5           5
```

### Malicious Detected (19/20)

| ID | Category | Detection |
|---|---|---|
| mal-01 | http-resolved | REGISTRY_POISONING + DIRECT_URL_IN_LOCKFILE |
| mal-03 | registry-substitution | REGISTRY_POISONING |
| mal-04 | transitive-malicious | REGISTRY_POISONING |
| mal-05 | http-install-script | REGISTRY_POISONING |
| mal-06 | v2-http-resolved | REGISTRY_POISONING |
| mal-08 | multiple-malicious | REGISTRY_POISONING (x2) |
| mal-10 | http-no-integrity | REGISTRY_POISONING |
| mut-01 | mutation-http-to-https-proxy | REGISTRY_POISONING |
| mut-02 | mutation-obfuscated-url | REGISTRY_POISONING |
| mut-03 | mutation-subdomain | REGISTRY_POISONING |
| mut-04 | mutation-trailing-slash | REGISTRY_POISONING |
| mut-05 | mutation-encoded-url | REGISTRY_POISONING |
| eva-01 | evasion-comment-in-json | REGISTRY_POISONING |
| eva-02 | evasion-extra-fields | REGISTRY_POISONING |
| eva-04 | evasion-split-fields | REGISTRY_POISONING |
| eva-05 | evasion-nested-malicious | REGISTRY_POISONING |

### Malicious Not Detected (1/20)

| ID | Category | Why Missed |
|---|---|---|
| eva-03 | evasion-http-in-comment | HTTP URL in `_resolved_note`, not `resolved` |

### Benign False Positives (5/10)

| ID | Category | Rule Triggered |
|---|---|---|
| ben-04 | enterprise-registry | DIRECT_URL_IN_LOCKFILE |
| ben-05 | monorepo-workspace | DIRECT_URL_IN_LOCKFILE (x2) |
| ben-07 | git-dependency | DIRECT_URL_IN_LOCKFILE |
| ben-08 | tarball-local | DIRECT_URL_IN_LOCKFILE |
| ben-10 | scoped-package | pnpm-suspicious-mirror |

---

## Contextual Scoring Matrix (Proposed)

The current detector uses binary rules: `isSuspiciousUrl() → flag`. This produces too many FPs.

**Proposed**: Contextual scoring with multiple signals.

| Signal | Impact | Rationale |
|---|---|---|
| HTTP protocol | +3 | Always insecure |
| HTTPS protocol | 0 | Neutral |
| Known registry (npmjs/yarnpkg) | -2 | Trusted |
| Unknown domain | +2 | Suspicious |
| Missing integrity | +3 | No verification |
| Invalid integrity | +4 | Tampered |
| hasInstallScript | +2 | Risk of RCE |
| file:// protocol | +1 | Monorepo or malicious |
| git+https:// | +1 | Dependency or redirect |
| Transitive dependency | +1 | Harder to audit |
| Enterprise registry (HTTPS) | -1 | Legitimate use case |
| Known package name | -1 | Less likely malicious |
| New/unknown package | +1 | Higher risk |

**Proposed verdict thresholds**:
- Score >= 8: CRITICAL (BLOCK)
- Score >= 5: HIGH (REVIEW)
- Score >= 3: MEDIUM (REVIEW)
- Score < 3: LOW (PASS)

---

## Definition of Done for I1

| Gate | Target | Current | Status |
|---|---|---|---|
| Recall >= baseline - 1pp | >= -1% | 95% | **PASS** |
| FPR <= 5% | <= 5% | 50% | **FAIL** |
| Precision >= 95% | >= 95% | 79.2% | **FAIL** |
| Determinism = 100% | 100% | 100% | **PASS** |
| No regression in PR benchmark | — | Not tested | **PENDING** |
| No regression in NPM benchmark | — | Not tested | **PENDING** |
| Enterprise registry NO BLOCK | — | BLOCKs | **FAIL** |
| Legitimate git dep NO BLOCK | — | BLOCKs | **FAIL** |
| Workspace dep NO BLOCK | — | BLOCKs | **FAIL** |
| file:// legítimo NO BLOCK | — | BLOCKs | **FAIL** |

**I1 is NOT DONE.** FPR and precision gates not met.

---

## Next Steps

1. **Design contextual scoring matrix** (above)
2. **Implement minimal fix** to `isSuspiciousUrl` — only flag HTTP, not HTTPS
3. **Re-run benchmark** — verify FPR <= 5%
4. **Run full PR benchmark** — verify no regression
5. **Run NPM benchmark** — verify no regression
6. **Only then: I1 = DONE**

---

*Experiment data: `docs/benchmarks/results/i1-lockfile-frozen-baseline-*.json`*
