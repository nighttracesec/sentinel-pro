# TRACK B — Frozen Module Manifest

**Date**: 2026-08-21T18:03:40Z
**Commit**: d3d9a8da75721b492a4d61f24f9c6db384c23720
**Status**: Isolated module validated. NOT production-certified.

## Frozen Files

| File | SHA-256 |
|------|---------|
| `packages/worker/core/scanner/vulnerability_intel.js` | `4AF963F1BBCC607401AD3FE48F32E2D8307EAD5AB979A8BB323603410139ECB7` |
| `docs/benchmarks/corpora/vuln-intel/b1-vuln-valid-corpus.json` | `FC1F840965091A84935C7902E53CDD6A4B7B457BB16657E72811301AA9BDDE2F` |
| `docs/benchmarks/corpora/vuln-intel/b1-vuln-valid-results.json` | `217302E9887B0D85838B610A613F31D6A8F8FB001A8EB83667795E721326B832` |
| `scratch/run-track-b.js` | `990808D32FC2D3B982A5115F12F8A03027489406778F060963C7A04ED7AC5E15` |
| `scratch/test-vuln-intel.js` | `687DEA73D20ED295CB8CE14C4421DB28F6F1D4B75F866586CAA822786F54E69D` |
| `scratch/build-vuln-corpus.js` | `C0B4913AEB55BAE01CE54194D3919C403E15BC5522966581C658030473A37F15` |

## Corpus: B1-VULN-VALID

**Version**: 1.0.0
**Case Count**: 29 (12 vulnerable, 17 safe)
**OSV Verification Rate**: 100%
**OSV Query Timestamp**: 2026-08-21T18:03:40.075Z

### Vulnerable Packages (12)

| Package | Version | Category | CVE |
|---------|---------|----------|-----|
| lodash | 4.17.20 | prototype-pollution | CVE-2021-23337 |
| minimist | 1.2.5 | prototype-pollution | CVE-2021-44906 |
| json5 | 2.2.1 | prototype-pollution | CVE-2022-46175 |
| mongoose | 8.0.2 | prototype-pollution | CVE-2024-53900 |
| qs | 6.10.3 | redos | CVE-2022-24999 |
| shell-quote | 1.7.2 | command-injection | CVE-2021-42740 |
| tar | 6.1.9 | path-traversal | CVE-2021-37701 |
| follow-redirects | 1.14.7 | ssrf | CVE-2022-0155 |
| body-parser | 1.20.0 | dos | CVE-2024-45590 |
| express | 4.18.1 | xss | CVE-2024-43796 |
| lodash | 4.17.19 | code-injection | CVE-2021-23337 |
| flatmap-stream | 0.1.2 | supply-chain | (none in OSV) |

### Safe Packages (17)

| Package | Version | Category |
|---------|---------|----------|
| lodash | 4.18.0 | fixed |
| minimist | 1.2.6 | fixed |
| express | 4.21.0 | fixed |
| body-parser | 1.20.6 | fixed |
| qs | 6.15.2 | fixed |
| shell-quote | 1.9.0 | fixed |
| tar | 7.5.21 | fixed |
| follow-redirects | 1.16.0 | fixed |
| chalk | 4.1.2 | clean |
| debug | 4.3.4 | clean |
| ms | 2.1.3 | clean |
| semver | 7.6.2 | clean |
| dotenv | 16.4.5 | clean |
| cors | 2.8.5 | clean |
| helmet | 7.1.0 | clean |
| zod | 3.22.4 | clean |
| winston | 3.13.0 | clean |

### Isolated Validation Results

| Metric | Result |
|--------|--------|
| Detection | 12/12 (100.0%) |
| FPR | 0/17 (0.0%) |
| Accuracy | 29/29 (100.0%) |
| Determinism | 100/100 |
| Provenance | 12/12 |

## Rules

1. Do NOT modify this manifest during integration.
2. Do NOT modify the corpus during integration.
3. Do NOT modify the frozen module files during integration.
4. Any changes to vulnerability_intel.js require a NEW manifest entry.
5. This manifest is the audit trail for TRACK B isolation phase.
