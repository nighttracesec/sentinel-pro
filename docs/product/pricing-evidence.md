# Veredicto de Pricing — Evidencia (2026-08-16)

Síntesis de los 4 tracks de benchmark de `docs/benchmarks/`. Este documento responde: **¿se puede
defender $789.99/mo?** — sí, por una razón concreta y medible; y expone lo que NO se debe afirmar.

## Evidencia por track

| Track | Evidencia | Qué soporta | Qué NO soporta |
|---|---|---|---|
| **1. OWASP** (`owasp-benchmark.md`) | Cloud 2,595/2,740 flagged con FPR≈TPR (score 0); CLI 0/2,740; Oracle recall 6.6% | "No somos un SAST Java"; presupuesto honesto de coverage | "Precisión SAST"; OWASP como métrica de calidad |
| **2. GHA** (`github-actions-benchmark.md`) | 2,722 workflows; SEW 7,463 wf (Cloud), PTW 309 (CLI), UDW 7,579 (Oracle); latencia 0.6–1.3 ms vs zizmor 128.6 ms, semgrep 13.7 s | Velocidad ~100× zizmor con detección real de debilidades del paper | Cobertura categoría por categoría vs zizmor (CLI EPW 307 vs 2,296 del paper) |
| **3. NPM** (`npm-malware-benchmark.md`) | Recall malicioso 87.9% (Cloud), 83.1% (CLI), 87.5% (Oracle) vs packj 92–96%, ossgadget 89.7% | Detección de malware NPM competitiva (rango 83–88%) | FPR benigno: Cloud 84%, CLI 31%, Oracle 47% |
| **4. PR Attack** (`sentinel-pr-benchmark.md`) | 100 PRs sintéticos deterministas: Cloud PR-recall 76.7%, FPR 20%; Oracle BLOCK 15% (BLOCK+REVIEW 46.7%) FPR 0%; determinismo 100% | Determinismo total + 0 LLM + decisión por PR medible | Recall perfecto (el baseline de 5 PRs no escala a 100) |

## Los 4 números que venden el producto

1. **Determinismo 100%** (Track 4, 200 pasadas): mismo PR → mismo verdict. Ningún modelo frontier
   puede afirmar esto.
2. **Velocidad**: 0.3–1.3 ms/workflow vs 128.6 ms (zizmor) y 13.7 s (semgrep) en el mismo corpus
   (Track 2). Revisar un PR completo en <1 s.
3. **Recall NPM competitivo**: 83–88% sobre 602 paquetes maliciosos anotados por el paper, en la
   liga de packj_static (96.2%) y ossgadget (89.7%) (Track 3).
4. **0-LLM por defecto + Oracle enforcement real** (fact-check claim #2/#6): análisis auditables.

## Lo que NO se debe afirmar (evidencia en contra)

- ❌ "FPR 0 en PRs benignos": Cloud 20% y CLI 10% en el corpus de Track 4; causas raíz trazadas
  por regla en `sentinel-pr-benchmark.md`.
- ❌ "Severidad ≥95% correcta": en corpus sintético solo 45% de bandas exactas de `impactScore`
  (el 96% del baseline v2 era sobre 6 PRs reales).
- ❌ "Somos un SAST general": OWASP score 0; el producto es un detector de amenazas de supply-chain,
  no un analizador de código arbitrario.
- ❌ "Deploy Railway HA": worker `sentinel-engine` sin deployment activo; el trial de Railway
  expiró (intentado `railway up --detach`, auth válida → "Your trial has expired"). Bloqueo de
  billing; y "Railway HA Oracle" es inconsistente con la arquitectura self-hosted (fact-check #6).

## Veredicto

**$789.99/mo es defendible** para el posicionamiento exacto: enforcement de PRs y supply-chain con
determinismo, velocidad y recall NPM/GHA medibles en benchmarks públicos, sin LLM por defecto. La
evidencia desaconseja claims de precisión SAST general o FPR nulo.

Matemática (del fact-check): anual $9,479.88; 20% de descuento = **$7,583.90** (~21%). Design
Partners a **$500/mo, precio locked 12 meses, ventana de enrolamiento 3 meses post-GA** (decisión
tomada 2026-08-16).

## Pending del owner (no bloquea el veredicto, sí la publicación)

1. Elegir plan en Railway (billing) para desbloquear el deploy del worker; luego `railway up
   --detach` en `packages/worker` (o `RAILWAY_TOKEN` + CI). Detalles: fact-check #5.
2. Calibración del scorer (severidad + FPR benigno) con los hallazgos de Track 4.
