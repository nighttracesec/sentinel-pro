import { defineConfig, globalIgnores } from "eslint/config";
import nextVitals from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";

const eslintConfig = defineConfig([
  ...nextVitals,
  ...nextTs,
  // Override default ignores of eslint-config-next.
  globalIgnores([
    // Default ignores of eslint-config-next:
    ".next/**",
    "out/**",
    "build/**",
    "next-env.d.ts",
    // Compiled CLI output — lint source .ts files instead
    "dist/**",
    // Legacy JS engine files (not maintained, no type checking)
    "src/core/engine/**/*.js",
    // Worker — legacy JS runtime (not part of Next.js app)
    "packages/worker/**",
    // Vendored sub-package source (has its own tsconfig/lint rules)
    "packages/core-scanner/**",
    // Local scratch engine checkout (not committed)
    ".sentinel-engine/**",
    // Benchmark fixture bundles (minified third-party snippets, not app source)
    "docs/benchmarks/**",
    // Legacy debug/test archives (not part of app or CI)
    "archive/**",
    // Test/scratch/script files (not part of CLI)
    "scratch/**",
    "scripts/**",
  ]),
]);

export default eslintConfig;
