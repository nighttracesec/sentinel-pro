/**
 * Language/Framework classification for the ground-truth harness.
 *
 * Classifies PR changed files into (languages, frameworks) from file extensions
 * and manifests (package.json deps, pyproject, go.mod, Cargo.toml). Used to
 * compute "FP por lenguaje" and "FP por framework" from real PR scans.
 */

const EXT_LANGUAGE: Record<string, string> = {
  '.ts': 'TypeScript', '.tsx': 'TypeScript', '.mts': 'TypeScript', '.cts': 'TypeScript',
  '.js': 'JavaScript', '.jsx': 'JavaScript', '.mjs': 'JavaScript', '.cjs': 'JavaScript',
  '.py': 'Python', '.go': 'Go', '.rs': 'Rust', '.java': 'Java', '.kt': 'Kotlin',
  '.cs': 'C#', '.cpp': 'C++', '.c': 'C', '.rb': 'Ruby', '.php': 'PHP',
  '.swift': 'Swift', '.scala': 'Scala', '.sh': 'Shell', '.bash': 'Shell',
  '.ps1': 'PowerShell', '.yml': 'YAML', '.yaml': 'YAML', '.json': 'JSON',
  '.sql': 'SQL', '.html': 'HTML', '.css': 'CSS', '.vue': 'Vue', '.svelte': 'Svelte',
}

const MANIFEST_LANGUAGE: Record<string, string> = {
  'package.json': 'JavaScript', 'package-lock.json': 'JavaScript',
  'pnpm-lock.yaml': 'JavaScript', 'yarn.lock': 'JavaScript',
  'pyproject.toml': 'Python', 'requirements.txt': 'Python',
  'Pipfile': 'Python', 'setup.py': 'Python',
  'go.mod': 'Go', 'go.sum': 'Go',
  'Cargo.toml': 'Rust', 'Cargo.lock': 'Rust',
  'pom.xml': 'Java', 'build.gradle': 'Java', 'build.gradle.kts': 'Kotlin',
  'Gemfile': 'Ruby', 'composer.json': 'PHP',
  'Dockerfile': 'Docker', 'docker-compose.yml': 'Docker', 'docker-compose.yaml': 'Docker',
}

/** Common package.json dependency → framework heuristics. */
const FRAMEWORK_HINTS: Array<{ pkg: string; framework: string }> = [
  { pkg: 'next', framework: 'Next.js' },
  { pkg: 'react', framework: 'React' },
  { pkg: 'react-dom', framework: 'React' },
  { pkg: 'vue', framework: 'Vue' },
  { pkg: 'nuxt', framework: 'Nuxt' },
  { pkg: 'svelte', framework: 'Svelte' },
  { pkg: 'express', framework: 'Express' },
  { pkg: 'fastify', framework: 'Fastify' },
  { pkg: 'nestjs', framework: 'NestJS' },
  { pkg: '@angular/core', framework: 'Angular' },
  { pkg: 'django', framework: 'Django' },
  { pkg: 'flask', framework: 'Flask' },
  { pkg: 'fastapi', framework: 'FastAPI' },
  { pkg: 'celery', framework: 'Celery' },
  { pkg: 'gin', framework: 'Gin' },
  { pkg: 'spring-boot', framework: 'Spring Boot' },
  { pkg: 'rails', framework: 'Rails' },
  { pkg: 'laravel', framework: 'Laravel' },
  { pkg: 'jest', framework: 'Jest' },
  { pkg: 'vitest', framework: 'Vitest' },
  { pkg: 'cypress', framework: 'Cypress' },
  { pkg: 'playwright', framework: 'Playwright' },
]

export interface Classification {
  languages: string[]
  frameworks: string[]
}

/**
 * Classify a set of changed filenames (+ optional manifest contents keyed by
 * filename) into languages and frameworks.
 */
export function classifyFiles(filenames: string[], manifests: Record<string, string> = {}): Classification {
  const languages = new Set<string>()
  const frameworks = new Set<string>()

  for (const name of filenames) {
    const base = name.split('/').pop() || name
    const manifestLang = MANIFEST_LANGUAGE[base]
    if (manifestLang) {
      languages.add(manifestLang)
    } else {
      const lower = name.toLowerCase()
      if (lower.endsWith('.dockerfile') || lower.includes('dockerfile')) languages.add('Docker')
      else if (lower.startsWith('.github/workflows/')) languages.add('GitHub Actions')
      const dot = name.lastIndexOf('.')
      if (dot > -1) {
        const ext = name.substring(dot).toLowerCase()
        if (EXT_LANGUAGE[ext]) languages.add(EXT_LANGUAGE[ext])
      }
    }
  }

  // Framework extraction from manifests
  for (const [file, content] of Object.entries(manifests)) {
    if (file === 'package.json') {
      try {
        const pkg = JSON.parse(content)
        const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) }
        for (const [dep] of Object.entries(deps)) {
          const hint = FRAMEWORK_HINTS.find(h => dep === h.pkg || dep.startsWith(h.pkg + '/'))
          if (hint) frameworks.add(hint.framework)
        }
        if (deps['react'] || deps['react-dom']) frameworks.add('React')
        if (deps['next']) frameworks.add('Next.js')
      } catch { /* unparsable manifest — skip */ }
    } else if (file === 'pyproject.toml' || file === 'requirements.txt' || file === 'Pipfile') {
      for (const hint of FRAMEWORK_HINTS) {
        if (new RegExp(`(^|\\n|\\s)${hint.pkg}(\\b|=|==|>=|\\s)`, 'i').test(content)) frameworks.add(hint.framework)
      }
    }
  }

  return { languages: [...languages], frameworks: [...frameworks] }
}

/** Full path of a changed file classified individually (for per-file findings). */
export function languageOf(filename: string): string {
  const base = filename.split('/').pop() || filename
  const manifestLang = MANIFEST_LANGUAGE[base]
  if (manifestLang) return manifestLang
  const lower = filename.toLowerCase()
  if (lower.endsWith('.dockerfile') || lower.includes('dockerfile')) return 'Docker'
  if (lower.startsWith('.github/workflows/')) return 'GitHub Actions'
  const dot = filename.lastIndexOf('.')
  if (dot > -1) return EXT_LANGUAGE[filename.substring(dot).toLowerCase()] || 'Other'
  return 'Other'
}
