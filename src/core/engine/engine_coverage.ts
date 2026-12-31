export type EngineDepth = 'ast' | 'regex' | 'manifest' | 'runtime_optional' | 'unknown';

export interface FileEngineCoverage {
    file: string;
    language: string;
    depth: EngineDepth;
    confidence: 'high' | 'medium' | 'low';
    capability: string;
    limitation: string;
}

export interface EngineCoverageSummary {
    posture: string;
    filesAnalyzed: number;
    astFiles: number;
    regexOnlyFiles: number;
    manifestFiles: number;
    languages: string[];
    summary: string;
    limitations: string[];
    files: FileEngineCoverage[];
}

const JS_TS_EXTENSIONS = new Set(['.js', '.ts', '.jsx', '.tsx', '.mjs', '.cjs']);
const REGEX_ONLY_EXTENSIONS = new Map<string, string>([
    ['.py', 'Python'],
    ['.go', 'Go'],
    ['.rs', 'Rust'],
    ['.java', 'Java'],
    ['.c', 'C'],
    ['.h', 'C/C++'],
    ['.cpp', 'C++'],
    ['.cs', 'C#'],
    ['.sh', 'Shell'],
    ['.ps1', 'PowerShell'],
    ['.bat', 'Batch'],
    ['.cmd', 'Batch'],
]);

const MANIFEST_NAMES = new Set([
    'package.json',
    'package-lock.json',
    'yarn.lock',
    'pnpm-lock.yaml',
    'bun.lockb',
    'requirements.txt',
    'go.mod',
    'go.sum',
    'cargo.toml',
    'cargo.lock',
    'dockerfile',
]);

function extensionOf(file: string): string {
    const name = file.split(/[\\/]/).pop()?.toLowerCase() || file.toLowerCase();
    const idx = name.lastIndexOf('.');
    return idx >= 0 ? name.substring(idx) : '';
}

function basenameOf(file: string): string {
    return file.split(/[\\/]/).pop()?.toLowerCase() || file.toLowerCase();
}

export function classifyEngineCoverage(file: string): FileEngineCoverage {
    const ext = extensionOf(file);
    const basename = basenameOf(file);

    if (JS_TS_EXTENSIONS.has(ext)) {
        return {
            file,
            language: ext === '.ts' || ext === '.tsx' ? 'TypeScript' : 'JavaScript',
            depth: 'ast',
            confidence: 'high',
            capability: 'Acorn AST plus Sentinel behavior graph and contextual rules.',
            limitation: 'AST coverage is file-local today; inter-file data flow is roadmap work.',
        };
    }

    if (MANIFEST_NAMES.has(basename)) {
        return {
            file,
            language: basename.includes('cargo') ? 'Rust manifest' : basename.includes('go.') ? 'Go manifest' : 'Manifest',
            depth: 'manifest',
            confidence: 'medium',
            capability: 'Manifest, lockfile, lifecycle, registry, and supply-chain pattern checks.',
            limitation: 'Manifest checks do not prove application-level data flow.',
        };
    }

    if (REGEX_ONLY_EXTENSIONS.has(ext)) {
        return {
            file,
            language: REGEX_ONLY_EXTENSIONS.get(ext) || 'Source',
            depth: 'regex',
            confidence: 'medium',
            capability: 'Language-aware signatures and high-signal security patterns.',
            limitation: 'No language parser or symbol graph yet; expect higher false positives and false negatives than JS/TS.',
        };
    }

    return {
        file,
        language: 'Unknown',
        depth: 'unknown',
        confidence: 'low',
        capability: 'Best-effort generic static signatures.',
        limitation: 'Unknown file type; Sentinel cannot claim AST or data-flow coverage for this file.',
    };
}

export function buildEngineCoverage(files: Array<{ filename: string }>): EngineCoverageSummary {
    const fileCoverage = files.map((file) => classifyEngineCoverage(file.filename));
    const astFiles = fileCoverage.filter((file) => file.depth === 'ast').length;
    const regexOnlyFiles = fileCoverage.filter((file) => file.depth === 'regex' || file.depth === 'unknown').length;
    const manifestFiles = fileCoverage.filter((file) => file.depth === 'manifest').length;
    const languages = Array.from(new Set(fileCoverage.map((file) => file.language))).sort();

    const limitations = Array.from(new Set(fileCoverage.map((file) => file.limitation)));
    const hasRegexOnly = regexOnlyFiles > 0;
    const posture = hasRegexOnly
        ? 'JS/TS AST-first scanner with best-effort coverage for other languages.'
        : 'JS/TS AST-first scanner for this change set.';

    return {
        posture,
        filesAnalyzed: fileCoverage.length,
        astFiles,
        regexOnlyFiles,
        manifestFiles,
        languages,
        summary: `${astFiles} AST-backed file(s), ${manifestFiles} manifest/lockfile file(s), ${regexOnlyFiles} regex/best-effort file(s).`,
        limitations,
        files: fileCoverage,
    };
}
