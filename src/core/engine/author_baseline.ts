/* eslint-disable @typescript-eslint/no-explicit-any, @typescript-eslint/no-unused-vars, @typescript-eslint/no-require-imports, react-hooks/exhaustive-deps, @next/next/no-img-element */
import { PRScannerService, Finding } from './pr_scanner_service';

export interface AuthorBaselineResult {
    isAnomaly: boolean;
    score: number;
    signals: string[];
    details: Record<string, unknown>;
}

/**
 * Historical facts about an author, fetched once per (repo, author) and reused
 * across every PR of that author in a scan batch. A baseline is by definition
 * independent of the PR being scanned, so the network data is cacheable.
 */
export interface AuthorBaselineFacts {
    avgAdditions: number;
    historicalExtensions: Set<string>;
    historicalDirectories: Set<string>;
    insufficientData: boolean;
}

export class AuthorBaselineAnalyzer {
    private static readonly cache = new Map<string, AuthorBaselineFacts>();
    private static readonly CACHE_MAX = 256;

    /**
     * Fetches the author's baseline facts (last 3 closed PRs: size + territory).
     * Network is the dominant cost (~7 sequential GitHub calls), so the result is
     * cached per (repo, author) and the per-PR detail/file calls run in parallel.
     */
    static async fetchBaseline(
        repoFullName: string,
        authorLogin: string,
        providerToken?: string
    ): Promise<AuthorBaselineFacts> {
        const key = `${repoFullName}::${authorLogin}`;
        const cached = AuthorBaselineAnalyzer.cache.get(key);
        if (cached) return cached;

        const facts: AuthorBaselineFacts = {
            avgAdditions: 10,
            historicalExtensions: new Set<string>(),
            historicalDirectories: new Set<string>(),
            insufficientData: true,
        };

        try {
            const pullsUrl = `/repos/${repoFullName}/pulls?state=closed&creator=${authorLogin}&per_page=5&sort=updated&direction=desc`;
            const recentPulls = await PRScannerService.fetchGitHub(pullsUrl, providerToken);

            if (Array.isArray(recentPulls) && recentPulls.length >= 2) {
                const prsToAnalyze = recentPulls.slice(0, 3);
                // Detail + files of each prior PR are independent — resolve in one
                // network round-trip instead of 6 sequential calls.
                const prSnapshots = await Promise.all(
                    prsToAnalyze.map(async (pr) => {
                        const [details, prFiles] = await Promise.all([
                            PRScannerService.fetchGitHub(`/repos/${repoFullName}/pulls/${pr.number}`, providerToken),
                            PRScannerService.fetchGitHub(`/repos/${repoFullName}/pulls/${pr.number}/files`, providerToken),
                        ]);
                        return { additions: (details.additions as number) || 0, files: Array.isArray(prFiles) ? prFiles : [] };
                    })
                );

                let totalAdditions = 0;
                for (const snap of prSnapshots) {
                    totalAdditions += snap.additions;
                    for (const f of snap.files) {
                        const filename = (f as { filename?: string }).filename;
                        if (!filename) continue;
                        const extMatch = filename.match(/\.([a-zA-Z0-9]+)$/);
                        if (extMatch) facts.historicalExtensions.add(extMatch[1]);
                        const parts = filename.split('/');
                        facts.historicalDirectories.add(parts.length > 1 ? parts[0] : '/');
                    }
                }

                facts.avgAdditions = Math.max(10, Math.floor(totalAdditions / prsToAnalyze.length));
                facts.insufficientData = false;
            }
        } catch (e) {
            console.error('[AuthorBaselineAnalyzer] Failed to build baseline:', e);
        }

        if (AuthorBaselineAnalyzer.cache.size >= AuthorBaselineAnalyzer.CACHE_MAX) {
            AuthorBaselineAnalyzer.cache.clear();
        }
        AuthorBaselineAnalyzer.cache.set(key, facts);
        return facts;
    }

    /**
     * Builds a minimal baseline for the author by fetching their last closed PRs.
     * Compares the current PR's traits (size, file types) against the baseline.
     */
    static async analyze(
        repoFullName: string,
        authorLogin: string,
        currentPrAdditions: number,
        currentPrFiles: string[],
        providerToken?: string
    ): Promise<AuthorBaselineResult> {
        const result: AuthorBaselineResult = {
            isAnomaly: false,
            score: 0,
            signals: [],
            details: {}
        };

        try {
            const facts = await AuthorBaselineAnalyzer.fetchBaseline(repoFullName, authorLogin, providerToken);

            if (facts.insufficientData) {
                result.details.message = 'Insufficient historical data to build baseline (need at least 2 prior PRs).';
                return result;
            }

            // 1. Size Drift
            if (currentPrAdditions > facts.avgAdditions * 10 && currentPrAdditions > 500) {
                result.signals.push('size_anomaly');
                result.details.size_anomaly = `PR size (${currentPrAdditions} additions) is >10x the historical average (${facts.avgAdditions}).`;
                result.score += 0.4;
            }

            // 2. Technology Drift (Extensions)
            const currentExtensions = new Set(currentPrFiles.map(f => {
                const match = f.match(/\.([a-zA-Z0-9]+)$/);
                return match ? match[1] : '';
            }).filter(Boolean));

            let unknownExtCount = 0;
            for (const ext of currentExtensions) {
                if (!facts.historicalExtensions.has(ext)) {
                    if (['sh', 'bash', 'py', 'yml', 'yaml', 'json', 'exe', 'dll'].includes(ext)) {
                        unknownExtCount += 2;
                    } else {
                        unknownExtCount += 1;
                    }
                }
            }

            if (unknownExtCount >= 2 && facts.historicalExtensions.size > 0) {
                result.signals.push('technology_drift');
                result.details.tech_anomaly = `Author is modifying unfamiliar file types. Known: [${Array.from(facts.historicalExtensions).join(',')}].`;
                result.score += 0.3;
            }

            // 3. Territory Drift (Directories)
            const currentDirectories = new Set(currentPrFiles.map(f => {
                const parts = f.split('/');
                return parts.length > 1 ? parts[0] : '/';
            }));

            let unknownDirCount = 0;
            for (const dir of currentDirectories) {
                if (!facts.historicalDirectories.has(dir)) {
                    if (['.github', 'infra', 'scripts', 'docker'].includes(dir.toLowerCase())) {
                        unknownDirCount += 2;
                    } else {
                        unknownDirCount += 1;
                    }
                }
            }

            if (unknownDirCount >= 2 && facts.historicalDirectories.size > 0) {
                result.signals.push('territory_drift');
                result.details.territory_anomaly = `Author is modifying unfamiliar codebase territories.`;
                result.score += 0.3;
            }

            if (result.signals.length > 0) {
                result.isAnomaly = true;
            }

        } catch (e) {
            console.error('[AuthorBaselineAnalyzer] Failed to build baseline:', e);
            // Non-fatal, just return empty baseline
        }

        return result;
    }
}
