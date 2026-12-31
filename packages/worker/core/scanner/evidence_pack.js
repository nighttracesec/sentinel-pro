'use strict';

/**
 * Evidence Pack Generator
 *
 * Takes B4 scan results and produces a structured evidence package
 * for external investigation (human or AI).
 *
 * Three output formats:
 *   - toClipboard()  → plain text for copy/paste
 *   - toJSON()       → canonical JSON
 *   - toMarkdown()   → human-readable Markdown
 *
 * Does NOT modify B4 verdicts. Read-only transformation of scan output.
 */

class EvidencePack {
    /**
     * @param {Object} scanResults - Output from scanner.finalizeVerdict()
     * @param {Object} packageContext - { name, version, source? }
     */
    constructor(scanResults, packageContext = {}) {
        this.results = scanResults;
        this.pkg = packageContext;
        this.timestamp = new Date().toISOString();
    }

    // ── Core data extraction ──────────────────────────────────────

    _verdict() {
        return this.results.verdict || 'UNKNOWN';
    }

    _confidence() {
        return this.results.decisionConfidence || 0;
    }

    _evidenceClass() {
        return this.results.evidenceDecision?.evidenceClass || 'UNKNOWN';
    }

    _intent() {
        return this.results.evidenceDecision?.intent || 'UNKNOWN';
    }

    _risk() {
        return this.results.impactScore || 0;
    }

    _alerts() {
        return this.results.alerts || [];
    }

    _evidenceGraph() {
        return this.results.evidenceGraph || [];
    }

    _reasons() {
        const rawReasons = this.results.evidenceDecision?.reasons || [];
        return rawReasons.map(r => {
            if (typeof r === 'string') return r;
            if (r && typeof r === 'object') {
                const factor = r.factor || '';
                const value = r.value || '';
                const weight = r.weight || 0;

                if (factor === 'evidenceClass') return `Evidence class: ${value} (weight: ${weight})`;
                if (factor === 'intent') return `Intent classification: ${value} (weight: ${weight})`;
                if (factor === 'confidence') return `Confidence: ${value} (weight: ${weight})`;
                if (factor === 'risk') return `Risk score: ${value} (weight: ${weight})`;
                if (factor === 'activation') return `Activation context: ${value} (weight: ${weight})`;
                if (factor === 'persona') return `Package persona: ${value} (weight: ${weight})`;
                if (factor === 'evidencePath') {
                    const pathStr = typeof r.value === 'string' ? r.value : JSON.stringify(r.value);
                    return `Evidence path: ${pathStr} (weight: ${weight})`;
                }
                return `${factor}: ${value} (weight: ${weight})`;
            }
            return JSON.stringify(r);
        });
    }

    _provenance() {
        return this.results.evidenceDecision?.provenance || [];
    }

    _uncertainties() {
        const uncs = [];
        const ec = this._evidenceClass();
        const intent = this._intent();

        if (ec === 'PRESENCE') uncs.push('Evidence is capability presence only — no source→sink flow confirmed');
        if (ec === 'CAUSAL_WEAK') uncs.push('Causal chain exists but weak — severity or confidence below threshold');
        if (ec === 'NONE') uncs.push('No evidence paths detected by Sentinel engine');
        if (intent === 'UNKNOWN') uncs.push('Intent classification unresolved — malicious vs legitimate behavior ambiguous');
        if (intent === 'SUSPICIOUS') uncs.push('Intent flagged as suspicious but not confirmed malicious');
        if (this._confidence() < 0.3) uncs.push('Overall confidence below 0.3 — high uncertainty');
        if (this._risk() < 4 && this._verdict() === 'REVIEW') uncs.push('Risk score below REVIEW threshold — triggered by override rule');

        const alerts = this._alerts();
        const obfCount = alerts.filter(a => a.type?.includes('OBFUSCATION') || a.type?.includes('obfuscation')).length;
        if (obfCount > 0) uncs.push(`${obfCount} obfuscation-related alerts — code may be intentionally hidden`);

        const netAlerts = alerts.filter(a => a.type?.includes('NETWORK') || a.type?.includes('network') || a.type?.includes('socket') || a.type?.includes('KNOWN_C2'));
        if (netAlerts.length > 0) uncs.push(`${netAlerts.length} network-related alerts — external communication detected`);

        return uncs;
    }

    _filesOfInterest() {
        const files = new Set();
        const alerts = this._alerts();
        for (const a of alerts) {
            if (a.filename) files.add(a.filename);
            if (a.file) files.add(a.file);
        }
        if (this.results.filename) files.add(this.results.filename);
        return [...files];
    }

    _capabilitySignals() {
        const chains = this._evidenceGraph();
        return chains.map(c => typeof c === 'string' ? c : c.trace || JSON.stringify(c));
    }

    _networkIndicators() {
        const alerts = this._alerts();
        const indicators = [];
        for (const a of alerts) {
            if (a.type?.includes('KNOWN_C2') || a.type?.includes('socket-c2')) {
                indicators.push({ type: a.type, description: a.description || a.evidence?.join(' → ') || '' });
            }
            if (a.type?.includes('NETWORK')) {
                indicators.push({ type: a.type, description: a.description || '' });
            }
        }
        return indicators;
    }

    _dependencyIndicators() {
        const dep = this.results.depReachability;
        if (!dep) return [];
        const indicators = [];
        for (const [name, data] of Object.entries(dep)) {
            if (data.status === 'REACHABLE' || data.status === 'MALICIOUS') {
                indicators.push({ name, status: data.status, path: data.path || '' });
            }
        }
        return indicators;
    }

    _whatDidNotConfirm() {
        const missing = [];
        const ec = this._evidenceClass();
        const intent = this._intent();

        if (ec !== 'MALICIOUS_INTENT') missing.push('Source attribution — cannot confirm who controls the remote endpoint');
        if (ec !== 'CAUSAL_STRONG' && ec !== 'MALICIOUS_INTENT') missing.push('Causal chain — cannot confirm data flows from sensitive source to dangerous sink');
        if (intent === 'UNKNOWN' || intent === 'LEGITIMATE') missing.push('Intent — cannot distinguish malicious purpose from legitimate behavior');
        if (this._confidence() < 0.5) missing.push('Confidence — insufficient signal accumulation for high-confidence classification');
        if (this._alerts().length === 0) missing.push('Any behavioral signals — Sentinel detected nothing in the scanned entry point');

        return missing;
    }

    // ── Structured data ───────────────────────────────────────────

    toObject() {
        return {
            _format: 'sentinel-evidence-pack',
            _version: '1.0.0',
            _generated: this.timestamp,
            _engine: 'Sentinel B4 FROZEN',
            package: {
                name: this.pkg.name || this.results.name || '',
                version: this.pkg.version || this.results.version || '',
                source: this.pkg.source || 'npm'
            },
            assessment: {
                verdict: this._verdict(),
                confidence: this._confidence(),
                risk: this._risk(),
                evidenceClass: this._evidenceClass(),
                intent: this._intent()
            },
            rationale: this.results.rationale || '',
            whyFlagged: this._reasons(),
            filesOfInterest: this._filesOfInterest(),
            capabilitySignals: this._capabilitySignals(),
            networkIndicators: this._networkIndicators(),
            dependencyIndicators: this._dependencyIndicators(),
            uncertainties: this._uncertainties(),
            whatDidNotConfirm: this._whatDidNotConfirm(),
            alertSummary: this._summarizeAlerts(),
            provenance: this._provenance()
        };
    }

    _summarizeAlerts() {
        const alerts = this._alerts();
        const byType = {};
        for (const a of alerts) {
            const t = a.type || 'UNKNOWN';
            byType[t] = (byType[t] || 0) + 1;
        }
        return {
            total: alerts.length,
            byType,
            highSeverity: alerts.filter(a => (a.riskLevel || 0) >= 7).length
        };
    }

    // ── JSON output ───────────────────────────────────────────────

    toJSON() {
        return JSON.stringify(this.toObject(), null, 2);
    }

    // ── Markdown output ───────────────────────────────────────────

    toMarkdown() {
        const obj = this.toObject();
        const lines = [];

        lines.push(`# Sentinel Investigation Evidence`);
        lines.push('');
        lines.push(`**Package:** \`${obj.package.name}@${obj.package.version}\``);
        lines.push(`**Generated:** ${obj._generated}`);
        lines.push(`**Engine:** ${obj._engine}`);
        lines.push('');
        lines.push('---');
        lines.push('');

        // Assessment
        lines.push('## Assessment');
        lines.push('');
        lines.push(`| Field | Value |`);
        lines.push(`|-------|-------|`);
        lines.push(`| Verdict | **${obj.assessment.verdict}** |`);
        lines.push(`| Confidence | ${obj.assessment.confidence} |`);
        lines.push(`| Risk | ${obj.assessment.risk} |`);
        lines.push(`| Evidence Class | ${obj.assessment.evidenceClass} |`);
        lines.push(`| Intent | ${obj.assessment.intent} |`);
        lines.push('');

        // Why flagged
        if (obj.whyFlagged.length > 0) {
            lines.push('## Why Sentinel Flagged This Package');
            lines.push('');
            for (const r of obj.whyFlagged) {
                lines.push(`- ${typeof r === 'string' ? r : JSON.stringify(r)}`);
            }
            lines.push('');
        }

        // Files of interest
        if (obj.filesOfInterest.length > 0) {
            lines.push('## Files of Interest');
            lines.push('');
            for (const f of obj.filesOfInterest) {
                lines.push(`- \`${f}\``);
            }
            lines.push('');
        }

        // Capability signals
        if (obj.capabilitySignals.length > 0) {
            lines.push('## Capability Signals');
            lines.push('');
            for (const s of obj.capabilitySignals) {
                lines.push(`- ${s}`);
            }
            lines.push('');
        }

        // Network indicators
        if (obj.networkIndicators.length > 0) {
            lines.push('## Network Indicators');
            lines.push('');
            for (const n of obj.networkIndicators) {
                lines.push(`- **${n.type}**: ${n.description}`);
            }
            lines.push('');
        }

        // Dependency indicators
        if (obj.dependencyIndicators.length > 0) {
            lines.push('## Dependency Indicators');
            lines.push('');
            for (const d of obj.dependencyIndicators) {
                lines.push(`- \`${d.name}\` — ${d.status}${d.path ? ' (' + d.path + ')' : ''}`);
            }
            lines.push('');
        }

        // Uncertainties
        if (obj.uncertainties.length > 0) {
            lines.push('## Uncertainties');
            lines.push('');
            for (const u of obj.uncertainties) {
                lines.push(`- ${u}`);
            }
            lines.push('');
        }

        // What Sentinel did NOT confirm
        if (obj.whatDidNotConfirm.length > 0) {
            lines.push('## What Sentinel Did Not Confirm');
            lines.push('');
            for (const w of obj.whatDidNotConfirm) {
                lines.push(`- ${w}`);
            }
            lines.push('');
        }

        // Alert summary
        lines.push('## Alert Summary');
        lines.push('');
        lines.push(`Total alerts: ${obj.alertSummary.total}`);
        lines.push(`High severity: ${obj.alertSummary.highSeverity}`);
        lines.push('');
        if (Object.keys(obj.alertSummary.byType).length > 0) {
            lines.push('| Alert Type | Count |');
            lines.push('|------------|-------|');
            for (const [t, c] of Object.entries(obj.alertSummary.byType).sort((a, b) => b[1] - a[1])) {
                lines.push(`| ${t} | ${c} |`);
            }
            lines.push('');
        }

        // Rationale
        lines.push('## Engine Rationale');
        lines.push('');
        lines.push('```');
        lines.push(obj.rationale);
        lines.push('```');
        lines.push('');

        return lines.join('\n');
    }

    // ── Plain text (copy/paste) ───────────────────────────────────

    toClipboard() {
        const obj = this.toObject();
        const lines = [];

        lines.push('SENTINEL INVESTIGATION EVIDENCE');
        lines.push('═'.repeat(50));
        lines.push('');
        lines.push(`Package: ${obj.package.name}@${obj.package.version}`);
        lines.push(`Generated: ${obj._generated}`);
        lines.push(`Engine: ${obj._engine}`);
        lines.push('');
        lines.push('ASSESSMENT');
        lines.push('─'.repeat(50));
        lines.push(`Verdict:     ${obj.assessment.verdict}`);
        lines.push(`Confidence:  ${obj.assessment.confidence}`);
        lines.push(`Risk:        ${obj.assessment.risk}`);
        lines.push(`Evidence:    ${obj.assessment.evidenceClass}`);
        lines.push(`Intent:      ${obj.assessment.intent}`);
        lines.push('');

        if (obj.whyFlagged.length > 0) {
            lines.push('WHY SENTINEL FLAGGED IT');
            lines.push('─'.repeat(50));
            for (const r of obj.whyFlagged) {
                lines.push(`  • ${typeof r === 'string' ? r : JSON.stringify(r)}`);
            }
            lines.push('');
        }

        if (obj.filesOfInterest.length > 0) {
            lines.push('FILES OF INTEREST');
            lines.push('─'.repeat(50));
            for (const f of obj.filesOfInterest) {
                lines.push(`  ${f}`);
            }
            lines.push('');
        }

        if (obj.capabilitySignals.length > 0) {
            lines.push('CAPABILITY SIGNALS');
            lines.push('─'.repeat(50));
            for (const s of obj.capabilitySignals) {
                lines.push(`  ${s}`);
            }
            lines.push('');
        }

        if (obj.networkIndicators.length > 0) {
            lines.push('NETWORK INDICATORS');
            lines.push('─'.repeat(50));
            for (const n of obj.networkIndicators) {
                lines.push(`  [${n.type}] ${n.description}`);
            }
            lines.push('');
        }

        if (obj.dependencyIndicators.length > 0) {
            lines.push('DEPENDENCY INDICATORS');
            lines.push('─'.repeat(50));
            for (const d of obj.dependencyIndicators) {
                lines.push(`  ${d.name} — ${d.status}`);
            }
            lines.push('');
        }

        if (obj.uncertainties.length > 0) {
            lines.push('UNCERTAINTIES');
            lines.push('─'.repeat(50));
            for (const u of obj.uncertainties) {
                lines.push(`  • ${u}`);
            }
            lines.push('');
        }

        if (obj.whatDidNotConfirm.length > 0) {
            lines.push('WHAT SENTINEL DID NOT CONFIRM');
            lines.push('─'.repeat(50));
            for (const w of obj.whatDidNotConfirm) {
                lines.push(`  • ${w}`);
            }
            lines.push('');
        }

        lines.push('ALERT SUMMARY');
        lines.push('─'.repeat(50));
        lines.push(`Total: ${obj.alertSummary.total} (${obj.alertSummary.highSeverity} high-severity)`);
        for (const [t, c] of Object.entries(obj.alertSummary.byType).sort((a, b) => b[1] - a[1])) {
            lines.push(`  ${t}: ${c}`);
        }
        lines.push('');

        lines.push('ENGINE RATIONALE');
        lines.push('─'.repeat(50));
        lines.push(obj.rationale);
        lines.push('');
        lines.push('═'.repeat(50));
        lines.push('End of evidence pack');

        return lines.join('\n');
    }
}

module.exports = { EvidencePack };
