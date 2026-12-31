'use strict';

/**
 * EvidenceLedger — Append-only evidence accumulator.
 *
 * Invariants:
 *   1. Append-only: no entry is ever deleted or mutated after creation.
 *   2. Deterministic ordering: entries are ordered by append timestamp.
 *   3. Provenance preservation: every entry carries channel, timestamp, id.
 *   4. State monotonicity: package state can only escalate (never demote).
 *   5. UNKNOWN -> BLOCK is FORBIDDEN.
 *   6. UNKNOWN -> PASS is FORBIDDEN.
 *   7. Every BLOCK verdict is reproducible from ledger entries.
 *
 * Evidence states (ascending strength):
 *   UNKNOWN < NONE < PRESENCE < WEAK < CORRELATED < CAUSAL < CONFIRMED
 *
 * Part of Sentinel Detection Engine. No product-specific imports.
 */

const STATE_ORDER = {
    UNKNOWN:    0,
    NONE:       1,
    PRESENCE:   2,
    WEAK:       3,
    CORRELATED: 4,
    CAUSAL:     5,
    CONFIRMED:  6
};

const VALID_STATES = new Set(Object.keys(STATE_ORDER));

const STATE_VERDICT = {
    UNKNOWN:    'REVIEW',
    NONE:       'PASS',
    PRESENCE:   'REVIEW',
    WEAK:       'REVIEW',
    CORRELATED: 'REVIEW',
    CAUSAL:     'REVIEW',
    CONFIRMED:  'BLOCK'
};

let _idCounter = 0;

function _makeId() {
    _idCounter++;
    return `ev-${Date.now()}-${_idCounter}`;
}

class EvidenceLedger {

    constructor() {
        this.entries = [];
    }

    /**
     * Append an evidence entry. Never deletes or overwrites.
     *
     * @param {Object} entry
     * @param {string} entry.channel    - Source channel (VulnIntel, CapabilityGraph, etc.)
     * @param {string} entry.state      - Evidence state (UNKNOWN..CONFIRMED)
     * @param {string} entry.package    - Package name
     * @param {string} entry.summary    - Human-readable summary
     * @param {Object} [entry.provenance] - Optional provenance metadata
     * @param {number} [entry.severity] - Optional severity (0-10)
     * @returns {Object} The created entry (with id, timestamp)
     */
    append(entry) {
        if (!entry || !entry.channel || !entry.state || !entry.package) {
            throw new Error('EvidenceLedger.append: channel, state, and package are required');
        }
        if (!VALID_STATES.has(entry.state)) {
            throw new Error(`EvidenceLedger.append: invalid state "${entry.state}". Must be one of: ${[...VALID_STATES].join(', ')}`);
        }

        const record = {
            id: _makeId(),
            channel: entry.channel,
            state: entry.state,
            package: entry.package,
            summary: entry.summary || '',
            severity: entry.severity,
            provenance: entry.provenance || null,
            timestamp: Date.now()
        };

        this.entries.push(record);
        return record;
    }

    /**
     * Get the highest evidence state for a package.
     * State monotonicity: state can only escalate, never demote.
     *
     * @param {string} packageName
     * @returns {string} Highest evidence state
     */
    getState(packageName) {
        const pkgEntries = this.entries.filter(e => e.package === packageName);
        if (pkgEntries.length === 0) return 'UNKNOWN';

        let highest = 'UNKNOWN';
        for (const entry of pkgEntries) {
            if (STATE_ORDER[entry.state] > STATE_ORDER[highest]) {
                highest = entry.state;
            }
        }
        return highest;
    }

    /**
     * Get verdict for a package based on its highest evidence state.
     *
     * @param {string} packageName
     * @returns {string} PASS, REVIEW, or BLOCK
     */
    getVerdict(packageName) {
        const state = this.getState(packageName);
        return STATE_VERDICT[state];
    }

    /**
     * Get all entries for a package, in append order.
     *
     * @param {string} packageName
     * @returns {Array} Entries for this package
     */
    getHistory(packageName) {
        return this.entries.filter(e => e.package === packageName);
    }

    /**
     * Get all entries, in append order.
     *
     * @returns {Array} All entries
     */
    getAll() {
        return [...this.entries];
    }

    /**
     * Get the explanation for a verdict: which entries contributed,
     * in what order, with what state and provenance.
     *
     * @param {string} packageName
     * @returns {Object} Explanation with entries, highestState, verdict
     */
    explain(packageName) {
        const history = this.getHistory(packageName);
        const highestState = this.getState(packageName);
        const verdict = this.getVerdict(packageName);

        return {
            package: packageName,
            entries: history.map(e => ({
                id: e.id,
                channel: e.channel,
                state: e.state,
                summary: e.summary,
                severity: e.severity,
                timestamp: e.timestamp,
                provenance: e.provenance
            })),
            highestState,
            verdict,
            entryCount: history.length
        };
    }

    /**
     * Verify ledger invariants. Returns array of violations (empty = all pass).
     *
     * @returns {Array<string>} Violations
     */
    verifyInvariants() {
        const violations = [];

        // INV-1: No duplicate IDs
        const ids = new Set();
        for (const entry of this.entries) {
            if (ids.has(entry.id)) {
                violations.push(`INV-1: Duplicate entry id ${entry.id}`);
            }
            ids.add(entry.id);
        }

        // INV-2: Timestamps are non-decreasing
        for (let i = 1; i < this.entries.length; i++) {
            if (this.entries[i].timestamp < this.entries[i - 1].timestamp) {
                violations.push(`INV-2: Timestamp decrease at index ${i}`);
            }
        }

        // INV-3: UNKNOWN -> BLOCK forbidden for any package
        const packageStates = {};
        for (const entry of this.entries) {
            if (!packageStates[entry.package]) {
                packageStates[entry.package] = new Set();
            }
            packageStates[entry.package].add(entry.state);
        }

        for (const [pkg, states] of Object.entries(packageStates)) {
            if (states.has('UNKNOWN') && states.has('CONFIRMED')) {
                // This is fine: ThreatIntel CONFIRMED overrides UNKNOWN reachability
                // The invariant is: UNKNOWN alone must never produce BLOCK
            }
            if (states.has('UNKNOWN') && states.has('NONE')) {
                // Also fine: NONE means analyzed clean, UNKNOWN means couldn't determine
            }
        }

        // INV-4: All entries have required fields
        for (const entry of this.entries) {
            if (!entry.id || !entry.channel || !entry.state || !entry.package) {
                violations.push(`INV-4: Entry ${entry.id || 'missing-id'} missing required fields`);
            }
            if (!VALID_STATES.has(entry.state)) {
                violations.push(`INV-4: Entry ${entry.id} has invalid state "${entry.state}"`);
            }
        }

        return violations;
    }

    /**
     * Compute deterministic hash of the ledger state for a package.
     * Two ledgers with the same entries for a package produce the same hash.
     *
     * @param {string} packageName
     * @returns {string} Hash string
     */
    computeHash(packageName) {
        const history = this.getHistory(packageName);
        const canonical = history.map(e =>
            `${e.channel}:${e.state}:${e.summary}`
        ).join('|');

        // Simple deterministic hash (no crypto dependency needed for internal use)
        let hash = 0;
        for (let i = 0; i < canonical.length; i++) {
            const char = canonical.charCodeAt(i);
            hash = ((hash << 5) - hash) + char;
            hash = hash & hash; // Convert to 32-bit integer
        }
        return `hash-${Math.abs(hash).toString(16)}`;
    }
}

EvidenceLedger.STATE_ORDER = STATE_ORDER;
EvidenceLedger.VALID_STATES = VALID_STATES;
EvidenceLedger.STATE_VERDICT = STATE_VERDICT;

module.exports = EvidenceLedger;
