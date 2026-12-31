import { Finding } from './pr_scanner_service';

interface ChainDefinition {
    name: string;
    severity: string;
    riskLevel: number;
    rules: string[]; // required internal rule types
    description: string;
}

const KILL_CHAINS: ChainDefinition[] = [
    {
        name: 'SUPPLY_CHAIN_EXECUTION',
        severity: 'CRITICAL',
        riskLevel: 10,
        rules: ['SHELL_PIVOT', 'OS_COMMAND_EXECUTION'],
        description: 'Multi-stage supply chain attack: shell pivot combined with OS command execution.'
    },
    {
        name: 'RCE_CHAIN',
        severity: 'CRITICAL',
        riskLevel: 10,
        rules: ['OS_CAPABILITY_IMPORT', 'UNSAFE_EVAL'],
        description: 'Remote Code Execution sequence: OS capability import followed by dynamic code evaluation.'
    },
    {
        name: 'EXFILTRATION_CHAIN',
        severity: 'CRITICAL',
        riskLevel: 9,
        rules: ['ENV_SECRET_ACCESS', 'OUTBOUND_NETWORK'],
        description: 'Data exfiltration sequence: secret access combined with an outbound network call.'
    }
];

export class KillChainBuilder {
    /**
     * Correlates individual findings into staged attack chains.
     * Returns an array of meta-findings if any chains are detected.
     */
    static analyze(findings: Finding[]): Finding[] {
        const metaFindings: Finding[] = [];
        const detectedRuleTypes = Array.from(new Set(findings.map(f => f.type)));

        for (const chain of KILL_CHAINS) {
            // Check if all required rules for this chain are present in the findings
            const isChainComplete = chain.rules.every(rule => detectedRuleTypes.includes(rule));

            if (isChainComplete) {
                // Collect the evidence snippets from the constituent findings
                const constituentFindings = findings.filter(f => chain.rules.includes(f.type));
                const evidenceFiles = Array.from(new Set(constituentFindings.map(f => f._file)));
                
                metaFindings.push({
                    type: 'STAGED_KILL_CHAIN',
                    _file: evidenceFiles.length > 1 ? 'MULTIPLE_FILES' : evidenceFiles[0],
                    _fullPath: 'N/A',
                    line_number: 0,
                    riskLevel: chain.riskLevel,
                    severity: chain.severity,
                    description: chain.description,
                    snippet: `Chain detected involving: ${chain.rules.join(' -> ')}`,
                    origin: 'pr',
                    analysis_type: 'correlation',
                    category: chain.name,
                    metadata: {
                        explainability: {
                            reason: `Rule-based correlation engine detected a chained sequence: ${chain.name}. This significantly elevates the risk profile.`
                        },
                        chain_name: chain.name,
                        constituent_rules: chain.rules,
                        evidence_files: evidenceFiles
                    }
                });
            }
        }

        return metaFindings;
    }
}
