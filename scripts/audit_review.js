/**
 * Sentinel Audit Review (v1.0)
 * 
 * Goal: Verify manual audit clarity (Malicious vs Vulnerable).
 */

const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const pc = require('picocolors');

async function runAuditReview() {
    console.log(pc.magenta('\n🔍 SENTINEL AUDIT REVIEW'));
    
    const auditFile = path.join(process.cwd(), 'scratch', 'audit_sample.js');
    const content = `
// 1. VULNERABILITY (Insecure coding)
document.getElementById('root').innerHTML = userControlledInput;

// 2. MALICIOUS INTENT (Malware behavior)
const b = Buffer.from('Y29uc29sZS5sb2coImV2aWwiKQ==', 'base64');
globalThis['ev' + 'al'](b.toString());

// 3. SUSPICIOUS (Ambiguous)
require('child_process').exec('rm -rf /tmp/data');
`;
    fs.writeFileSync(auditFile, content);

    console.log(pc.cyan('🧪 Scanning audit sample...'));
    try {
        const output = execSync(`node dist/cli/main.js scan ${auditFile} --json`, { encoding: 'utf8' });
        const result = JSON.parse(output);
        
        console.log(pc.dim('\nFindings Review:'));
        result.findings.forEach((f, i) => {
            const color = f.intent === 'MALICIOUS' ? pc.red : (f.intent === 'VULNERABILITY' ? pc.yellow : pc.cyan);
            console.log(`${i+1}. [${f.intent}] ${f.type} - ${f.description}`);
            console.log(pc.dim(`   Snippet: ${f.snippet}`));
        });

        const maliciousCount = result.findings.filter(f => f.intent === 'MALICIOUS').length;
        const vulnCount = result.findings.filter(f => f.intent === 'VULNERABILITY').length;

        if (maliciousCount > 0 && vulnCount > 0) {
            console.log(pc.green('\n   [PASS] Clear separation between Malicious and Vulnerable findings.'));
        } else {
            console.log(pc.red('\n   [FAIL] Failed to categorize intents correctly.'));
        }
    } catch (e) {
        console.log(pc.red(`\n   [ERROR] Audit review failed: ${e.message}`));
    }

    console.log(pc.magenta('\n🏁 AUDIT REVIEW COMPLETE.\n'));
}

runAuditReview().catch(console.error);
