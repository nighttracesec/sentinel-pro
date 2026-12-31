/**
 * Sentinel Real Ecosystem Chaos Test (v1.0)
 * 
 * Goal: Low False Positive Rate in complex projects.
 */

const { execSync } = require('child_process');
const pc = require('picocolors');
const path = require('path');

async function runChaosTest() {
    console.log(pc.magenta('\n🌪️  SENTINEL REAL ECOSYSTEM CHAOS TEST'));
    
    const targets = [
        { name: 'Self (Sentinel CLI)', path: './src' },
        { name: 'Axios (node_modules)', path: './node_modules/axios' },
        { name: 'Express (node_modules)', path: './node_modules/express' }
    ];

    for (const t of targets) {
        console.log(pc.cyan(`🧪 Stress Testing: ${t.name}`));
        try {
            const startTime = Date.now();
            const output = execSync(`node dist/cli/main.js scan ${t.path} --json`, { encoding: 'utf8' });
            const endTime = Date.now();
            const result = JSON.parse(output);
            
            const highSeverity = result.findings.filter(f => f.severity === 'HIGH' || f.severity === 'CRITICAL');
            
            console.log(`   - Time: ${endTime - startTime}ms`);
            console.log(`   - Total Findings: ${result.findings.length}`);
            console.log(`   - High/Critical: ${highSeverity.length}`);

            if (highSeverity.length > 5) {
                console.log(pc.yellow(`   ⚠️  WARNING: High noise level in ${t.name}. Tuning may be required.`));
            } else {
                console.log(pc.green(`   ✓ Noise level acceptable for ${t.name}.`));
            }
        } catch (e) {
            console.log(pc.red(`   [ERROR] Chaos test failed for ${t.name}: ${e.message}`));
        }
    }

    console.log(pc.magenta('\n🏁 CHAOS TEST COMPLETE.\n'));
}

runChaosTest().catch(console.error);
