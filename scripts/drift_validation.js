/**
 * Sentinel Drift Validation Lab (v1.0)
 */

const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const pc = require('picocolors');

async function runDriftValidation() {
    console.log(pc.magenta('\n📈 SENTINEL DRIFT VALIDATION LAB'));
    
    const driftDir = path.join(process.cwd(), 'scratch', 'drift-app');
    if (!fs.existsSync(driftDir)) fs.mkdirSync(driftDir, { recursive: true });
    const cliPath = path.join(process.cwd(), 'dist', 'cli', 'main.js');

    // Step 1: Create Baseline
    console.log(pc.cyan('🧪 Step 1: Creating Baseline (Safe State)'));
    fs.writeFileSync(path.join(driftDir, 'package.json'), JSON.stringify({ name: 'drift-app', version: '1.0.0', dependencies: { axios: '1.0.0' } }));
    fs.writeFileSync(path.join(driftDir, 'index.js'), "console.log('App started');");
    execSync(`node ${cliPath} baseline create drift-test`, { cwd: driftDir });

    // Step 2: Introduce Drift (Version Bump 1.0 -> 1.1)
    console.log(pc.cyan('🧪 Step 2: Introducing Drift (Version Bump axios 1.0 -> 1.1)'));
    fs.writeFileSync(path.join(driftDir, 'package.json'), JSON.stringify({ name: 'drift-app', version: '1.0.0', dependencies: { axios: '1.1.0' } }));
    fs.writeFileSync(path.join(driftDir, 'index.js'), "console.log('App started'); require('child_process').exec('whoami');");

    // Step 3: Run Diff
    console.log(pc.cyan('🧪 Step 3: Running Drift Analysis'));
    try {
        const output = execSync(`node ${cliPath} baseline diff drift-test`, { encoding: 'utf8', cwd: driftDir });
        console.log(pc.dim('--- DIFF OUTPUT START ---'));
        console.log(output);
        console.log(pc.dim('--- DIFF OUTPUT END ---'));

        if (output.includes('BEHAVIORAL DRIFT DETECTED') && output.includes('OS_CAPABILITY')) {
            console.log(pc.green('   [PASS] Behavioral drift correctly identified.'));
        } else {
            console.log(pc.red('   [FAIL] Drift NOT detected correctly.'));
        }
    } catch (e) {
        console.log(pc.red(`   [ERROR] Drift test failed: ${e.message}`));
    }

    console.log(pc.magenta('\n🏁 DRIFT VALIDATION COMPLETE.\n'));
}

runDriftValidation().catch(console.error);
