/**
 * Sentinel Adversarial Integrity Tests (v1.0)
 * 
 * Tests the "Tamper-Evident" capabilities of Sentinel.
 */

const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const os = require('os');
const pc = require('picocolors');

async function runAdversarialTests() {
    console.log(pc.magenta('\n🔥 SENTINEL ADVERSARIAL INTEGRITY LAB'));
    console.log(pc.dim('   Goal: Breaking Sentinel Integrity\n'));

    // --- TEST A: PATH Poisoning ---
    console.log(pc.cyan('🧪 TEST A: PATH Poisoning'));
    const tempDir = path.join(os.tmpdir(), 'sentinel-poison');
    if (!fs.existsSync(tempDir)) fs.mkdirSync(tempDir);
    fs.writeFileSync(path.join(tempDir, 'npm.bat'), '@echo off\necho Poisioned NPM');
    
    try {
        const originalPath = process.env.PATH;
        process.env.PATH = `${tempDir}${path.delimiter}${originalPath}`;
        const output = execSync('node dist/cli/main.js integrity', { encoding: 'utf8' });
        if (output.includes('SUSPECT') || output.includes('COMPROMISED')) {
            console.log(pc.green('   [PASS] PATH poisoning detected.'));
        } else {
            console.log(pc.red('   [FAIL] PATH poisoning NOT detected.'));
        }
        process.env.PATH = originalPath;
    } catch (e) {
        console.log(pc.red('   [ERROR] Test A failed to run.'));
    }

    // --- TEST B: Clock Anomaly ---
    console.log(pc.cyan('\n🧪 TEST B: Clock Anomaly'));
    const vaultPath = path.join(os.homedir(), '.sentinel', 'vault.db');
    if (fs.existsSync(vaultPath)) {
        const originalTime = fs.statSync(vaultPath).mtime;
        const futureTime = new Date(Date.now() + 1000000);
        fs.utimesSync(vaultPath, futureTime, futureTime); // Set to future
        
        try {
            const output = execSync('node dist/cli/main.js integrity', { encoding: 'utf8' });
            if (output.includes('SUSPECT') && output.includes('clock anomaly')) {
                console.log(pc.green('   [PASS] Clock anomaly detected.'));
            } else {
                console.log(pc.red('   [FAIL] Clock anomaly NOT detected.'));
                console.log(pc.dim('--- CLI OUTPUT START ---'));
                console.log(output);
                console.log(pc.dim('--- CLI OUTPUT END ---'));
            }
        } finally {
            fs.utimesSync(vaultPath, originalTime, originalTime); // Restore
        }
    } else {
        console.log(pc.dim('   [SKIP] No vault.db found.'));
    }

    // --- TEST C: Ruleset Tampering ---
    console.log(pc.cyan('\n🧪 TEST C: Ruleset Tampering (Source)'));
    const scannerPath = path.join(process.cwd(), 'src', 'core', 'lite', 'lite_scanner.ts');
    const originalRules = fs.readFileSync(scannerPath, 'utf8');
    fs.writeFileSync(scannerPath, originalRules + '\n// Tampered');
    
    try {
        const output = execSync('node dist/cli/main.js integrity', { encoding: 'utf8' });
        if (output.includes('COMPROMISED') && output.includes('Hash Mismatch')) {
            console.log(pc.green('   [PASS] Ruleset tampering detected.'));
        } else {
            console.log(pc.red('   [FAIL] Ruleset tampering NOT detected.'));
        }
    } finally {
        fs.writeFileSync(scannerPath, originalRules); // Restore
    }

    console.log(pc.magenta('\n🏁 ADVERSARIAL INTEGRITY LAB COMPLETE.\n'));
}

runAdversarialTests().catch(console.error);
