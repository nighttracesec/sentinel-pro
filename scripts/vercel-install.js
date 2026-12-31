const { execSync } = require('child_process');
const fs = require('fs');

const token = process.env.SENTINEL_ENGINE_TOKEN;

if (!token) {
  console.error('\n' + '='.repeat(72));
  console.error('[Sentinel Vercel Build] ❌ MISSING ENVIRONMENT VARIABLE');
  console.error('SENTINEL_ENGINE_TOKEN is not configured in this Vercel project.');
  console.error('');
  console.error('Because javier20dev25/Sentinel is a PRIVATE repository, Vercel cannot');
  console.error('clone the core-scanner engine without a GitHub Personal Access Token (PAT).');
  console.error('');
  console.error('HOW TO FIX:');
  console.error('1. Open your Vercel Dashboard -> Go to this Project');
  console.error('2. Settings -> Environment Variables');
  console.error('3. Add:');
  console.error('   Key:   SENTINEL_ENGINE_TOKEN');
  console.error('   Value: <your GitHub PAT with repo read access>');
  console.error('4. Redeploy the deployment.');
  console.error('='.repeat(72) + '\n');
  process.exit(1);
}

console.log('[Sentinel Vercel Build] 🔐 Cloning Sentinel Engine via secure token...');
try {
  if (fs.existsSync('.sentinel-engine')) {
    fs.rmSync('.sentinel-engine', { recursive: true, force: true });
  }
} catch (cleanupErr) {
  console.warn('[Sentinel Vercel Build] Notice: cache cleanup warning:', cleanupErr.message);
}
execSync(`git clone --depth 1 "https://x-access-token:${token}@github.com/javier20dev25/Sentinel.git" .sentinel-engine`, { stdio: 'inherit' });

console.log('[Sentinel Vercel Build] 🔄 Patching package.json dependency path...');
const pkgPath = 'package.json';
let pkg = fs.readFileSync(pkgPath, 'utf-8');
pkg = pkg.replace(/\.\.\/sentinel-local/g, '.sentinel-engine');
fs.writeFileSync(pkgPath, pkg, 'utf-8');

console.log('[Sentinel Vercel Build] 📦 Installing dependencies...');
execSync('npm install', { stdio: 'inherit' });
