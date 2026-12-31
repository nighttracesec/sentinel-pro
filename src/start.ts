#! /usr/bin/env node

import { execFileSync, execSync, spawn } from 'child_process';
import { createInterface } from 'readline';
import { existsSync } from 'fs';
import path from 'path';


const p = (s: string) => `\x1b[36m${s}\x1b[0m`;
const g = (s: string) => `\x1b[32m${s}\x1b[0m`;
const y = (s: string) => `\x1b[33m${s}\x1b[0m`;
const r = (s: string) => `\x1b[31m${s}\x1b[0m`;
const dim = (s: string) => `\x1b[2m${s}\x1b[0m`;

function getCwd(): string {
   
  return path.dirname(require.resolve('../package.json'));
}

function checkGH(): boolean {
  try {
    execFileSync('gh', ['--version'], { encoding: 'utf-8', timeout: 10000, stdio: 'pipe' });
    return true;
  } catch {
    return false;
  }
}

function checkAuth(): { ok: boolean; user?: string } {
  try {
    const out = execFileSync('gh', ['auth', 'status'], { encoding: 'utf-8', timeout: 15000, stdio: 'pipe' });
    const m = out.match(/account\s+(\S+)/i);
    return { ok: true, user: m?.[1] || 'User' };
  } catch {
    return { ok: false };
  }
}

async function doLogin(): Promise<boolean> {
  console.log(`\n${y('Opening GitHub authorization in your browser...')}\n`);
  const child = spawn('gh', ['auth', 'login', '-w', '-p', 'https', '--skip-ssh-key'], {
    stdio: ['pipe', 'inherit', 'inherit'],
    shell: false,
  });
  return new Promise((resolve) => {
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    child.on('exit', (code) => {
      rl.close();
      resolve(code === 0);
    });
  });
}

async function main() {
  console.clear();
  const logo = `
${p('  ╔══════════════════════════════════════════════════════════╗')}
${p('  ║')}  ${g('███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗     ')} ${p('║')}
${p('  ║')}  ${g('██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║     ')} ${p('║')}
${p('  ║')}  ${g('███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║█████╗  ██║     ')} ${p('║')}
${p('  ║')}  ${g('╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║██╔══╝  ██║     ')} ${p('║')}
${p('  ║')}  ${g('███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║███████╗███████╗')} ${p('║')}
${p('  ║')}  ${g('╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝')} ${p('║')}
${p('  ║')}  ${dim('└──────────────────────────────────────────────────────────────┘')}  ${p('║')}
${p('  ║')}           ${y('LOCAL FORENSIC ORCHESTRATOR // v0.1-local')}              ${p('║')}
${p('  ╚══════════════════════════════════════════════════════════╝')}
`;
  process.stdout.write(logo);

  // 1. Check gh CLI
  console.log(`\n  ${dim('▸')} Checking prerequisites...`);
  if (!checkGH()) {
    console.error(`\n  ${r('✖')} GitHub CLI (gh) is not installed.`);
    console.error(`  ${dim('Install: https://cli.github.com/')}`);
    process.exit(1);
  }
  console.log(`  ${g('✔')} gh CLI detected`);

  // 2. Check auth
  const auth = checkAuth();
  if (!auth.ok) {
    console.log(`  ${y('⚠')} Not authenticated with GitHub.\n`);
    const ok = await doLogin();
    if (!ok) {
      console.error(`\n  ${r('✖')} Authentication failed.`);
      process.exit(1);
    }
  }
  const finalAuth = checkAuth();
  console.log(`  ${g('✔')} Authenticated as ${finalAuth.user || 'User'}`);

  // 3. Build if needed
  const cwd = getCwd();
  const distDir = path.join(cwd, '.next');
  const needsBuild = !existsSync(path.join(distDir, 'BUILD_ID'));
  if (needsBuild) {
    console.log(`\n  ${dim('▸')} Building application...`);
    try {
      execSync('npx next build', { cwd, stdio: 'inherit', timeout: 300000 });
    } catch {
      console.error(`\n  ${r('✖')} Build failed.`);
      process.exit(1);
    }
    console.log(`  ${g('✔')} Build complete`);
  }

  // 4. Start server
  const port = process.env.PORT || 3000;
  console.log(`\n  ${dim('▸')} Starting server on http://localhost:${port}...\n`);
  const server = spawn('npx', ['next', 'start', '-p', String(port)], {
    cwd,
    stdio: 'inherit',
    shell: true,
  });

  // Wait a moment then open browser
  await new Promise(r => setTimeout(r, 3000));
  const openCmd = process.platform === 'win32' ? 'start' : 'open';
  try {
    execFileSync(openCmd, [`http://localhost:${port}`], { timeout: 5000, stdio: 'pipe' });
  } catch {
    // ignore
  }

  console.log(`\n  ${g('✔')} Sentinel running at ${p(`http://localhost:${port}`)}`);
  console.log(`  ${dim('Press Ctrl+C to stop')}\n`);

  server.on('exit', (code) => {
    process.exit(code ?? 0);
  });
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
